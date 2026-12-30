// nas-setup-storage applies a first-start storage plan in the host device namespace.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/diskcheck"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type device = setuprule.DeviceIdentity

// maxDevices bounds one pool; a larger one is not a first-start layout.
const maxDevices = 64

type plan struct {
	Devices     []device
	Topology    string
	Ashift      int
	WipeDevices bool
	Encrypted   bool
}

type settings struct {
	Pool, Dataset, Root string
	Backend             storageplanrule.Backend
	Cipher              string
}

func (s settings) backend() storageplanrule.Backend {
	if s.Backend == storageplanrule.Backend("") {
		return storageplanrule.ZFS
	}
	return s.Backend
}

func (s settings) cipher() string {
	if s.Cipher != "" {
		return s.Cipher
	}
	if s.backend() == storageplanrule.Btrfs {
		return "aes-xts-plain64"
	}
	return "aes-256-gcm"
}

type result struct {
	CreatedPool    bool `json:"createdPool"`
	CreatedDataset bool `json:"createdDataset"`
}

// host runs the commands of one plan. wipe and create each consume the
// evidence of the device check made for them, and act only on those devices.
type host interface {
	// @ pred Mem()
	// @ pred Checked(disks []device)

	// run executes every command that cannot destroy a device's contents.
	//
	// @ preserves Mem()
	// @ requires name == "zpool" || name == "zfs" || name == "nas-storage" || name == "nas-secrets" || name == "btrfs" || name == "cryptsetup" || name == "mount" || name == "umount" || name == "mktemp" || name == "rmdir" || name == "install"
	// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ requires name == "zpool" ==> len(args) > 0 && (args[0] == "list" || args[0] == "set")
	// @ requires name == "zfs" ==> len(args) > 0 && (args[0] == "list" || args[0] == "get" || args[0] == "mount")
	// @ requires name == "nas-storage" ==> len(args) == 1 && (args[0] == "create-volume" || args[0] == "mount-check" || args[0] == "backup-luks-headers")
	// @ requires name == "nas-secrets" ==> len(args) == 1 && args[0] == "show-storage-key-stdin"
	// @ requires name == "cryptsetup" ==> len(args) > 0 && (args[0] == "luksUUID" || args[0] == "close")
	// @ requires stdin != nil ==> ((name == "nas-storage" && args[0] == "create-volume") || (name == "nas-secrets" && args[0] == "show-storage-key-stdin")) && acc(stdin, _) && (*stdin).Inner().Mem()
	// @ ensures stdin != nil ==> acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
	// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
	run(stdin *secret.Payload, name string, args ...string) (output []byte, err error)

	// signatures returns what blkid finds on all block devices, in its export
	// format. Only a blkid that ran and found nothing gives an empty answer.
	//
	// @ preserves Mem()
	// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
	signatures() (output []byte, err error)

	// @ preserves Mem()
	// @ requires acc(diskcheck.Readable(disks), _)
	// @ ensures acc(diskcheck.Readable(disks), _)
	// @ ensures err == nil ==> Checked(disks)
	verify(disks []device) (err error)

	// @ preserves Mem()
	// @ requires 0 <= index && index < len(disks)
	// @ requires acc(diskcheck.Readable(disks), _)
	// @ requires Checked(disks)
	wipe(disks []device, index int) error

	// @ preserves Mem()
	// @ requires len(disks) > 0
	// @ requires acc(diskcheck.Readable(disks), _)
	// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ requires Checked(disks)
	create(options []string, disks []device) error

	// @ preserves Mem()
	// @ requires 0 <= index && index < len(disks)
	// @ requires acc(diskcheck.Readable(disks), _)
	// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ requires stdin != nil && acc(stdin, _) && (*stdin).Inner().Mem()
	// @ requires Checked(disks)
	// @ ensures acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
	luksFormat(stdin *secret.Payload, options []string, disks []device, index int) error

	// openLUKS opens the LUKS2 container on disk and returns the device that
	// encrypts everything written to it. Nothing else opens a container.
	//
	// @ preserves Mem()
	// @ requires stdin != nil && acc(stdin, _) && (*stdin).Inner().Mem()
	// @ ensures acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
	// @ ensures err == nil ==> cipherBacked(path)
	openLUKS(stdin *secret.Payload, disk, mapper string) (path string, err error)

	// createPlainDataset creates the managed dataset without encryption. The
	// reviewed choice forbids it when the administrator chose encryption.
	//
	// @ preserves Mem()
	// @ requires !encrypted
	createPlainDataset(encrypted bool, dataset, root string) error

	// mkfsBtrfs makes the file system. With encryption, each target must be a
	// device that openLUKS returned.
	//
	// @ preserves Mem()
	// @ requires len(targets) > 0
	// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ requires forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> acc(&targets[i], _)
	// @ requires encrypted ==> forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> cipherBacked(targets[i])
	mkfsBtrfs(encrypted bool, options []string, targets []string) error
}

// errPlain refuses to store data without the encryption that was chosen. The
// contracts prove that it is never reached; it guards a build without them.
var errPlain = errors.New("refusing to create unencrypted storage: setup reviewed encrypted storage")

/*@
// cipherBacked holds for a device whose content the kernel encrypts before it
// reaches a disk. Only a successful openLUKS establishes it.
ghost
decreases _
pure func cipherBacked(path string) bool
@*/

type osHost struct{ backend storageplanrule.Backend }

/*@
pred (h osHost) Mem() { true }

pred (h osHost) Checked(disks []device) {
	diskcheck.CheckedUpTo(disks, len(disks))
}

ghost
requires acc(diskcheck.Readable(disks), _) && 0 <= i && i < len(disks)
decreases
pure func pathAt(disks []device, i int) string {
	return unfolding acc(diskcheck.Readable(disks), _) in disks[i].Path
}

osHost implements host
@*/

// @ preserves h.Mem()
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires stdin != nil ==> acc(stdin, _) && (*stdin).Inner().Mem()
// @ ensures stdin != nil ==> acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
func (h osHost) run(stdin *secret.Payload, name string, args ...string) (output []byte, err error) {
	return command(stdin, name, []string(args))
}

// @ preserves h.Mem()
// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
func (h osHost) signatures() (output []byte, err error) {
	args := []string{"-o", "export"}
	output, code, err := capture(nil, "blkid", args)
	if err != nil {
		return nil, err
	}
	// Exit status 2 says that no device has a known signature.
	if code != 0 && code != 2 {
		return nil, fmt.Errorf("blkid: exit status %d", code)
	}
	return output, nil
}

// @ preserves h.Mem()
// @ requires acc(diskcheck.Readable(disks), _)
// @ ensures acc(diskcheck.Readable(disks), _)
// @ ensures err == nil ==> h.Checked(disks)
func (h osHost) verify(disks []device) (err error) {
	backend := h.backend
	if backend == storageplanrule.Backend("") {
		backend = storageplanrule.ZFS
	}
	err = diskcheck.Verify(backend, disks)
	// @ ghost if err == nil {
	// @     fold h.Checked(disks)
	// @ }
	return err
}

// @ preserves h.Mem()
// @ requires 0 <= index && index < len(disks)
// @ requires acc(diskcheck.Readable(disks), _)
// @ requires h.Checked(disks)
func (h osHost) wipe(disks []device, index int) error {
	// @ unfold acc(diskcheck.Readable(disks), _)
	_, err := command(nil, "wipefs", []string{"--all", "--", disks[index].Path})
	return err
}

// @ preserves h.Mem()
// @ requires len(disks) > 0
// @ requires acc(diskcheck.Readable(disks), _)
// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ requires h.Checked(disks)
func (h osHost) create(options []string, disks []device) error {
	_, err := command(nil, "zpool", createArgs(options, disks))
	return err
}

// @ preserves h.Mem()
// @ requires 0 <= index && index < len(disks)
// @ requires acc(diskcheck.Readable(disks), _)
// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ requires stdin != nil && acc(stdin, _) && (*stdin).Inner().Mem()
// @ requires h.Checked(disks)
// @ ensures acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
func (h osHost) luksFormat(stdin *secret.Payload, options []string, disks []device, index int) error {
	args := make([]string, len(options)+1)
	// @ invariant forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ invariant len(args) == len(options)+1
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
	// @ invariant 0 <= oi && oi <= len(options)
	// @ decreases len(options) - oi
	//lint:ignore S1001 explicit loop keeps Gobra slice permissions linear
	for oi := 0; oi < len(options); oi++ {
		args[oi] = options[oi]
	}
	// @ unfold acc(diskcheck.Readable(disks), _)
	args[len(options)] = disks[index].Path
	_, err := command(stdin, "cryptsetup", args)
	return err
}

// openLUKS is trusted for one fact: when "cryptsetup open" succeeds, the mapper
// device encrypts. The VM tests check it on the disks.
//
// @ trusted
// @ preserves h.Mem()
// @ requires stdin != nil && acc(stdin, _) && (*stdin).Inner().Mem()
// @ ensures acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
// @ ensures err == nil ==> cipherBacked(path)
func (h osHost) openLUKS(stdin *secret.Payload, disk, mapper string) (path string, err error) {
	_, err = command(stdin, "cryptsetup", []string{"open", "--type", "luks2", "--key-file", "-", "--keyfile-size", "64", "--", disk, mapper})
	return "/dev/mapper/" + mapper, err
}

// @ preserves h.Mem()
// @ requires !encrypted
func (h osHost) createPlainDataset(encrypted bool, dataset, root string) error {
	if encrypted {
		return errPlain
	}
	// A pool of another system passes on its own encryption and rights.
	_, err := command(nil, "zfs", []string{"create", "-p", "-o", "encryption=off", "-o", "atime=off", "-o", "xattr=sa",
		"-o", "acltype=posixacl", "-o", "mountpoint=" + root, dataset})
	return err
}

// @ preserves h.Mem()
// @ requires len(targets) > 0
// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ requires forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> acc(&targets[i], _)
// @ requires encrypted ==> forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> cipherBacked(targets[i])
func (h osHost) mkfsBtrfs(encrypted bool, options []string, targets []string) error {
	args := make([]string, len(options)+len(targets))
	// @ invariant forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ invariant len(args) == len(options)+len(targets)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
	// @ invariant 0 <= oi && oi <= len(options)
	// @ decreases len(options) - oi
	//lint:ignore S1001 explicit loop keeps Gobra slice permissions linear
	for oi := 0; oi < len(options); oi++ {
		args[oi] = options[oi]
	}
	// @ invariant forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> acc(&targets[i], _)
	// @ invariant len(args) == len(options)+len(targets)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
	// @ invariant 0 <= ti && ti <= len(targets)
	// @ decreases len(targets) - ti
	for ti := 0; ti < len(targets); ti++ {
		if encrypted && !strings.HasPrefix(targets[ti], "/dev/mapper/nas-") {
			return errPlain
		}
		args[len(options)+ti] = targets[ti]
	}
	_, err := command(nil, "mkfs.btrfs", args)
	return err
}

// createArgs is "create", the options, then exactly the paths of disks.
//
// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ requires acc(diskcheck.Readable(disks), _)
// @ ensures forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ ensures acc(diskcheck.Readable(disks), _)
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
// @ ensures len(args) == 1+len(options)+len(disks) && args[0] == "create"
// @ ensures forall i int :: { &args[i] } 1+len(options) <= i && i < len(args) ==> args[i] == pathAt(disks, i-1-len(options))
// @ decreases
func createArgs(options []string, disks []device) (args []string) {
	first := 1 + len(options)
	args = make([]string, first+len(disks))
	args[0] = "create"
	// @ invariant forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ invariant len(args) == first+len(disks) && first == 1+len(options)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
	// @ invariant args[0] == "create"
	// @ invariant 0 <= oi && oi <= len(options)
	// @ decreases len(options) - oi
	for oi := 0; oi < len(options); oi++ {
		args[1+oi] = options[oi]
	}
	// @ invariant forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ invariant acc(diskcheck.Readable(disks), _)
	// @ invariant len(args) == first+len(disks) && first == 1+len(options)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
	// @ invariant args[0] == "create"
	// @ invariant 0 <= di && di <= len(disks)
	// @ invariant forall i int :: { &args[i] } first <= i && i < first+di ==> args[i] == pathAt(disks, i-first)
	// @ decreases len(disks) - di
	for di := 0; di < len(disks); di++ {
		// @ ghost path := pathAt(disks, di)
		// @ unfold acc(diskcheck.Readable(disks), _)
		args[first+di] = disks[di].Path
		// @ assert args[first+di] == path
	}
	return args
}

// @ requires stdin != nil ==> acc(stdin, _) && (*stdin).Inner().Mem()
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures stdin != nil ==> acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
func command(stdin *secret.Payload, name string, args []string) (output []byte, err error) {
	output, code, err := capture(stdin, name, args)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("%s %v: exit status %d", name, args, code)
	}
	return output, nil
}

// capture is command for a caller that knows what the exit statuses mean.
//
// @ requires stdin != nil ==> acc(stdin, _) && (*stdin).Inner().Mem()
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures stdin != nil ==> acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
func capture(stdin *secret.Payload, name string, args []string) (output []byte, code int, err error) {
	words := make([]cmdexec.Arg, len(args))
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ invariant len(words) == len(args)
	// @ invariant forall j int :: { &words[j] } 0 <= j && j < len(words) ==> acc(&words[j])
	// @ invariant 0 <= i && i <= len(args)
	// @ invariant forall j int :: { words[j] } 0 <= j && j < i ==> words[j] != nil && words[j].ArgValid()
	// @ decreases len(args) - i
	for i := 0; i < len(args); i++ {
		words[i] = cmdexec.Word(args[i])
	}
	cmd := cmdexec.New(cmdexec.Program(name), words...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit)
	if stdin != nil {
		// The runner destroys its stdin payload after each command.
		cmd = cmd.WithStdin(secret.Exact(*stdin))
	}
	outcome, err := cmdexec.NewOS().Run(context.Background(), cmd)
	// @ unfold cmd.Inv()
	if err != nil {
		return nil, 0, fmt.Errorf("%s %v: %w", name, args, err)
	}
	return outcome.Stdout, outcome.Code, nil
}

// @ ensures res ==> syspath.CleanSpec(path) && strings.HasPrefix(path, prefix)
// @ decreases
func cleanUnder(path, prefix string) (res bool) {
	_, err := syspath.NewAbs(path)
	return err == nil && strings.HasPrefix(path, prefix)
}

// @ requires forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ ensures forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ ensures err == nil && len(p.Devices) == 0 ==> !p.WipeDevices && p.Topology == "" && p.Ashift == 0
// @ ensures err == nil && len(p.Devices) > 0 ==> 9 <= p.Ashift && p.Ashift <= 16
// @ ensures err == nil && len(p.Devices) > 0 ==> (p.Topology == "single" ==> len(p.Devices) == 1)
// @ ensures err == nil ==> forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> syspath.CleanSpec(p.Devices[i].Path) && strings.HasPrefix(p.Devices[i].Path, "/dev/") && strings.HasPrefix(p.Devices[i].SysPath, "/sys/devices/") && !diskcheck.VirtualDisk(p.Devices[i]) && p.Devices[i].MajorMinor != "" && p.Devices[i].DiskSeq != "" && p.Devices[i].Size != ""
// @ ensures err == nil ==> forall i, j int :: { &p.Devices[i], &p.Devices[j] } 0 <= j && j < i && i < len(p.Devices) ==> p.Devices[i].MajorMinor != p.Devices[j].MajorMinor && p.Devices[i].SysPath != p.Devices[j].SysPath && !strings.HasPrefix(p.Devices[i].SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, p.Devices[i].SysPath+"/")
func (p plan) validate(backend storageplanrule.Backend) (err error) {
	if backend == storageplanrule.Backend("") {
		backend = storageplanrule.ZFS
	}
	if len(p.Devices) == 0 {
		if p.WipeDevices || p.Topology != "" || p.Ashift != 0 {
			return errors.New("invalid existing-pool plan")
		}
		return nil
	}
	if storageplanrule.BackendLayout(backend, p.Topology) != storageplanrule.PoolAllowed {
		return fmt.Errorf("topology %q is refused for storage backend %s", p.Topology, backend)
	}
	minimum := setuprule.MinimumDevices(p.Topology)
	if minimum == 0 || len(p.Devices) < minimum || (p.Topology == "single" && len(p.Devices) != 1) || p.Ashift < 9 || p.Ashift > 16 {
		return errors.New("invalid pool topology, device count, or ashift")
	}
	// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
	// @ invariant 0 <= di && di <= len(p.Devices)
	// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < di ==> syspath.CleanSpec(p.Devices[i].Path) && strings.HasPrefix(p.Devices[i].Path, "/dev/") && strings.HasPrefix(p.Devices[i].SysPath, "/sys/devices/") && !diskcheck.VirtualDisk(p.Devices[i]) && p.Devices[i].MajorMinor != "" && p.Devices[i].DiskSeq != "" && p.Devices[i].Size != ""
	// @ invariant forall i, j int :: { &p.Devices[i], &p.Devices[j] } 0 <= j && j < i && i < di ==> p.Devices[i].MajorMinor != p.Devices[j].MajorMinor && p.Devices[i].SysPath != p.Devices[j].SysPath && !strings.HasPrefix(p.Devices[i].SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, p.Devices[i].SysPath+"/")
	// @ decreases len(p.Devices) - di
	for di := 0; di < len(p.Devices); di++ {
		disk := p.Devices[di]
		if !cleanUnder(disk.Path, "/dev/") || !cleanUnder(disk.SysPath, "/sys/devices/") || diskcheck.VirtualDisk(disk) ||
			disk.MajorMinor == "" || disk.DiskSeq == "" || disk.Size == "" {
			return fmt.Errorf("invalid device identity for %q", disk.Path)
		}
		// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
		// @ invariant 0 <= pj && pj <= di
		// @ invariant forall j int :: { &p.Devices[j] } 0 <= j && j < pj ==> disk.MajorMinor != p.Devices[j].MajorMinor && disk.SysPath != p.Devices[j].SysPath && !strings.HasPrefix(disk.SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, disk.SysPath+"/")
		// @ decreases di - pj
		for pj := 0; pj < di; pj++ {
			previous := p.Devices[pj]
			if disk.MajorMinor == previous.MajorMinor || disk.SysPath == previous.SysPath ||
				strings.HasPrefix(disk.SysPath, previous.SysPath+"/") ||
				strings.HasPrefix(previous.SysPath, disk.SysPath+"/") {
				return fmt.Errorf("overlapping devices %s and %s", previous.Path, disk.Path)
			}
		}
	}
	return nil
}

// @ requires forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i], _)
// @ decreases
func listed(output []byte, name string) bool {
	lines := strings.Split(string(output), "\n")
	// @ invariant forall i int :: { &lines[i] } 0 <= i && i < len(lines) ==> acc(&lines[i])
	// @ decreases len(lines) - li
	for _, line := range lines /*@ with li @*/ {
		if line == name {
			return true
		}
	}
	return false
}

// poolPresent reports whether the pool is imported.
//
// @ requires target != nil && target.Mem()
// @ ensures target.Mem()
func poolPresent(pool string, target host) (present bool, err error) {
	pools, err := target.run(nil, "zpool", "list", "-H", "-o", "name")
	if err != nil {
		return false, err
	}
	return listed(pools, pool), nil
}

// applyPlan creates or adopts the pool, then the managed dataset.
//
// @ requires target != nil && target.Mem()
// @ requires forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ requires p.Encrypted ==> password != nil && acc(password, _) && (*password).Inner().Mem()
// @ ensures target.Mem()
// @ ensures p.Encrypted ==> acc(password, _) && *password == old(*password) && (*password).Inner().Mem()
// @ ensures len(p.Devices) == 0 ==> !outcome.CreatedPool
func applyPlan(p plan, cfg settings, password *secret.Payload, target host) (outcome result, err error) {
	if err := p.validate(cfg.backend()); err != nil {
		return outcome, err
	}
	if cfg.backend() == storageplanrule.Btrfs {
		return applyBtrfsPlan(p, cfg, password, target)
	}
	present, err := poolPresent(cfg.Pool, target)
	if err != nil {
		return outcome, err
	}
	if present == (len(p.Devices) != 0) {
		return outcome, errors.New("managed pool presence changed after validation")
	}
	if len(p.Devices) != 0 {
		// @ fold acc(diskcheck.Readable(p.Devices), _)
		if err := createPool(p, cfg.Pool, target); err != nil {
			return outcome, err
		}
		outcome.CreatedPool = true
	}

	outcome.CreatedDataset, err = ensureDataset(p.Encrypted, cfg, password, target)
	return outcome, err
}

// btrfsPoolPresent reports whether any block device already carries a Btrfs or
// LUKS2 header labeled with pool.
//
// @ requires target != nil && target.Mem()
// @ ensures target.Mem()
func btrfsPoolPresent(pool string, target host) (present bool, err error) {
	out, err := target.signatures()
	if err != nil {
		return false, fmt.Errorf("unable to look for a pool on the disks: %w", err)
	}
	entries := storageplanrule.ParseBlkid(string(out))
	// @ invariant 0 <= i && i <= len(entries)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ decreases len(entries) - i
	for i := 0; i < len(entries); i++ {
		if (entries[i].Type == "btrfs" || entries[i].Type == "crypto_LUKS") && entries[i].Label == pool {
			return true, nil
		}
	}
	return false, nil
}

// @ requires target != nil && target.Mem()
// @ requires acc(diskcheck.Readable(devices), _)
// @ requires payload != nil && acc(payload, _) && (*payload).Inner().Mem()
// @ ensures target.Mem()
// @ ensures acc(payload, _) && *payload == old(*payload) && (*payload).Inner().Mem()
func formatLUKSDevices(devices []device, cfg settings, payload *secret.Payload, target host) error {
	luksOpts := []string{
		"luksFormat", "--batch-mode", "--type", "luks2",
		"--cipher", cfg.cipher(), "--key-size", "512",
		"--hash", "sha256", "--pbkdf", "argon2id",
		"--label", cfg.Pool, "--subsystem", "nas-btrfs",
		"--key-file", "-", "--keyfile-size", "64", "--",
	}
	// @ invariant target.Mem()
	// @ invariant acc(diskcheck.Readable(devices), _)
	// @ invariant forall i int :: { &luksOpts[i] } 0 <= i && i < len(luksOpts) ==> acc(&luksOpts[i], _)
	// @ invariant acc(payload, _) && *payload == old(*payload) && (*payload).Inner().Mem()
	// @ invariant 0 <= di && di <= len(devices)
	// @ decreases len(devices) - di
	for di := 0; di < len(devices); di++ {
		if err := target.verify(devices); err != nil {
			return err
		}
		if err := target.luksFormat(payload, luksOpts, devices, di); err != nil {
			return err
		}
	}
	return nil
}

// @ requires target != nil && target.Mem()
// @ requires len(devices) > 0
// @ requires acc(diskcheck.Readable(devices), _)
// @ requires payload != nil && acc(payload, _) && (*payload).Inner().Mem()
// @ ensures target.Mem()
// @ ensures acc(payload, _) && *payload == old(*payload) && (*payload).Inner().Mem()
// @ ensures err == nil ==> len(targets) == len(devices) && len(targets) > 0
// @ ensures err == nil ==> forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> acc(&targets[i])
// @ ensures err == nil ==> forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> cipherBacked(targets[i])
// @ ensures err == nil ==> forall i int :: { &mappers[i] } 0 <= i && i < len(mappers) ==> acc(&mappers[i])
func openLUKSDevices(devices []device, pool string, payload *secret.Payload, target host) (targets, mappers []string, err error) {
	targets = make([]string, len(devices))
	mappers = make([]string, len(devices))
	// @ invariant target.Mem()
	// @ invariant acc(diskcheck.Readable(devices), _)
	// @ invariant acc(payload, _) && *payload == old(*payload) && (*payload).Inner().Mem()
	// @ invariant len(targets) == len(devices)
	// @ invariant len(mappers) == len(devices)
	// @ invariant forall j int :: { &targets[j] } 0 <= j && j < len(targets) ==> acc(&targets[j])
	// @ invariant forall j int :: { &mappers[j] } 0 <= j && j < len(mappers) ==> acc(&mappers[j])
	// @ invariant 0 <= di && di <= len(devices)
	// @ invariant forall j int :: { &targets[j] } 0 <= j && j < di ==> cipherBacked(targets[j])
	// @ decreases len(devices) - di
	for di := 0; di < len(devices); di++ {
		// @ unfold acc(diskcheck.Readable(devices), _)
		devPath := devices[di].Path
		uuidOut, err := target.run(nil, "cryptsetup", "luksUUID", "--", devPath)
		if err != nil {
			return nil, nil, err
		}
		uuid := strings.TrimSpace(string(uuidOut))
		if !storageplanrule.ValidLUKSUUID(uuid) {
			return nil, nil, fmt.Errorf("invalid LUKS2 UUID %q for %s", uuid, devPath)
		}
		mapper := "nas-" + pool + "-" + uuid
		opened, err := target.openLUKS(payload, devPath, mapper)
		if err != nil {
			return nil, nil, err
		}
		targets[di] = opened
		mappers[di] = mapper
	}
	return targets, mappers, nil
}

// prepareEncryptedBtrfs formats every disk with LUKS2 using the storage key
// from KeePassXC (passed only on stdin), opens each mapper, and backs up the
// LUKS2 headers. Formatting happens for all disks before any mapper is opened
// so verify() can enforce O_EXCL before every destructive LUKS format.
//
// @ requires target != nil && target.Mem()
// @ requires len(p.Devices) > 0
// @ requires acc(diskcheck.Readable(p.Devices), _)
// @ requires password != nil && acc(password, _) && (*password).Inner().Mem()
// @ ensures target.Mem()
// @ ensures acc(password, _) && *password == old(*password) && (*password).Inner().Mem()
// @ ensures err == nil ==> len(targets) == len(p.Devices) && len(targets) > 0
// @ ensures err == nil ==> forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> acc(&targets[i])
// @ ensures err == nil ==> forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> cipherBacked(targets[i])
// @ ensures err == nil ==> forall i int :: { &mappers[i] } 0 <= i && i < len(mappers) ==> acc(&mappers[i])
func prepareEncryptedBtrfs(p plan, cfg settings, password *secret.Payload, target host) (targets, mappers []string, err error) {
	rawKey, err := target.run(password, "nas-secrets", "show-storage-key-stdin")
	if err != nil {
		return nil, nil, fmt.Errorf("read storage key from KeePassXC: %w", err)
	}
	keySecret := secret.TrimTrailingNewlines(secret.FromBytes(rawKey))
	key, err := secret.NewHexKey(keySecret, 64, "storage key")
	if err != nil {
		keySecret.Destroy()
		return nil, nil, err
	}
	payload /*@@@*/ := secret.Exact(key)
	err = formatLUKSDevices(p.Devices, cfg, &payload, target)
	if err == nil {
		targets, mappers, err = openLUKSDevices(p.Devices, cfg.Pool, &payload, target)
	}
	payload.Destroy()
	key.Secret().Destroy()
	if err != nil {
		return nil, nil, err
	}
	if _, err := target.run(nil, "nas-storage", "backup-luks-headers"); err != nil {
		return nil, nil, fmt.Errorf("backup LUKS2 headers: %w", err)
	}
	return targets, mappers, nil
}

// @ requires target != nil && target.Mem()
// @ requires acc(diskcheck.Readable(devices), _)
// @ ensures target.Mem()
func wipePlanDevices(devices []device, target host) error {
	// @ invariant target.Mem()
	// @ invariant acc(diskcheck.Readable(devices), _)
	// @ invariant 0 <= di && di <= len(devices)
	// @ decreases len(devices) - di
	for di := 0; di < len(devices); di++ {
		if err := target.verify(devices); err != nil {
			return err
		}
		if err := target.wipe(devices, di); err != nil {
			return err
		}
	}
	return nil
}

// @ requires len(devices) > 0
// @ requires acc(diskcheck.Readable(devices), _)
// @ ensures len(targets) == len(devices) && len(targets) > 0
// @ ensures forall i int :: { &targets[i] } 0 <= i && i < len(targets) ==> acc(&targets[i])
func plainDeviceTargets(devices []device) (targets []string) {
	targets = make([]string, len(devices))
	// @ invariant acc(diskcheck.Readable(devices), _)
	// @ invariant len(targets) == len(devices)
	// @ invariant forall j int :: { &targets[j] } 0 <= j && j < len(targets) ==> acc(&targets[j])
	// @ invariant 0 <= di && di <= len(devices)
	// @ decreases len(devices) - di
	for di := 0; di < len(devices); di++ {
		// @ unfold acc(diskcheck.Readable(devices), _)
		targets[di] = devices[di].Path
	}
	return targets
}

// @ requires target != nil && target.Mem()
// @ ensures target.Mem()
func createBtrfsSubvolumes(target host, firstTarget, subvol string) error {
	tmpOut, err := target.run(nil, "mktemp", "-d", "/run/nas-btrfs-setup.XXXXXX")
	if err != nil {
		return err
	}
	tmpDir := strings.TrimSpace(string(tmpOut))
	if _, err := target.run(nil, "mount", "-t", "btrfs", "-o", "rw,subvolid=5", "--", firstTarget, tmpDir); err != nil {
		_, _ = target.run(nil, "rmdir", "--", tmpDir)
		return err
	}
	subvolDir := tmpDir + "/" + subvol
	_, subErr := target.run(nil, "btrfs", "subvolume", "create", subvolDir)
	if subErr == nil {
		// The storage worker's private umask must not restrict traversal of the NAS root.
		_, subErr = target.run(nil, "install", "-d", "-m", "0755", "--", subvolDir)
	}
	if subErr == nil {
		_, subErr = target.run(nil, "btrfs", "subvolume", "create", subvolDir+"/.snapshots")
	}
	if subErr == nil {
		_, subErr = target.run(nil, "install", "-d", "-m", "0755", "--", subvolDir+"/.snapshots")
	}
	_, umountErr := target.run(nil, "umount", "--", tmpDir)
	_, _ = target.run(nil, "rmdir", "--", tmpDir)
	if subErr != nil {
		return subErr
	}
	return umountErr
}

// @ requires target != nil && target.Mem()
// @ requires forall j int :: { &mappers[j] } 0 <= j && j < len(mappers) ==> acc(&mappers[j], _)
// @ ensures target.Mem()
func finishBtrfsPool(encrypted bool, cfg settings, firstTarget, subvol string, mappers []string, target host) error {
	if encrypted {
		// Leave encrypted pools locked so setup unlocks via nas-storage-unlock.service.
		// @ invariant target.Mem()
		// @ invariant forall j int :: { &mappers[j] } 0 <= j && j < len(mappers) ==> acc(&mappers[j], _)
		// @ invariant 0 <= mi && mi <= len(mappers)
		// @ decreases len(mappers) - mi
		for mi := 0; mi < len(mappers); mi++ {
			if _, err := target.run(nil, "cryptsetup", "close", "--", mappers[mi]); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := target.run(nil, "install", "-d", "-m", "0755", cfg.Root); err != nil {
		return err
	}
	mountOpts := "rw,noatime,compress=zstd,space_cache=v2,subvol=" + subvol
	if _, err := target.run(nil, "mount", "-t", "btrfs", "-o", mountOpts, "--", firstTarget, cfg.Root); err != nil {
		return err
	}
	_, err := target.run(nil, "nas-storage", "mount-check")
	return err
}

// applyBtrfsPlan creates or adopts a Btrfs pool with optional per-disk LUKS2
// encryption. Every wipe and every LUKS format is preceded by a fresh device
// identity check; LUKS keys arrive only via stdin and never touch argv or disk.
//
// @ requires target != nil && target.Mem()
// @ requires forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ requires p.Encrypted ==> password != nil && acc(password, _) && (*password).Inner().Mem()
// @ ensures target.Mem()
// @ ensures p.Encrypted ==> acc(password, _) && *password == old(*password) && (*password).Inner().Mem()
// @ ensures len(p.Devices) == 0 ==> !outcome.CreatedPool
func applyBtrfsPlan(p plan, cfg settings, password *secret.Payload, target host) (outcome result, err error) {
	present, err := btrfsPoolPresent(cfg.Pool, target)
	if err != nil {
		return outcome, err
	}
	if present == (len(p.Devices) != 0) {
		return outcome, errors.New("managed pool presence changed after validation")
	}
	if len(p.Devices) == 0 {
		if !p.Encrypted {
			if _, err := target.run(nil, "nas-storage", "mount-check"); err != nil {
				return outcome, err
			}
		} else {
			_, _ = target.run(nil, "nas-storage", "backup-luks-headers")
		}
		return outcome, nil
	}
	if len(cfg.Pool)+1 >= len(cfg.Dataset) {
		return outcome, errors.New("invalid managed Btrfs subvolume")
	}
	subvol := cfg.Dataset[len(cfg.Pool)+1:]
	metaProfile := storageplanrule.BtrfsMetadataProfile(p.Topology, len(p.Devices))
	if metaProfile == "" {
		return outcome, errors.New("no valid Btrfs metadata profile for layout")
	}
	// @ fold acc(diskcheck.Readable(p.Devices), _)
	if p.WipeDevices {
		if err := wipePlanDevices(p.Devices, target); err != nil {
			return outcome, err
		}
	}
	var targets, mappers []string
	if p.Encrypted {
		targets, mappers, err = prepareEncryptedBtrfs(p, cfg, password, target)
		if err != nil {
			return outcome, err
		}
	} else {
		if err := target.verify(p.Devices); err != nil {
			return outcome, err
		}
		targets = plainDeviceTargets(p.Devices)
	}
	mkfsOpts := []string{"-f", "-L", cfg.Pool, "-d", p.Topology, "-m", metaProfile, "--"}
	if err := target.mkfsBtrfs(p.Encrypted, mkfsOpts, targets); err != nil {
		return outcome, err
	}
	outcome.CreatedPool = true
	if err := createBtrfsSubvolumes(target, targets[0], subvol); err != nil {
		return outcome, err
	}
	outcome.CreatedDataset = true
	if err := finishBtrfsPool(p.Encrypted, cfg, targets[0], subvol, mappers, target); err != nil {
		return outcome, err
	}
	return outcome, nil
}

// ensureDataset creates the managed dataset, or accepts an existing one whose
// encryption matches the reviewed choice.
//
// @ requires target != nil && target.Mem()
// @ requires encrypted ==> password != nil && acc(password, _) && (*password).Inner().Mem()
// @ ensures target.Mem()
// @ ensures encrypted ==> acc(password, _) && *password == old(*password) && (*password).Inner().Mem()
func ensureDataset(encrypted bool, cfg settings, password *secret.Payload, target host) (created bool, err error) {
	datasets, err := target.run(nil, "zfs", "list", "-H", "-o", "name", "-r", cfg.Pool)
	if err != nil {
		return false, err
	}
	if listed(datasets, cfg.Dataset) {
		encryption, err := target.run(nil, "zfs", "get", "-H", "-o", "value", "encryption", cfg.Dataset)
		if err != nil {
			return false, err
		}
		if (strings.TrimSpace(string(encryption)) != "off") != encrypted {
			return false, errors.New("the existing managed ZFS dataset does not match the encryption choice reviewed in setup")
		}
	} else {
		if encrypted {
			_, err = target.run(password, "nas-storage", "create-volume")
		} else {
			err = target.createPlainDataset(encrypted, cfg.Dataset, cfg.Root)
		}
		if err != nil {
			return false, err
		}
		created = true
	}
	if !encrypted {
		_, _ = target.run(nil, "zfs", "mount", cfg.Dataset)
		if _, err := target.run(nil, "nas-storage", "mount-check"); err != nil {
			return created, err
		}
	}
	return created, nil
}

// createPool rechecks every device immediately before each wipe and before
// the pool is created on them.
//
// @ requires target != nil && target.Mem()
// @ requires len(p.Devices) > 0
// @ requires acc(diskcheck.Readable(p.Devices), _)
// @ ensures target.Mem()
func createPool(p plan, pool string, target host) error {
	if p.WipeDevices {
		// @ invariant target.Mem()
		// @ invariant acc(diskcheck.Readable(p.Devices), _)
		// @ invariant 0 <= di && di <= len(p.Devices)
		// @ decreases len(p.Devices) - di
		for di := 0; di < len(p.Devices); di++ {
			if err := target.verify(p.Devices); err != nil {
				return err
			}
			if err := target.wipe(p.Devices, di); err != nil {
				return err
			}
		}
	}
	options := []string{"-o", "ashift=" + strconv.Itoa(p.Ashift),
		"-O", "compression=zstd", "-O", "atime=off", "-O", "xattr=sa", "-O", "acltype=posixacl",
		"-O", "mountpoint=none", "-m", "none", pool}
	if p.Topology != "single" && p.Topology != "stripe" {
		options = append( /*@ perm(1/2), @*/ options, p.Topology)
	}
	if err := target.verify(p.Devices); err != nil {
		return err
	}
	if err := target.create(options, p.Devices); err != nil {
		return err
	}
	// The pool exists now, so an optional setting must not fail the step.
	_, _ = target.run(nil, "zpool", "set", "autotrim=on", pool)
	return nil
}

// choice reads a line that must be one of two words.
//
// @ requires reader != nil && reader.Mem()
// @ ensures reader.Mem()
// @ decreases
func choice(reader *lineio.Stdin, yes, no string) (res bool, err error) {
	word, err := reader.PlainLine()
	if err != nil {
		return false, err
	}
	if word != yes && word != no {
		return false, fmt.Errorf("storage plan: expected %s or %s", yes, no)
	}
	return word == yes, nil
}

// number reads the canonical decimal form of 1 to limit.
//
// @ requires reader != nil && reader.Mem()
// @ ensures reader.Mem()
// @ ensures err == nil ==> 1 <= res && res <= limit
// @ decreases
func number(reader *lineio.Stdin, limit int) (res int, err error) {
	text, err := reader.PlainLine()
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > limit || strconv.Itoa(n) != text {
		return 0, fmt.Errorf("storage plan: invalid number %q", text)
	}
	return n, nil
}

// readDisk reads one identity; "-" is the start of a whole disk.
//
// @ requires reader != nil && reader.Mem()
// @ ensures reader.Mem()
// @ decreases
func readDisk(reader *lineio.Stdin) (res device, err error) {
	if res.Path, err = reader.PlainLine(); err != nil {
		return device{}, err
	}
	if res.MajorMinor, err = reader.PlainLine(); err != nil {
		return device{}, err
	}
	if res.SysPath, err = reader.PlainLine(); err != nil {
		return device{}, err
	}
	if res.DiskSeq, err = reader.PlainLine(); err != nil {
		return device{}, err
	}
	if res.Start, err = reader.PlainLine(); err != nil {
		return device{}, err
	}
	if res.Start == "-" {
		res.Start = ""
	}
	if res.Size, err = reader.PlainLine(); err != nil {
		return device{}, err
	}
	return res, nil
}

// readPlan reads one field per line:
//
//	encrypted|unencrypted
//	existing|create
//
// and for create also the topology, ashift, wipe|keep, the number of devices,
// and the path, number, sysfs path, sequence, start and size of each.
//
// @ requires reader != nil && reader.Mem()
// @ ensures reader.Mem()
// @ ensures err == nil ==> forall i int :: { &res.Devices[i] } 0 <= i && i < len(res.Devices) ==> acc(&res.Devices[i])
func readPlan(reader *lineio.Stdin) (res plan, err error) {
	if res.Encrypted, err = choice(reader, "encrypted", "unencrypted"); err != nil {
		return plan{}, err
	}
	create, err := choice(reader, "create", "existing")
	if err != nil || !create {
		return res, err
	}
	if res.Topology, err = reader.PlainLine(); err != nil {
		return plan{}, err
	}
	if res.Ashift, err = number(reader, 16); err != nil {
		return plan{}, err
	}
	if res.WipeDevices, err = choice(reader, "wipe", "keep"); err != nil {
		return plan{}, err
	}
	count, err := number(reader, maxDevices)
	if err != nil {
		return plan{}, err
	}
	disks := make([]device, count)
	// @ invariant reader.Mem()
	// @ invariant len(disks) == count && 0 <= i && i <= count
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < len(disks) ==> acc(&disks[j])
	// @ decreases count - i
	for i := 0; i < count; i++ {
		disk, err := readDisk(reader)
		if err != nil {
			return plan{}, err
		}
		disks[i] = disk
	}
	res.Devices = disks
	return res, nil
}

// @ requires reader != nil && reader.Mem()
// @ requires acc(hardening.DumpsDisabled(), _)
func execute(reader *lineio.Stdin, cfg settings) error {
	p, err := readPlan(reader)
	if err != nil {
		return err
	}
	var password /*@@@*/ secret.Payload
	if p.Encrypted {
		value, err := reader.Line()
		if err != nil {
			return err
		}
		defer value.Destroy()
		password = secret.Lines(value)
		defer password.Destroy()
	}
	if err := reader.ExpectEOF(); err != nil {
		return err
	}
	target := osHost{backend: cfg.backend()}
	// @ fold target.Mem()
	outcome, err := applyPlan(p, cfg, &password, target)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(outcome)
}

const usage = "usage: nas-setup-storage POOL DATASET MOUNTPOINT (reads the validated setup plan on stdin)"

// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j], _)
func processArgs() (res []string) {
	args := os.Args
	// @ os.ArgsMem()
	if len(args) == 0 {
		return nil
	}
	res = args[1:]
	// @ assert forall j int :: { &res[j] } 0 <= j && j < len(res) ==> &res[j] == &args[j+1]
	return res
}

// @ ensures err == nil ==> syspath.CleanSpec(res.Root)
// @ decreases
func newSettings(pool, dataset, root string) (res settings, err error) {
	mountpoint, err := syspath.NewAbs(root)
	if err != nil || mountpoint.IsRoot() || !setuprule.ValidPool(pool) || !setuprule.ValidDataset(dataset, pool) {
		return settings{}, errors.New("invalid managed storage configuration")
	}
	backend := storageplanrule.Backend(os.Getenv("NAS_STORAGE_BACKEND"))
	if backend == storageplanrule.Backend("") {
		backend = storageplanrule.ZFS
	}
	if _, known := storageplanrule.CapabilitiesOf(backend); !known {
		return settings{}, fmt.Errorf("unknown storage backend %q", backend)
	}
	cipher := os.Getenv("NAS_STORAGE_CIPHER")
	if backend == storageplanrule.Btrfs {
		if cipher == "" {
			cipher = "aes-xts-plain64"
		}
		if cipher != "aes-xts-plain64" {
			return settings{}, fmt.Errorf("unsupported LUKS2 cipher %q", cipher)
		}
	}
	return settings{Pool: pool, Dataset: dataset, Root: root, Backend: backend, Cipher: cipher}, nil
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
func run(args []string) (code int) {
	if len(args) == 1 && args[0] == "--help" {
		fmt.Println(usage)
		return 0
	}
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "nas-setup-storage requires root")
		return 1
	}
	cfg, err := newSettings(args[0], args[1], args[2])
	if err == nil {
		err = hardening.DisableDumps()
	}
	if err == nil {
		err = execute(lineio.NewStdin(os.Stdin), cfg)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func main() { os.Exit(run(processArgs())) }
