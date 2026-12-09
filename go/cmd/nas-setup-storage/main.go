// nas-setup-storage applies a first-start storage plan in the host device namespace.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

type device = setuprule.DeviceIdentity

type plan struct {
	Devices     []device `json:"devices"`
	Topology    string   `json:"topology"`
	Ashift      int      `json:"ashift"`
	WipeDevices bool     `json:"wipeDevices"`
	Encrypted   bool     `json:"encrypted"`
}

type settings struct {
	Pool, Dataset, Root string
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
	// @ requires name == "zpool" || name == "zfs" || name == "nas-zfs-create-encrypted-dataset" || name == "nas-zfs-mount-check"
	// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ requires name == "zpool" ==> len(args) > 0 && (args[0] == "list" || args[0] == "set")
	// @ requires name == "zfs" ==> len(args) > 0 && (args[0] == "list" || args[0] == "get" || args[0] == "create" || args[0] == "mount")
	// @ requires stdin != nil ==> name == "nas-zfs-create-encrypted-dataset" && acc(stdin, _) && (*stdin).Inner().Mem()
	// @ ensures stdin != nil ==> acc(stdin, _) && *stdin == old(*stdin) && (*stdin).Inner().Mem()
	// @ ensures forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i])
	run(stdin *secret.Payload, name string, args ...string) (output []byte, err error)

	// @ preserves Mem()
	// @ requires acc(Readable(disks), _)
	// @ ensures acc(Readable(disks), _)
	// @ ensures err == nil ==> Checked(disks)
	verify(disks []device) (err error)

	// @ preserves Mem()
	// @ requires 0 <= index && index < len(disks)
	// @ requires acc(Readable(disks), _)
	// @ requires Checked(disks)
	wipe(disks []device, index int) error

	// @ preserves Mem()
	// @ requires len(disks) > 0
	// @ requires acc(Readable(disks), _)
	// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
	// @ requires Checked(disks)
	create(options []string, disks []device) error
}

type osHost struct{}

/*@
pred (h osHost) Mem() { true }

pred (h osHost) Checked(disks []device) {
	acc(Readable(disks), _) && devicesChecked(disks)
}

// Readable is shared, read-only access to a device list.
pred Readable(disks []device) {
	forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], _)
}

ghost
requires acc(Readable(disks), _) && 0 <= i && i < len(disks)
decreases
pure func pathAt(disks []device, i int) string {
	return unfolding acc(Readable(disks), _) in disks[i].Path
}

// devicesChecked is produced only by verifyDevices.
pred devicesChecked(disks []device)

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
// @ requires acc(Readable(disks), _)
// @ ensures acc(Readable(disks), _)
// @ ensures err == nil ==> h.Checked(disks)
func (h osHost) verify(disks []device) (err error) {
	err = verifyDevices(disks)
	// @ ghost if err == nil {
	// @     fold h.Checked(disks)
	// @ }
	return err
}

// @ preserves h.Mem()
// @ requires 0 <= index && index < len(disks)
// @ requires acc(Readable(disks), _)
// @ requires h.Checked(disks)
func (h osHost) wipe(disks []device, index int) error {
	// @ unfold acc(Readable(disks), _)
	_, err := command(nil, "wipefs", []string{"--all", "--", disks[index].Path})
	return err
}

// @ preserves h.Mem()
// @ requires len(disks) > 0
// @ requires acc(Readable(disks), _)
// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ requires h.Checked(disks)
func (h osHost) create(options []string, disks []device) error {
	_, err := command(nil, "zpool", createArgs(options, disks))
	return err
}

// createArgs is "create", the options, then exactly the paths of disks.
//
// @ requires forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ requires acc(Readable(disks), _)
// @ ensures forall i int :: { &options[i] } 0 <= i && i < len(options) ==> acc(&options[i], _)
// @ ensures acc(Readable(disks), _)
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
	// @ invariant acc(Readable(disks), _)
	// @ invariant len(args) == first+len(disks) && first == 1+len(options)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i])
	// @ invariant args[0] == "create"
	// @ invariant 0 <= di && di <= len(disks)
	// @ invariant forall i int :: { &args[i] } first <= i && i < first+di ==> args[i] == pathAt(disks, i-first)
	// @ decreases len(disks) - di
	for di := 0; di < len(disks); di++ {
		// @ ghost path := pathAt(disks, di)
		// @ unfold acc(Readable(disks), _)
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
		cmd = cmd.WithStdin(*stdin)
	}
	outcome, err := cmdexec.NewOS().Run(context.Background(), cmd)
	// @ unfold cmd.Inv()
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w", name, args, err)
	}
	if !outcome.OK() {
		return nil, fmt.Errorf("%s %v: exit status %d", name, args, outcome.Code)
	}
	return outcome.Stdout, nil
}

// @ requires forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ ensures forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ ensures err == nil && len(p.Devices) == 0 ==> !p.WipeDevices && p.Topology == "" && p.Ashift == 0
// @ ensures err == nil && len(p.Devices) > 0 ==> 9 <= p.Ashift && p.Ashift <= 16
// @ ensures err == nil && len(p.Devices) > 0 ==> (p.Topology == "single" ==> len(p.Devices) == 1)
// @ ensures err == nil ==> forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> strings.HasPrefix(p.Devices[i].SysPath, "/sys/devices/") && p.Devices[i].MajorMinor != "" && p.Devices[i].DiskSeq != "" && p.Devices[i].Size != ""
// @ ensures err == nil ==> forall i, j int :: { &p.Devices[i], &p.Devices[j] } 0 <= j && j < i && i < len(p.Devices) ==> p.Devices[i].MajorMinor != p.Devices[j].MajorMinor && p.Devices[i].SysPath != p.Devices[j].SysPath && !strings.HasPrefix(p.Devices[i].SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, p.Devices[i].SysPath+"/")
func (p plan) validate() (err error) {
	if len(p.Devices) == 0 {
		if p.WipeDevices || p.Topology != "" || p.Ashift != 0 {
			return errors.New("invalid existing-pool plan")
		}
		return nil
	}
	minimums := map[string]int{"single": 1, "stripe": 2, "mirror": 2, "raidz1": 3, "raidz2": 4, "raidz3": 5}
	minimum, ok := minimums[p.Topology]
	if !ok || len(p.Devices) < minimum || (p.Topology == "single" && len(p.Devices) != 1) || p.Ashift < 9 || p.Ashift > 16 {
		return errors.New("invalid pool topology, device count, or ashift")
	}
	// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
	// @ invariant 0 <= di && di <= len(p.Devices)
	// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < di ==> strings.HasPrefix(p.Devices[i].SysPath, "/sys/devices/") && p.Devices[i].MajorMinor != "" && p.Devices[i].DiskSeq != "" && p.Devices[i].Size != ""
	// @ invariant forall i, j int :: { &p.Devices[i], &p.Devices[j] } 0 <= j && j < i && i < di ==> p.Devices[i].MajorMinor != p.Devices[j].MajorMinor && p.Devices[i].SysPath != p.Devices[j].SysPath && !strings.HasPrefix(p.Devices[i].SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, p.Devices[i].SysPath+"/")
	// @ decreases len(p.Devices) - di
	for di := 0; di < len(p.Devices); di++ {
		disk := p.Devices[di]
		if !strings.HasPrefix(filepath.Clean(disk.Path), "/dev/") ||
			strings.Contains("/"+disk.Path+"/", "/../") ||
			!strings.HasPrefix(disk.SysPath, "/sys/devices/") ||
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
	if err := p.validate(); err != nil {
		return outcome, err
	}
	present, err := poolPresent(cfg.Pool, target)
	if err != nil {
		return outcome, err
	}
	if present == (len(p.Devices) != 0) {
		return outcome, errors.New("managed pool presence changed after validation")
	}
	if len(p.Devices) != 0 {
		// @ fold acc(Readable(p.Devices), _)
		if err := createPool(p, cfg.Pool, target); err != nil {
			return outcome, err
		}
		outcome.CreatedPool = true
	}

	outcome.CreatedDataset, err = ensureDataset(p.Encrypted, cfg, password, target)
	return outcome, err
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
			_, err = target.run(password, "nas-zfs-create-encrypted-dataset")
		} else {
			_, err = target.run(nil, "zfs", "create", "-o", "mountpoint="+cfg.Root, cfg.Dataset)
		}
		if err != nil {
			return false, err
		}
		created = true
	}
	if !encrypted {
		_, _ = target.run(nil, "zfs", "mount", cfg.Dataset)
		if _, err := target.run(nil, "nas-zfs-mount-check"); err != nil {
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
// @ requires acc(Readable(p.Devices), _)
// @ ensures target.Mem()
func createPool(p plan, pool string, target host) error {
	if p.WipeDevices {
		// @ invariant target.Mem()
		// @ invariant acc(Readable(p.Devices), _)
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
	_, err := target.run(nil, "zpool", "set", "autotrim=on", pool)
	return err
}

// @ requires reader != nil && reader.Mem()
// @ ensures reader.Mem()
// @ ensures err == nil ==> forall i int :: { &res.Devices[i] } 0 <= i && i < len(res.Devices) ==> acc(&res.Devices[i], _)
func readPlan(reader io.ByteReader) (res plan, err error) {
	var header []byte
	// @ invariant reader.Mem()
	// @ invariant forall i int :: { &header[i] } 0 <= i && i < len(header) ==> acc(&header[i])
	// @ invariant len(header) <= 128*1024
	for len(header) < 128*1024 {
		next, err := reader.ReadByte()
		if err != nil {
			return plan{}, errors.New("expected one bounded JSON storage plan")
		}
		if next == '\n' {
			break
		}
		header = append( /*@ perm(1/2), @*/ header, next)
	}
	if len(header) == 128*1024 || !bytes.HasPrefix(bytes.TrimSpace(header), []byte("{")) {
		return plan{}, errors.New("expected one bounded JSON storage plan")
	}

	p, err := decodePlan(header)
	if err != nil {
		return plan{}, err
	}
	return p, p.validate()
}

// decodePlan decodes exactly one object. The json stub cannot describe the
// decoded fields, so the contract grants no knowledge of them.
//
// @ trusted
// @ requires forall i int :: { &header[i] } 0 <= i && i < len(header) ==> acc(&header[i], _)
// @ ensures forall i int :: { &res.Devices[i] } 0 <= i && i < len(res.Devices) ==> acc(&res.Devices[i])
// @ decreases _
func decodePlan(header []byte) (res plan, err error) {
	decoder := json.NewDecoder(bytes.NewReader(header))
	decoder.DisallowUnknownFields()
	var p plan
	if err := decoder.Decode(&p); err != nil {
		return plan{}, errors.New("invalid storage plan")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return plan{}, errors.New("unexpected data after storage plan")
	}
	return p, nil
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
	target := osHost{}
	// @ fold target.Mem()
	outcome, err := applyPlan(p, cfg, &password, target)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(outcome)
}

// main validates argv and the effective uid, then disables dumps before any
// stdin read; os.Args is a global whose repeated reads Gobra cannot relate.
//
// @ trusted
func main() {
	const usage = "usage: nas-setup-storage POOL DATASET MOUNTPOINT (reads the validated setup plan on stdin)"
	if len(os.Args) == 2 && os.Args[1] == "--help" {
		fmt.Println(usage)
		return
	}
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "nas-setup-storage requires root")
		os.Exit(1)
	}
	cfg := settings{Pool: os.Args[1], Dataset: os.Args[2], Root: os.Args[3]}
	if strings.HasPrefix(cfg.Pool, "-") || strings.Contains(cfg.Pool, "/") || cfg.Pool == "" ||
		!strings.HasPrefix(cfg.Dataset, cfg.Pool+"/") || !filepath.IsAbs(cfg.Root) {
		fmt.Fprintln(os.Stderr, "invalid managed ZFS configuration")
		os.Exit(1)
	}
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := execute(lineio.NewStdin(os.Stdin), cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
