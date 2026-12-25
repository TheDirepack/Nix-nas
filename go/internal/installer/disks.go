package installer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/installrule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

const byID = "/dev/disk/by-id/"

// disk is a whole disk with the texts that only the operator reads.
type disk struct {
	installrule.Disk
	// node is the kernel's current name. Nothing is written through it.
	node string
	// parts are the nodes of its partitions.
	parts    []string
	model    string
	contents string
}

type lsblkNode struct {
	Path        string      `json:"path"`
	IDLink      string      `json:"id-link"`
	Number      string      `json:"maj:min"`
	Type        string      `json:"type"`
	Mountpoints []string    `json:"mountpoints"`
	Model       string      `json:"model"`
	Serial      string      `json:"serial"`
	ReadOnly    bool        `json:"ro"`
	Children    []lsblkNode `json:"children"`
}

// probe asks the kernel about one device: its number and whether something
// claims it. Tests replace it.
type probe func(path string) (number string, claimed bool, err error)

// probeDevice opens the device exclusively. The kernel refuses that while a
// mounted file system, swap, an imported pool or a mapping holds any part of it.
func probeDevice(path string) (string, bool, error) {
	number, err := storage.DeviceNumber(path)
	if err != nil {
		return "", false, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_EXCL|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EBUSY) {
		return number, true, nil
	}
	if err != nil {
		return "", false, err
	}
	return number, false, unix.Close(fd)
}

// disks lists the whole disks of this machine with everything that decides
// whether one of them can hold the system.
func (i *Installer) disks() ([]disk, error) {
	raw, err := i.run.output("lsblk", "--json", "--bytes", "--paths", "--tree",
		"--output", "PATH,ID-LINK,MAJ:MIN,TYPE,MOUNTPOINTS,MODEL,SERIAL,RO")
	if err != nil {
		return nil, err
	}
	var document struct {
		Devices []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		return nil, fmt.Errorf("read the list of disks: %w", err)
	}
	links := map[string]int{}
	for _, node := range document.Devices {
		links[node.IDLink]++
	}
	var found []disk
	for _, node := range document.Devices {
		if node.Type != "disk" {
			continue
		}
		// Two disks with one name in /dev/disk/by-id cannot be told apart.
		if links[node.IDLink] > 1 {
			node.IDLink = ""
		}
		one, err := i.inspect(node)
		if err != nil {
			// One broken disk or an empty floppy drive must not hide the others.
			// Without a path the rule refuses it.
			one.node, one.contents, one.Device.Path = node.Path, "cannot be read: "+printable(err.Error()), ""
		}
		if one.Sectors > 0 && !strings.HasPrefix(one.Device.SysPath, "/sys/devices/virtual/") {
			found = append(found, one)
		}
	}
	return found, nil
}

func (i *Installer) inspect(node lsblkNode) (disk, error) {
	path := ""
	if node.IDLink != "" {
		path = byID + node.IDLink
	}
	identity, err := storage.ReadIdentity(i.sysBlock, path, node.Number)
	if err != nil {
		return disk{}, err
	}
	sectors, err := strconv.ParseInt(identity.Size, 10, 64)
	if err != nil {
		return disk{}, err
	}
	one := disk{node: node.Path, model: printable(node.Model)}
	one.Serial = printable(node.Serial)
	one.Sectors, one.ReadOnly = sectors, node.ReadOnly
	// A model that cannot be read is unknown, and the rule refuses it.
	one.Zones, _ = storage.ReadZones(i.sysBlock, node.Number)
	if sectors == 0 {
		// A card reader without a card. Opening it fails.
		one.Device = identity
		return one, nil
	}
	number, claimed, err := i.probe(node.Path)
	if err != nil {
		return one, err
	}
	if number != node.Number {
		return one, errors.New("the disk changed while it was read")
	}
	if path != "" {
		// The link may name another disk, or udev may not have made it yet.
		if linked, _, err := i.probe(path); err != nil || linked != node.Number {
			identity.Path = ""
		}
	}
	one.Device, one.InUse = identity, claimed
	var visit func(lsblkNode)
	visit = func(part lsblkNode) {
		for _, mount := range part.Mountpoints {
			one.InUse = one.InUse || mount != ""
			one.Medium = one.Medium || mount == "/iso"
		}
		one.InUse = one.InUse || (part.Type != "disk" && part.Type != "part")
		for _, child := range part.Children {
			if child.Type == "part" {
				one.parts = append(one.parts, child.Path)
			}
			visit(child)
		}
	}
	visit(node)
	err = i.signatures(&one)
	return one, err
}

// signatures looks for what the disk and its partitions hold. All signatures
// count: a disk that left a pool can still carry its label.
func (i *Installer) signatures(one *disk) error {
	raw, err := i.run.output("wipefs", append([]string{"--no-act", "--json", "--output", "DEVICE,TYPE,LABEL", one.node}, one.parts...)...)
	if err != nil {
		return err
	}
	var document struct {
		Signatures []struct {
			Type  string `json:"type"`
			Label string `json:"label"`
		} `json:"signatures"`
	}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &document); err != nil {
			return fmt.Errorf("read the signatures: %w", err)
		}
	}
	var contents []string
	seen := map[string]bool{}
	for _, signature := range document.Signatures {
		one.Medium = one.Medium || signature.Type == "iso9660"
		one.Member = one.Member || installrule.PoolMember(signature.Type)
		text := printable(signature.Type)
		if signature.Label != "" {
			text += " " + strconv.Quote(printable(signature.Label))
		}
		if !seen[text] {
			seen[text] = true
			contents = append(contents, text)
		}
	}
	one.contents = strings.Join(contents, ", ")
	if one.contents == "" {
		one.contents = "nothing recognized"
	}
	return nil
}

// printable keeps texts of a disk from steering the terminal.
func printable(text string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, text))
}

func (d disk) size() string {
	return fmt.Sprintf("%.1f GB", float64(d.Sectors)*512/1e9)
}

func verdictText(verdict installrule.Verdict) string {
	switch verdict {
	case installrule.Usable:
		return "can be used"
	case installrule.NeedsPoolConsent:
		return "belongs to a storage pool, an array or a volume group"
	case installrule.IsMedium:
		return "not available: holds an installer image"
	case installrule.IsInUse:
		return "not available: in use"
	case installrule.IsReadOnly:
		return "not available: read-only"
	case installrule.IsZoned:
		return "not available: a host-managed SMR disk, or of an unknown kind"
	case installrule.IsTooSmall:
		return fmt.Sprintf("not available: smaller than %d GiB", installrule.MinimumSectors/(1<<21))
	case installrule.HasNoStableName:
		return "not available: cannot be read, or reports no unique serial number"
	}
	return "not available"
}

// partitions of the system disk, by firmware.
type layout struct{ boot, root string }

// erase gives the disk its new layout. It accepts only an authorized disk.
func (i *Installer) erase(target installrule.Target, parts []string, uefi bool) (layout, error) {
	device := target.Device().Path
	// The labels of a pool are at both ends of a partition and would survive a
	// new file system in the same place.
	if err := i.run.show("wipefs", append(append([]string{"--all", "--force"}, parts...), device)...); err != nil {
		return layout{}, err
	}
	script := []string{"--script", device, "mklabel", "gpt"}
	if uefi {
		script = append(script, "mkpart", "ESP", "fat32", "1MiB", "1GiB", "set", "1", "esp", "on", "mkpart", "nixos", "ext4", "1GiB", "100%")
	} else {
		// Some firmware boots only from a disk with an active partition.
		script = append(script, "disk_set", "pmbr_boot", "on",
			"mkpart", "bios", "1MiB", "2MiB", "set", "1", "bios_grub", "on", "mkpart", "nixos", "ext4", "2MiB", "100%")
	}
	if err := i.run.show("parted", script...); err != nil {
		return layout{}, err
	}
	made := layout{boot: device + "-part1", root: device + "-part2"}
	if err := i.run.show("udevadm", "settle", "--timeout=30"); err != nil {
		return layout{}, err
	}
	for _, part := range []string{made.boot, made.root} {
		if err := i.run.show("udevadm", "wait", "--timeout=30", part); err != nil {
			return layout{}, err
		}
		if err := i.run.show("wipefs", "--all", "--force", part); err != nil {
			return layout{}, err
		}
	}
	if uefi {
		if err := i.run.show("mkfs.fat", "-F", "32", "-n", "BOOT", made.boot); err != nil {
			return layout{}, err
		}
	}
	if err := i.run.show("mkfs.ext4", "-q", "-F", "-L", "nixos", made.root); err != nil {
		return layout{}, err
	}
	// mount and nixos-generate-config find the new file systems through udev.
	return made, i.run.show("udevadm", "trigger", "--settle", made.boot, made.root)
}

// observe reads the chosen disk again. A disk that is gone equals no other.
func (i *Installer) observe(chosen disk) (disk, error) {
	all, err := i.disks()
	if err != nil {
		return disk{}, err
	}
	for _, one := range all {
		if one.Device.Path != "" && one.Device.Path == chosen.Device.Path {
			return one, nil
		}
	}
	return disk{}, nil
}

func isUEFI() bool {
	_, err := os.Stat("/sys/firmware/efi")
	return err == nil
}
