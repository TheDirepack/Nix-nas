package storage

import (
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/diskcheck"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Device is one disk or partition of the host.
type Device struct {
	Path string `json:"path"`
	// StablePath names the disk by model and serial and survives a reboot; it
	// is Path for a disk without such a name.
	StablePath string `json:"stablePath"`
	Identity   string `json:"identity"`
	Type       string `json:"type"`
	// Parent is the Identity of the device that contains this one.
	Parent string  `json:"-"`
	Size   *uint64 `json:"size"`
	Model  string  `json:"model"`
	Serial string  `json:"serial"`
	// Available is false for a device that is mounted, swap, read-only, below a
	// mapping or RAID, or that contains such a device. An imported pool does not
	// show here.
	Available bool `json:"available"`
	// Refusal says why the storage backend cannot use the disk at all.
	Refusal string `json:"refusal,omitempty"`
	// Contents are the filesystems and the like that were found on a disk.
	Contents []string `json:"contents,omitempty"`
}

type lsblkNode struct {
	Path        string      `json:"path"`
	IDLink      *string     `json:"id-link"`
	MajMin      string      `json:"maj:min"`
	Type        string      `json:"type"`
	Mountpoints []*string   `json:"mountpoints"`
	Size        *uint64     `json:"size"`
	Model       *string     `json:"model"`
	Serial      *string     `json:"serial"`
	RO          bool        `json:"ro"`
	FSType      *string     `json:"fstype"`
	Label       *string     `json:"label"`
	Children    []lsblkNode `json:"children"`
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// contents lists what is on the device and its partitions.
func (n lsblkNode) contents(found []string) []string {
	if kind := text(n.FSType); kind != "" {
		if label := text(n.Label); label != "" {
			kind += " (" + label + ")"
		}
		found = append(found, kind)
	}
	for _, child := range n.Children {
		found = child.contents(found)
	}
	return found
}

func isMajorMinor(value string) bool {
	major, minor, found := strings.Cut(value, ":")
	digits := func(s string) bool {
		return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	}
	return found && digits(major) && digits(minor)
}

// swapDevices has the paths and numbers of the devices that hold swap space.
func (b Backend) swapDevices() (map[string]bool, error) {
	out, err := b.answer("cat", "/proc/swaps")
	if err != nil {
		return nil, err
	}
	header, rows, _ := strings.Cut(out, "\n")
	if !strings.HasPrefix(header, "Filename") {
		return nil, errors.New("missing swap header")
	}
	found := map[string]bool{}
	for line := range strings.Lines(rows) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		found[fields[0]] = true
		number, err := DeviceNumber(fields[0])
		// A swap file, and a name that the kernel escaped, is not a device.
		if err == nil {
			found[number] = true
		} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errNotBlock) {
			return nil, err
		}
	}
	return found, nil
}

// Devices lists the block devices with the zone models below root.
func (b Backend) Devices(root string) ([]Device, error) {
	out, err := b.answer("lsblk", "--json", "--bytes", "--paths", "--tree", "--output",
		"PATH,ID-LINK,MAJ:MIN,TYPE,MOUNTPOINTS,SIZE,MODEL,SERIAL,RO,FSTYPE,LABEL")
	if err != nil {
		return nil, err
	}
	var document struct {
		BlockDevices []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(out), &document); err != nil {
		return nil, err
	}
	if len(document.BlockDevices) == 0 {
		return nil, errors.New("missing blockdevices")
	}
	swaps, err := b.swapDevices()
	if err != nil {
		return nil, err
	}
	unsafe := map[string]bool{}
	var rows []Device
	var visit func(node lsblkNode, parents []string, ancestorInUse bool) error
	visit = func(node lsblkNode, parents []string, ancestorInUse bool) error {
		if !isMajorMinor(node.MajMin) {
			return errors.New("invalid device identity")
		}
		if node.Path == "" || node.Type == "" || node.Mountpoints == nil {
			return errors.New("invalid device mount information")
		}
		chain := append(slices.Clone(parents), node.MajMin)
		row := Device{
			Path: node.Path, StablePath: node.Path, Identity: node.MajMin, Type: node.Type, Size: node.Size,
			Model: text(node.Model), Serial: text(node.Serial), Contents: node.contents(nil),
		}
		if len(parents) != 0 {
			row.Parent = parents[len(parents)-1]
		}
		if link := text(node.IDLink); link != "" {
			row.StablePath = "/dev/disk/by-id/" + link
		}
		rows = append(rows, row)
		mounted := slices.ContainsFunc(node.Mountpoints, func(mount *string) bool { return text(mount) != "" })
		inUse := ancestorInUse || mounted || swaps[node.Path] || swaps[node.MajMin] || node.RO ||
			(node.Type != "disk" && node.Type != "part" && node.Type != "loop")
		if inUse {
			for _, item := range chain {
				unsafe[item] = true
			}
		}
		for _, child := range node.Children {
			if err := visit(child, chain, inUse); err != nil {
				return err
			}
		}
		return nil
	}
	for _, disk := range document.BlockDevices {
		if err := visit(disk, nil, false); err != nil {
			return nil, err
		}
	}
	for i := range rows {
		if diskcheck.UnsupportedMedia(rows[i].Identity) {
			rows[i].Refusal = "floppy and optical drives cannot be used for a pool"
			continue
		}
		rows[i].Available = !unsafe[rows[i].Identity]
		// A disk whose zone model cannot be read is refused as unknown.
		zones, _ := ReadZones(root, rows[i].Identity)
		rows[i].Refusal = Explain(storageplanrule.AllowDisk(b.name, zones))
	}
	return rows, nil
}
