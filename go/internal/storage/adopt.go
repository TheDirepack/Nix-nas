package storage

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Importable is a pool that is on the disks but not imported.
type Importable struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// Notice is what the backend says about the pool.
	Notice string `json:"notice,omitempty"`
	// UsedElsewhere marks a pool that another system never exported.
	UsedElsewhere bool `json:"usedElsewhere"`
}

// Importable lists the pools that are on the disks but not imported, as after a
// new installation of the system disk.
func (b Backend) Importable() ([]Importable, error) {
	// zpool import without a name only lists, and exits 1 when nothing is
	// available.
	listed, err := b.run("zpool", "import")
	if err != nil {
		return nil, err
	}
	if listed.Code > 1 {
		return nil, fmt.Errorf("Unable to list importable ZFS pools: %s", strings.TrimSpace(listed.Stderr))
	}
	pools := []Importable{}
	action, text := "", (*string)(nil)
	finish := func() {
		if len(pools) != 0 && strings.Contains(action, "'-f' flag") {
			pools[len(pools)-1].UsedElsewhere = true
		}
		action, text = "", nil
	}
	for line := range strings.Lines(listed.Stdout) {
		label, value, found := strings.Cut(strings.TrimSpace(line), ":")
		value = strings.TrimSpace(value)
		switch {
		case strings.HasPrefix(line, "\t"):
			// The text of a label continues on lines with a tab.
			if text != nil {
				*text = strings.TrimSpace(*text + " " + strings.TrimSpace(line))
			}
		case !found:
		case label == "pool":
			finish()
			pools = append(pools, Importable{Name: value})
		case len(pools) == 0:
		case label == "state":
			pools[len(pools)-1].State, text = value, nil
		case label == "status":
			text = &pools[len(pools)-1].Notice
			*text = value
		case label == "action":
			action, text = value, &action
		default:
			text = nil
		}
	}
	finish()
	return pools, nil
}

// Volume is one dataset of a pool that somebody else made.
type Volume struct {
	Name string `json:"name"`
	// Kind is "filesystem" or "volume", which is a block device.
	Kind       string `json:"kind"`
	Used       uint64 `json:"used"`
	MountPoint string `json:"mountPoint"`
	// Key is how an encrypted dataset is unlocked, or empty for a plain one.
	Key string `json:"key,omitempty"`
}

// Inspection is what a pool holds.
type Inspection struct {
	Volumes []Volume `json:"volumes"`
	// Blocking are the features in use that this system can only read.
	Blocking []string `json:"blocking"`
}

// InspectPool imports the pool read-only, reads what it holds and exports it. It
// writes nothing to the disks, so it may override that another system used them.
func (b Backend) InspectPool(pool string) (found Inspection, err error) {
	if _, err := b.answer("zpool", "import", "-N", "-f", "-o", "readonly=on", "-o", "cachefile=none", pool); err != nil {
		return Inspection{}, err
	}
	defer func() {
		if _, exportErr := b.answer("zpool", "export", pool); exportErr != nil {
			err = errors.Join(err, fmt.Errorf("the pool is still imported read-only: %w", exportErr))
		}
	}()
	found = Inspection{Volumes: []Volume{}, Blocking: []string{}}
	properties, err := b.answer("zpool", "get", "-H", "-p", "-o", "property,value", "all", pool)
	if err != nil {
		return Inspection{}, err
	}
	for line := range strings.Lines(properties) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if feature, unsupported := strings.CutPrefix(name, "unsupported@"); unsupported && value != "inactive" {
			found.Blocking = append(found.Blocking, feature)
		}
	}
	volumes, err := b.answer("zfs", "list", "-H", "-p", "-r", "-t", "filesystem,volume",
		"-o", "type,used,mountpoint,encryption,keyformat,name", pool)
	if err != nil {
		return Inspection{}, err
	}
	for line := range strings.Lines(volumes) {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) != 6 {
			return Inspection{}, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		used, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return Inspection{}, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		volume := Volume{Name: fields[5], Kind: fields[0], Used: used, MountPoint: fields[2]}
		if fields[3] != "off" {
			volume.Key = fields[4]
		}
		found.Volumes = append(found.Volumes, volume)
	}
	return found, nil
}

// AdoptPool imports a pool that somebody else made and mounts nothing. It never
// upgrades the features of the pool, so the other system can still read it.
// usedElsewhere overrides that another system never exported the pool.
func (b Backend) AdoptPool(pool string, usedElsewhere bool) error {
	present, err := b.PoolPresent(pool)
	if err != nil {
		return err
	}
	if present {
		readOnly, err := b.answer("zpool", "get", "-H", "-o", "value", "readonly", pool)
		if err != nil || readOnly == "off" {
			return err
		}
		// An inspection that was cut short left it like this.
		if _, err := b.answer("zpool", "export", pool); err != nil {
			return err
		}
	}
	command := []string{"zpool", "import", "-N"}
	if usedElsewhere {
		command = append(command, "-f")
	}
	_, err = b.answer(append(command, pool)...)
	return err
}
