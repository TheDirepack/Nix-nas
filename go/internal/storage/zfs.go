package storage

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// zfs keeps a pool in ZFS.
type zfs struct {
	tools
	programs Programs
}

func (z zfs) listed(program, name string) (bool, error) {
	result, err := z.run(program, "list", "-H", name)
	if err != nil {
		return false, err
	}
	if result.Code == 0 {
		return true, nil
	}
	reason := strings.TrimSpace(result.Stderr)
	if result.Code == 1 && reason == "" || strings.Contains(reason, "no such pool") || strings.Contains(reason, "does not exist") {
		return false, nil
	}
	return false, fmt.Errorf("Unable to tell whether %s exists: %s", name, reason)
}

// PoolPresent reports whether the pool is imported.
func (z zfs) PoolPresent(pool string) (bool, error) { return z.listed("zpool", pool) }

// Pools lists the imported pools.
func (z zfs) Pools() ([]Pool, error) {
	out, err := z.answer("zpool", "list", "-H", "-o", "name,health,capacity")
	if err != nil {
		return nil, err
	}
	pools := []Pool{}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		pool := Pool{Name: fields[0], State: fields[1], UsedPercent: -1}
		switch fields[1] {
		case "ONLINE":
			pool.Condition = Online
		case "DEGRADED":
			pool.Condition = Degraded
		}
		if used, err := strconv.Atoi(strings.TrimSuffix(fields[2], "%")); err == nil {
			pool.UsedPercent = used
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

// ListVolumes reports whether the volumes of the imported pools can be read.
func (z zfs) ListVolumes() error {
	_, err := z.answer("zfs", "list")
	return err
}

// Layout reads the disks of an imported pool. The data needs every group of
// disks, so the weakest group decides about the redundancy.
func (z zfs) Layout(pool string) (Layout, error) {
	status, err := z.status(pool)
	if err != nil {
		return Layout{}, err
	}
	layout := Layout{}
	for _, group := range status[pool].groups() {
		if group.Role == "logs" {
			continue
		}
		if layout.Redundancy == "" || group.redundancy == storageplanrule.NoRedundancy {
			layout.Redundancy = group.redundancy
		}
		for _, member := range group.Members {
			layout.Devices = append(layout.Devices, member.Path)
		}
	}
	if len(layout.Devices) == 0 {
		return Layout{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
	}
	slices.Sort(layout.Devices)
	return layout, nil
}

type vdev struct {
	Name      string          `json:"name"`
	Type      string          `json:"vdev_type"`
	GUID      json.Number     `json:"guid"`
	Path      string          `json:"path"`
	State     string          `json:"state"`
	Needed    uint64          `json:"rep_dev_size"`
	Growth    uint64          `json:"ex_dev_size"`
	Reads     uint64          `json:"read_errors"`
	Writes    uint64          `json:"write_errors"`
	Checksums uint64          `json:"checksum_errors"`
	Vdevs     map[string]vdev `json:"vdevs"`
}

type progress struct {
	Function string `json:"function"`
	State    string `json:"state"`
	Total    uint64 `json:"to_examine"`
	Skipped  uint64 `json:"skipped"`
	Issued   uint64 `json:"issued"`
	ToReflow uint64 `json:"to_reflow"`
	Reflowed uint64 `json:"reflowed"`
}

type poolStatus struct {
	State   string          `json:"state"`
	Status  string          `json:"status"`
	Damaged uint64          `json:"error_count"`
	Vdevs   map[string]vdev `json:"vdevs"`
	Special map[string]vdev `json:"special"`
	Dedup   map[string]vdev `json:"dedup"`
	Logs    map[string]vdev `json:"logs"`
	Scan    progress        `json:"scan_stats"`
	Expand  progress        `json:"raidz_expand_stats"`
}

// status reads the named pools, or all.
func (z zfs) status(pools ...string) (map[string]poolStatus, error) {
	out, err := z.answer(append([]string{"zpool", "status", "-j", "--json-int"}, pools...)...)
	if err != nil {
		return nil, err
	}
	var document struct {
		Pools map[string]poolStatus `json:"pools"`
	}
	if err := json.Unmarshal([]byte(out), &document); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	return document.Pools, nil
}

func (v vdev) members(leaving bool, found []Member) []Member {
	if v.Type == "disk" || v.Type == "file" || v.Type == "missing" {
		return append(found, Member{
			ID: v.GUID.String(), Path: v.Path, State: v.State, Errors: v.Reads + v.Writes + v.Checksums,
			Leaving: leaving, Needed: v.Needed,
		})
	}
	for i, child := range sorted(v.Vdevs) {
		// The new disk is the last of a replacement.
		found = child.members(leaving || v.Type == "replacing" && i+1 < len(v.Vdevs), found)
	}
	return found
}

// sorted orders groups and disks by their names.
func sorted(vdevs map[string]vdev) []vdev {
	found := make([]vdev, 0, len(vdevs))
	for _, name := range slices.Sorted(maps.Keys(vdevs)) {
		found = append(found, vdevs[name])
	}
	return found
}

func (v vdev) group(role string) Group {
	group := Group{Name: v.Name, Role: role, State: v.State, Growth: v.Growth, Members: v.members(false, nil)}
	switch v.Type {
	case "disk", "file", "replacing", "spare":
		group.Layout = "single"
	case "mirror":
		group.Layout = v.Type
	case "raidz":
		// The name of the group is raidz2-0.
		group.Layout, _, _ = strings.Cut(v.Name, "-")
	case "draid":
		group.redundancy = storageplanrule.Parity
		return group
	}
	group.redundancy = storageplanrule.LayoutRedundancy(group.Layout)
	return group
}

func (p poolStatus) groups() []Group {
	var groups []Group
	for _, role := range []struct {
		name  string
		vdevs []vdev
	}{{"special", sorted(p.Special)}, {"dedup", sorted(p.Dedup)}, {"logs", sorted(p.Logs)}} {
		for _, found := range role.vdevs {
			groups = append(groups, found.group(role.name))
		}
	}
	var normal []Group
	for _, root := range p.Vdevs {
		for _, found := range sorted(root.Vdevs) {
			if found.Type != "hole" { // what remains of a removed group
				normal = append(normal, found.group("normal"))
			}
		}
	}
	return append(normal, groups...)
}

// PoolDisks lists the imported pools with their disks.
func (z zfs) PoolDisks() ([]PoolDisks, error) {
	status, err := z.status()
	if err != nil {
		return nil, err
	}
	pools := []PoolDisks{}
	for _, name := range slices.Sorted(maps.Keys(status)) {
		found := status[name]
		pool := PoolDisks{Name: name, State: found.State, Groups: found.groups(), Notice: strings.Join(strings.Fields(found.Status), " "), Damaged: found.Damaged}
		switch {
		case found.Expand.State == "SCANNING":
			pool.Task, pool.Percent = "expansion", percent(found.Expand.Reflowed, found.Expand.ToReflow)
		case found.Scan.Function == "RESILVER" && found.Scan.State == "SCANNING":
			pool.Task, pool.Percent = "resilver", percent(found.Scan.Issued, found.Scan.Total-min(found.Scan.Skipped, found.Scan.Total))
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

// Work names what the imported pools do for hours, or is empty.
func (z zfs) Work() (string, error) {
	status, err := z.status()
	if err != nil {
		return "", err
	}
	for _, name := range slices.Sorted(maps.Keys(status)) {
		switch found := status[name]; {
		case found.Expand.State == "SCANNING":
			return "the pool " + name + " moves its data to more disks", nil
		case found.Scan.State == "SCANNING" && found.Scan.Function == "RESILVER":
			return "the pool " + name + " copies its data to another disk", nil
		case found.Scan.State == "SCANNING":
			return "the pool " + name + " checks its data", nil
		}
	}
	return "", nil
}

func percent(done, total uint64) int {
	if total == 0 {
		return 0
	}
	return int(min(100*float64(done)/float64(total), 100))
}

// Replace moves the data of a member to the new disk. The old disk stays in the
// pool until that is finished, if it still works.
func (z zfs) Replace(pool, member string, disk setuprule.ApprovedDevices) error {
	return z.change([]string{"zpool", "replace", pool, member}, disk)
}

// Widen adds a disk to a group. A single disk becomes a mirror.
func (z zfs) Widen(pool string, group Group, disk setuprule.ApprovedDevices) error {
	target := group.Name
	if storageplanrule.LayoutRedundancy(group.Layout) != storageplanrule.Parity {
		at := slices.IndexFunc(group.Members, Member.Working)
		if at < 0 {
			return fmt.Errorf("no disk of %s works", group.Name)
		}
		target = group.Members[at].ID
	}
	return z.change([]string{"zpool", "attach", pool, target}, disk)
}

// AddGroup adds a new group of disks to the pool. ZFS cannot take a RAIDZ group
// out again.
func (z zfs) AddGroup(pool, layout string, disks setuprule.ApprovedDevices) error {
	command := []string{"zpool", "add", pool}
	if layout != "single" {
		command = append(command, layout)
	}
	return z.change(command, disks)
}

// Grow uses the whole size of the disks of a group.
func (z zfs) Grow(pool string, group Group) error {
	for _, member := range group.Members {
		if _, err := z.answer("zpool", "online", "-e", pool, member.ID); err != nil {
			return err
		}
	}
	return nil
}

// structure is a Record with the disks as the pool names them.
func (z zfs) structure(pool, volume string) (Record, error) {
	status, err := z.status(pool)
	if err != nil {
		return Record{}, err
	}
	cipher, err := z.VolumeEncryption(volume)
	if err != nil {
		return Record{}, err
	}
	record := Record{Backend: z.name, Pool: pool, Volume: volume, Encryption: cipher}
	for _, group := range status[pool].groups() {
		disks := []RecordedDisk{}
		for _, member := range group.Members {
			disks = append(disks, RecordedDisk{
				ID: member.ID, Path: member.Path, gone: member.State == "UNAVAIL" || member.State == "REMOVED",
			})
		}
		record.Groups = append(record.Groups, RecordedGroup{group.Role, group.Layout, disks})
	}
	if len(record.Groups) == 0 {
		return Record{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
	}
	return record, nil
}
