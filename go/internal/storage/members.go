package storage

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Member is one disk of a pool.
type Member struct {
	ID    string
	Path  string
	State string
	// Errors counts what the disk could not read, write or return unchanged.
	Errors uint64
	// Leaving is a disk whose data moves to a new one.
	Leaving bool
	// Needed is the size in bytes below which a disk cannot take its place.
	Needed uint64
}

// Working reports whether the pool uses the disk.
func (m Member) Working() bool { return m.State == "ONLINE" }

// Group is a group of disks that the pool cannot lose.
type Group struct {
	Name string
	// Layout is single, mirror or raidz1 to raidz3, or empty for another kind.
	Layout string
	// Role is normal, special, dedup or logs.
	Role    string
	State   string
	Members []Member
	// Growth is the space in bytes that larger disks would add once it is used.
	Growth uint64

	redundancy storageplanrule.Redundancy
}

// Rule is the group as the rules see it.
func (g Group) Rule() storageplanrule.Group {
	rule := storageplanrule.Group{Layout: g.Layout, Healthy: g.State == "ONLINE"}
	for _, member := range g.Members {
		if !member.Leaving {
			rule.Disks++
		}
		// A disk that is gone may have no size. Those beside it have the same.
		rule.Needed = max(rule.Needed, int(member.Needed/512)) // #nosec G115 -- a size of a disk in sectors
	}
	return rule
}

// PoolDisks is how a pool is built now.
type PoolDisks struct {
	Name   string
	State  string
	Groups []Group
	// Task is resilver or expansion while the pool moves data for a new disk.
	Task string
	// Percent is how far the task is.
	Percent int
	// Notice is what the backend says about a pool with a problem.
	Notice string
	// Damaged counts the places whose data no disk could return.
	Damaged uint64
}

// Healthy reports whether the pool has its full redundancy and no disk made a
// mistake.
func (p PoolDisks) Healthy() bool {
	return p.State == "ONLINE" && p.Task != "resilver" && p.Damaged == 0 && !slices.ContainsFunc(p.Groups, func(g Group) bool {
		return slices.ContainsFunc(g.Members, func(m Member) bool { return !m.Working() || m.Errors != 0 })
	})
}

// Losses is how many disks of the weakest group may fail.
func (p PoolDisks) Losses() int {
	least := -1
	for _, group := range p.Groups {
		rule := group.Rule()
		if losses := storageplanrule.Losses(rule.Layout, rule.Disks); group.Role != "logs" && (least < 0 || losses < least) {
			least = losses
		}
	}
	return max(least, 0)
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
func (b Backend) status(pools ...string) (map[string]poolStatus, error) {
	out, err := b.answer(append([]string{"zpool", "status", "-j", "--json-int"}, pools...)...)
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
func (b Backend) PoolDisks() ([]PoolDisks, error) {
	status, err := b.status()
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
func (b Backend) Work() (string, error) {
	status, err := b.status()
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

func paths(disks setuprule.ApprovedDevices) []string {
	var found []string
	for _, disk := range disks.Devices() {
		found = append(found, disk.Path)
	}
	return found
}

func (b Backend) change(command []string, disks setuprule.ApprovedDevices) error {
	_, err := b.answer(append(command, paths(disks)...)...)
	return err
}

// Erase removes the marks of filesystems, pools and partitions from the disks.
func (b Backend) Erase(disks setuprule.ApprovedDevices) error {
	return b.change([]string{"wipefs", "--all", "--"}, disks)
}

// Replace moves the data of a member to the new disk. The old disk stays in the
// pool until that is finished, if it still works.
func (b Backend) Replace(pool, member string, disk setuprule.ApprovedDevices) error {
	return b.change([]string{"zpool", "replace", pool, member}, disk)
}

// Widen adds a disk to a group. A single disk becomes a mirror.
func (b Backend) Widen(pool string, group Group, disk setuprule.ApprovedDevices) error {
	target := group.Name
	if storageplanrule.LayoutRedundancy(group.Layout) != storageplanrule.Parity {
		at := slices.IndexFunc(group.Members, Member.Working)
		if at < 0 {
			return fmt.Errorf("no disk of %s works", group.Name)
		}
		target = group.Members[at].ID
	}
	return b.change([]string{"zpool", "attach", pool, target}, disk)
}

// AddGroup adds a new group of disks to the pool. ZFS cannot take a RAIDZ group
// out again.
func (b Backend) AddGroup(pool, layout string, disks setuprule.ApprovedDevices) error {
	command := []string{"zpool", "add", pool}
	if layout != "single" {
		command = append(command, layout)
	}
	return b.change(command, disks)
}

// Grow uses the whole size of the disks of a group.
func (b Backend) Grow(pool string, group Group) error {
	for _, member := range group.Members {
		if _, err := b.answer("zpool", "online", "-e", pool, member.ID); err != nil {
			return err
		}
	}
	return nil
}
