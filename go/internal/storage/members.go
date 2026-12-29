package storage

import (
	"slices"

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

func paths(disks setuprule.ApprovedDevices) []string {
	var found []string
	for _, disk := range disks.Devices() {
		found = append(found, disk.Path)
	}
	return found
}

func (t tools) change(command []string, disks setuprule.ApprovedDevices) error {
	_, err := t.answer(append(command, paths(disks)...)...)
	return err
}

// Erase removes the marks of filesystems, pools and partitions from the disks.
func (t tools) Erase(disks setuprule.ApprovedDevices) error {
	return t.change([]string{"wipefs", "--all", "--"}, disks)
}
