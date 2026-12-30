// Package disks replaces and adds the disks of a pool, and tests new ones. Which
// change is allowed is decided in storageplanrule, and which disk may be erased
// in setuprule.
package disks

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/diskcheck"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/power"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Manager looks at the disks of this host and changes its pools.
type Manager struct {
	backend storage.Backend
	name    storageplanrule.Backend
	run     storage.Run
	sysfs   string
	records string // directory with the results of the tests
	rest    string // status file of the daemon that stops idle disks

	number func(path string) (string, error)
	free   func(path string) error
	verify func(disks []setuprule.DeviceIdentity) error
	lock   func(target string, fn func() error) error
}

// New returns a manager for this host.
func New() *Manager {
	name := storage.Selected()
	return &Manager{
		backend: storage.Open(name, run), name: name, run: run,
		sysfs: storage.SysBlockRoot, records: Records, rest: power.StatusFile,
		number: storage.DeviceNumber, free: free,
		verify: func(disks []setuprule.DeviceIdentity) error { return diskcheck.Verify(name, disks) },
		lock: func(target string, fn func() error) error {
			return oplock.WithOperation("disks", []string{"storage"}, oplock.Options{Target: target}, func(oplock.ActiveOperation) error { return fn() })
		},
	}
}

func run(argv ...string) (storage.Result, error) {
	result, err := nascommon.RunCommand(argv, nascommon.RunOptions{HasInput: true, ShowErrors: true, Timeout: 5 * time.Minute})
	return storage.Result{Code: result.ReturnCode, Stdout: result.Stdout, Stderr: result.Stderr}, err
}

// free asks the kernel whether anything uses the disk or a part of it.
func free(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_EXCL|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// Disk is a disk with what helps to recognise and to judge it.
type Disk struct {
	Path     string   `json:"path"`
	Model    string   `json:"model"`
	Serial   string   `json:"serial"`
	Size     uint64   `json:"size"`
	Contents []string `json:"contents,omitempty"`
	// Health is passed, failing or unknown.
	Health string `json:"health"`
	// Refusal says why a pool cannot use the disk.
	Refusal string       `json:"refusal,omitempty"`
	Test    *Record      `json:"test,omitempty"`
	Sleep   *power.Sleep `json:"sleep,omitempty"`
}

// Name is what the administrator types to confirm the disk. It is printed on
// most disks.
func (d Disk) Name() string {
	if d.Serial != "" {
		return d.Serial
	}
	return filepath.Base(d.Path)
}

// Member is a disk of a pool. Disk is nil when it is gone.
type Member struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Errors  uint64 `json:"errors"`
	Leaving bool   `json:"leaving,omitempty"`
	Disk    *Disk  `json:"disk"`
}

// Group is a group of disks that the pool cannot lose.
type Group struct {
	Name    string   `json:"name"`
	Layout  string   `json:"layout"`
	Role    string   `json:"role"`
	State   string   `json:"state"`
	Growth  uint64   `json:"growth,omitempty"`
	Members []Member `json:"members"`
	// Losses is how many more disks may fail.
	Losses int `json:"losses"`
}

// Pool is a pool with its disks.
type Pool struct {
	Name    string  `json:"name"`
	State   string  `json:"state"`
	Task    string  `json:"task,omitempty"`
	Percent int     `json:"percent"`
	Notice  string  `json:"notice,omitempty"`
	Groups  []Group `json:"groups"`
}

// Overview is every disk that a pool uses or could use.
type Overview struct {
	Backend      storageplanrule.Backend      `json:"backend"`
	Capabilities storageplanrule.Capabilities `json:"capabilities"`
	Pools        []Pool                       `json:"pools"`
	Unused       []Disk                       `json:"unused"`
}

// host is one look at the pools and disks.
type host struct {
	pools   []storage.PoolDisks
	devices []storage.Device
	// used has the numbers of all disks and partitions in a pool.
	used map[string]bool
}

func (m *Manager) look() (host, error) {
	devices, err := m.backend.Devices(m.sysfs)
	if err != nil {
		return host{}, err
	}
	pools, err := m.backend.PoolDisks()
	if err != nil {
		return host{}, err
	}
	found := host{pools: pools, devices: devices, used: map[string]bool{}}
	for _, pool := range pools {
		for _, group := range pool.Groups {
			for _, member := range group.Members {
				// A disk that was pulled out has no number.
				if number, err := m.number(member.Path); err == nil {
					found.used[number] = true
					found.used[found.disk(number).Identity] = true
				}
			}
		}
	}
	return found, nil
}

// disk is the whole disk with this device number, or the disk of a partition.
func (h host) disk(number string) storage.Device {
	at := slices.IndexFunc(h.devices, func(d storage.Device) bool { return d.Identity == number })
	if at < 0 {
		return storage.Device{}
	}
	if whole := h.devices[at].Parent; whole != "" {
		return h.disk(whole)
	}
	return h.devices[at]
}

func (m *Manager) describe(device storage.Device) *Disk {
	disk := &Disk{
		Path: device.StablePath, Model: device.Model, Serial: device.Serial, Contents: device.Contents,
		Health: m.health(device.Path), Refusal: m.refusal(device), Test: m.record(device.StablePath),
	}
	if device.Size != nil {
		disk.Size = *device.Size
	}
	if sleep, watched := power.ReadStatus(m.rest)[filepath.Base(device.Path)]; watched {
		disk.Sleep = &sleep
	}
	return disk
}

// refusal says why no pool can use this disk.
func (m *Manager) refusal(device storage.Device) string {
	switch {
	case device.Refusal != "":
		return device.Refusal
	case device.StablePath == device.Path:
		return "it has no serial number, so the NAS could mistake it for another disk"
	case !device.Available || m.free(device.Path) != nil:
		return "something uses it"
	}
	return ""
}

// health is the disk's own verdict. A disk that sleeps stays asleep.
func (m *Manager) health(path string) string {
	// The exit status has a bit for each past problem.
	result, err := m.run("smartctl", "--json", "--health", "--nocheck=standby", path)
	var answer struct {
		Status *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
	}
	if err != nil || json.Unmarshal([]byte(result.Stdout), &answer) != nil || answer.Status == nil {
		return "unknown"
	}
	if answer.Status.Passed {
		return "passed"
	}
	return "failing"
}

// Overview lists the pools and the disks that no pool uses.
func (m *Manager) Overview() (Overview, error) {
	now, err := m.look()
	if err != nil {
		return Overview{}, err
	}
	capabilities, _ := storageplanrule.CapabilitiesOf(m.name)
	overview := Overview{Backend: m.name, Capabilities: capabilities, Pools: []Pool{}, Unused: []Disk{}}
	for _, pool := range now.pools {
		view := Pool{pool.Name, pool.State, pool.Task, pool.Percent, pool.Notice, []Group{}}
		for _, group := range pool.Groups {
			row := Group{Name: group.Name, Layout: group.Layout, Role: group.Role, State: group.State, Growth: group.Growth, Members: []Member{}}
			failed := 0
			for _, member := range group.Members {
				entry := Member{ID: member.ID, State: member.State, Errors: member.Errors, Leaving: member.Leaving}
				if number, err := m.number(member.Path); err == nil {
					if device := now.disk(number); device.Path != "" {
						entry.Disk = m.describe(device)
						entry.Disk.Refusal = ""
					}
				}
				if !member.Working() && !member.Leaving {
					failed++
				}
				row.Members = append(row.Members, entry)
			}
			rule := group.Rule()
			row.Losses = max(storageplanrule.Losses(rule.Layout, rule.Disks)-failed, 0)
			view.Groups = append(view.Groups, row)
		}
		overview.Pools = append(overview.Pools, view)
	}
	for _, device := range now.devices {
		if device.Type == "disk" && device.Available && !now.used[device.Identity] && device.Size != nil && *device.Size > 0 {
			overview.Unused = append(overview.Unused, *m.describe(device))
		}
	}
	return overview, nil
}

// Request is one change that the administrator wants.
type Request struct {
	// Action is replace, widen, add, grow or test.
	Action string `json:"action"`
	Pool   string `json:"pool"`
	// Member is the disk that a replacement removes.
	Member string `json:"member"`
	// Group is the group that gets another disk or grows.
	Group string `json:"group"`
	// Layout is that of a new group.
	Layout string `json:"layout"`
	// Disks are the stable paths of the disks to erase.
	Disks []string `json:"disks"`
	// Reviewed and Confirmed come back with the change: the disks of the plan,
	// and what the administrator typed for each.
	Reviewed  []setuprule.DeviceIdentity `json:"reviewed"`
	Confirmed []string                   `json:"confirmed"`
}

// Plan is what a request would do.
type Plan struct {
	Facts    []string                   `json:"facts"`
	Erases   []Erasure                  `json:"erases"`
	Reviewed []setuprule.DeviceIdentity `json:"reviewed"`
}

// work is a plan with the command that carries it out.
type work struct {
	Plan
	carryOut func(disks setuprule.ApprovedDevices) error
}

// Erasure is a disk that loses its contents, and the word that confirms it.
type Erasure struct {
	Path     string   `json:"path"`
	Name     string   `json:"name"`
	Contents []string `json:"contents"`
}

// ErrStarted marks a failure after the first disk was erased.
var ErrStarted = errors.New("the change began and did not finish")

// Review checks a request and describes it.
func (m *Manager) Review(request Request) (Plan, error) {
	plan, err := m.prepare(request)
	return plan.Plan, err
}

func (m *Manager) prepare(request Request) (work, error) {
	now, err := m.look()
	if err != nil {
		return work{}, err
	}
	plan := work{Plan: Plan{Facts: []string{}, Erases: []Erasure{}, Reviewed: []setuprule.DeviceIdentity{}}}
	var disks []storageplanrule.Disk
	var chosen []storage.Device
	for _, path := range request.Disks {
		at := slices.IndexFunc(now.devices, func(d storage.Device) bool { return d.StablePath == path && d.Type == "disk" })
		if at < 0 {
			return work{}, fmt.Errorf("the disk %s is not connected", path)
		}
		device := now.devices[at]
		refusal := m.refusal(device)
		if test := m.record(path); refusal == "" && test != nil && test.State == Running {
			refusal = "its test is not finished"
		}
		if refusal == "" && now.used[device.Identity] {
			refusal = "a pool uses it"
		}
		if refusal != "" {
			return work{}, fmt.Errorf("%s cannot be used: %s", path, refusal)
		}
		identity, err := storage.ReadIdentity(m.sysfs, path, device.Identity)
		if err != nil {
			return work{}, err
		}
		sectors, err := strconv.Atoi(identity.Size)
		if err != nil {
			return work{}, err
		}
		zones, err := storage.ReadZones(m.sysfs, device.Identity)
		if err != nil {
			return work{}, err
		}
		disks = append(disks, storageplanrule.Disk{Zones: zones, Sectors: sectors})
		chosen = append(chosen, device)
		name := Disk{Path: path, Serial: device.Serial}.Name()
		plan.Erases = append(plan.Erases, Erasure{Path: path, Name: name, Contents: device.Contents})
		plan.Reviewed = append(plan.Reviewed, identity)
	}
	if request.Action == "test" {
		return m.reviewTest(plan, chosen)
	}
	at := slices.IndexFunc(now.pools, func(p storage.PoolDisks) bool { return p.Name == request.Pool })
	if at < 0 {
		return work{}, fmt.Errorf("there is no pool %q", request.Pool)
	}
	pool := now.pools[at]
	if slices.ContainsFunc(pool.Groups, func(g storage.Group) bool { return g.Layout == "" }) {
		if m.name == storageplanrule.ZFS {
			return work{}, fmt.Errorf("the NAS cannot change the layout of the pool %s; use the ZFS page of Cockpit or zpool", pool.Name)
		}
		return work{}, fmt.Errorf("the NAS cannot change the layout of the pool %s; use the tools of the %s storage backend", pool.Name, m.name)
	}
	can, _ := storageplanrule.CapabilitiesOf(m.name)
	switch {
	case request.Action == "add":
		if !can.AddGroup {
			return work{}, fmt.Errorf("the %s storage backend cannot add a group of disks", m.name)
		}
		return m.reviewGroup(plan, pool, request.Layout, disks)
	case request.Action == "grow" && len(disks) == 0:
		if !can.GrowGroup {
			return work{}, fmt.Errorf("the %s storage backend cannot grow a group of disks", m.name)
		}
	case request.Action == "replace" && len(disks) == 1:
		if !can.ReplaceDisk {
			return work{}, fmt.Errorf("the %s storage backend cannot replace a disk in a pool", m.name)
		}
	case request.Action == "widen" && len(disks) == 1:
		if !can.WidenGroup {
			return work{}, fmt.Errorf("the %s storage backend cannot add a disk to a group", m.name)
		}
	default:
		return work{}, errors.New("choose one disk")
	}
	return m.reviewMember(plan, pool, request, disks)
}

func (m *Manager) reviewGroup(plan work, pool storage.PoolDisks, layout string, disks []storageplanrule.Disk) (work, error) {
	verdict, at := storageplanrule.AllowGroup(m.name, pool.Task != "", pool.Losses(), layout, disks)
	if verdict != storageplanrule.PoolAllowed {
		if at < len(plan.Erases) && (verdict == storageplanrule.SizesDiffer || verdict == storageplanrule.DiskHostManaged || verdict == storageplanrule.DiskZonesUnknown) {
			return work{}, fmt.Errorf("%s cannot be used: %s", plan.Erases[at].Path, storage.Explain(verdict))
		}
		return work{}, fmt.Errorf("the group cannot be added: %s", storage.Explain(verdict))
	}
	least := disks[0].Sectors
	for _, disk := range disks {
		least = min(least, disk.Sectors)
	}
	plan.Facts = append(plan.Facts,
		fmt.Sprintf("The pool %s gets about %s more space.", pool.Name, bytes(storageplanrule.Usable(layout, len(disks), least))),
		survives("The new group", storageplanrule.Losses(layout, len(disks))),
		"The pool needs all of its groups. Removing a group is not always possible, so treat this as permanent.")
	plan.carryOut = func(approved setuprule.ApprovedDevices) error { return m.backend.AddGroup(pool.Name, layout, approved) }
	return plan, nil
}

func survives(what string, losses int) string {
	switch losses {
	case 0:
		return what + " survives no failed disk."
	case 1:
		return what + " survives one failed disk."
	}
	return fmt.Sprintf("%s survives %d failed disks.", what, losses)
}

// reviewMember is for a change inside one group.
func (m *Manager) reviewMember(plan work, pool storage.PoolDisks, request Request, disks []storageplanrule.Disk) (work, error) {
	at := slices.IndexFunc(pool.Groups, func(g storage.Group) bool {
		return request.Action != "replace" && g.Name == request.Group ||
			request.Action == "replace" && slices.ContainsFunc(g.Members, func(d storage.Member) bool { return d.ID == request.Member })
	})
	if at < 0 {
		return work{}, errors.New("the pool changed; reload the page")
	}
	group := pool.Groups[at]
	rule := group.Rule()
	verdict := storageplanrule.PoolAllowed
	switch request.Action {
	case "grow":
		if group.Growth == 0 {
			return work{}, errors.New("the disks of this group are used in full")
		}
		plan.Facts = append(plan.Facts, fmt.Sprintf("%s uses the whole size of its disks. This cannot be undone.", group.Name))
		plan.carryOut = func(setuprule.ApprovedDevices) error { return m.backend.Grow(pool.Name, group) }
	case "replace":
		verdict = storageplanrule.AllowReplacement(m.name, pool.Task != "", rule, disks[0])
		plan.Facts = append(plan.Facts, m.replacementFacts(group, request.Member)...)
		if rule.Needed > 0 && disks[0].Sectors > rule.Needed+storageplanrule.SizeTolerance {
			plan.Facts = append(plan.Facts, "The new disk is larger. The pool can use that once every disk of the group is.")
		}
		plan.carryOut = func(approved setuprule.ApprovedDevices) error {
			return m.backend.Replace(pool.Name, request.Member, approved)
		}
	case "widen":
		verdict = storageplanrule.AllowWider(m.name, pool.Task != "", rule, disks[0])
		if verdict == storageplanrule.PoolAllowed {
			layout := storageplanrule.Widened(rule)
			if m.name == storageplanrule.Btrfs {
				if group.Layout == "single" {
					plan.Facts = append(plan.Facts, "The new disk gets a copy of all data of the pool (RAID1). The space stays the same.")
				} else {
					plan.Facts = append(plan.Facts, "The pool gets more space across all disks.")
				}
			} else if storageplanrule.LayoutRedundancy(layout) == storageplanrule.Mirror {
				plan.Facts = append(plan.Facts, "The new disk gets a copy of all data of the group. The space stays the same.")
			} else {
				plan.Facts = append(plan.Facts,
					fmt.Sprintf("The group gets about %s more space.", bytes(rule.Needed)),
					"The pool moves all data of the group. This takes hours or days and cannot be undone.")
			}
			plan.Facts = append(plan.Facts, survives("The group", storageplanrule.Losses(layout, rule.Disks+1)))
		}
		plan.carryOut = func(approved setuprule.ApprovedDevices) error { return m.backend.Widen(pool.Name, group, approved) }
	}
	if verdict != storageplanrule.PoolAllowed {
		return work{}, fmt.Errorf("the disk cannot be used: %s", storage.Explain(verdict))
	}
	return plan, nil
}

func (m *Manager) replacementFacts(group storage.Group, member string) []string {
	at := slices.IndexFunc(group.Members, func(d storage.Member) bool { return d.ID == member })
	if group.Members[at].Working() {
		return []string{
			"The data of the old disk moves to the new one. This can take hours; the pool works meanwhile.",
			"Leave the old disk connected until this page no longer shows it.",
		}
	}
	return []string{
		"The pool rebuilds the data of the failed disk on the new one from the other disks. This can take hours; the pool works meanwhile.",
		"Do not remove another disk before that is finished.",
	}
}

// Change carries out a reviewed request.
func (m *Manager) Change(request Request) error {
	return m.lock(request.Action+" "+request.Pool, func() error {
		plan, err := m.prepare(request)
		if err != nil {
			return err
		}
		if len(plan.Erases) == 0 {
			return plan.carryOut(setuprule.ApprovedDevices{})
		}
		var confirmed []string
		for i, erasure := range plan.Erases {
			if i < len(request.Confirmed) && strings.TrimSpace(request.Confirmed[i]) == erasure.Name {
				confirmed = append(confirmed, erasure.Path)
			}
		}
		approved, refusal := setuprule.Approve(request.Reviewed, plan.Reviewed, confirmed, true, false)
		switch refusal {
		case setuprule.Approved:
		case setuprule.Unconfirmed:
			return errors.New("the serial number does not match; nothing was erased")
		case setuprule.Changed:
			return errors.New("a disk changed since the review; nothing was erased")
		case setuprule.NothingToCreate, setuprule.NotDestructive, setuprule.AlreadyStarted, setuprule.Repeated:
			fallthrough
		default:
			return errors.New("the choice of disks is not valid; nothing was erased")
		}
		if err := m.verify(approved.Devices()); err != nil {
			return err
		}
		if request.Action == "test" {
			return plan.carryOut(approved)
		}
		if err := m.backend.Erase(approved); err != nil {
			return fmt.Errorf("%w: %w", ErrStarted, err)
		}
		if err := m.verify(approved.Devices()); err != nil {
			return fmt.Errorf("%w: %w", ErrStarted, err)
		}
		if err := plan.carryOut(approved); err != nil {
			return fmt.Errorf("%w: %w", ErrStarted, err)
		}
		return nil
	})
}

// bytes writes a size as it is printed on a disk and as the pages write it:
// "4 TB", not "4.0 TB".
func bytes(sectors int) string {
	value, unit := float64(sectors)*512/1e9, " GB"
	if value >= 1000 {
		value, unit = value/1000, " TB"
	}
	return strconv.FormatFloat(math.Round(value*10)/10, 'f', -1, 64) + unit
}
