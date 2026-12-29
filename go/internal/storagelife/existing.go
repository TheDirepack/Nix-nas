package storagelife

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// existing is a dataset that another system made and that is shown in the share
// tree. Its data and its properties stay as they are.
type existing struct{ Dataset, Target string }

// placement is what happens to one dataset of an existing tree.
type placement struct {
	Dataset, Target string
	// Mount is false for a dataset without its key and for one that its owner
	// does not mount.
	Mount, Locked bool
}

/*@
ghost
decreases
pure func below(name, dataset string) bool {
	return len(name) > len(dataset) && name[:len(dataset)] == dataset && name[len(dataset)] == '/'
}

ghost
opaque
decreases
pure func outside(name, managed string) bool {
	return name != managed && !below(name, managed)
}

// placed holds for the dataset at the target and for one below it at the same
// path below the target.
ghost
opaque
decreases
pure func placed(p placement, dataset, target string) bool {
	return (p.Dataset == dataset || below(p.Dataset, dataset)) &&
		p.Target == target+p.Dataset[len(dataset):] && (p.Locked ==> !p.Mount)
}
@*/

// within reports whether name is the dataset or below it.
//
// @ ensures res == (name == dataset || below(name, dataset))
// @ ensures res == !outside(name, dataset)
// @ decreases
func within(name, dataset string) (res bool) {
	// @ assert reveal outside(name, dataset) == (name != dataset && !below(name, dataset))
	return name == dataset || len(name) > len(dataset) && name[:len(dataset)] == dataset && name[len(dataset)] == '/'
}

// place decides about one dataset. Another program mounts a legacy dataset.
//
// @ ensures ok ==> placed(res, dataset, target) && res.Dataset == name
// @ decreases
func place(name, canMount, keyStatus, mountPoint, dataset, target string) (res placement, ok bool) {
	if !within(name, dataset) {
		return placement{}, false
	}
	locked := keyStatus == "unavailable"
	res = placement{
		Dataset: name, Target: target + name[len(dataset):], Locked: locked,
		Mount: !locked && canMount != "off" && mountPoint != "legacy",
	}
	// @ assert reveal placed(res, dataset, target)
	return res, true
}

// placements decides about the dataset and those below it. The managed dataset
// has its own mount point.
//
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && placed(res[i], dataset, target) && outside(res[i].Dataset, managed)
// @ decreases
func placements(listing, dataset, target, managed string) (res []placement) {
	lines := strings.Split(listing, "\n")
	// @ invariant 0 <= i && i <= len(lines)
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j]) && placed(res[j], dataset, target) && outside(res[j].Dataset, managed)
	// @ decreases len(lines) - i
	for i := 0; i < len(lines); i++ {
		fields := strings.Split(lines[i], "\t")
		if len(fields) != 4 || within(fields[3], managed) {
			continue
		}
		if found, ok := place(fields[3], fields[0], fields[1], fields[2], dataset, target); ok {
			res = append( /*@ perm(1/2), @*/ res, found)
		}
	}
	return res
}

// loadExisting reads the datasets that the configuration shows in the share tree.
// An entry that does not fit the pool of the NAS is left out and reported, so
// that it keeps neither the others nor the lock from working.
//
// @ trusted
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases _
func loadExisting(pool, managed string) (res []existing, err error) {
	raw := os.Getenv("NAS_ZFS_EXISTING")
	if raw == "" {
		return nil, nil
	}
	var entries []existing
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, fmt.Errorf("invalid list of existing datasets: %w", err)
	}
	for _, entry := range entries {
		if entry.Dataset != pool && !setuprule.ValidDataset(entry.Dataset, pool) || within(entry.Dataset, managed) || !validPath(entry.Target) {
			err = errors.Join(err, fmt.Errorf("nas.existingDatasets: %q is not a dataset of the pool %s outside %s", entry.Dataset, pool, managed))
			continue
		}
		res = append(res, entry)
	}
	return res, err
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a *app) zfsOutput(ctx context.Context, args ...string) (string, error) {
	result, err := a.runRoot(ctx, cmdexec.Root(a.cfg().ZFS, words([]string(args))...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, result); err != nil {
		return "", err
	}
	return string(result.Stdout), nil
}

// mountExisting shows the existing datasets in the share tree. One that cannot
// be shown does not keep the others away.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) mountExisting(ctx context.Context) error {
	entries, failures := loadExisting(a.cfg().Pool, a.cfg().Volume)
	// @ invariant 0 <= i && i <= len(entries) && acc(a.RunnerMem(), _)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ decreases len(entries) - i
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		listing, err := a.zfsOutput(ctx, "list", "-H", "-r", "-t", "filesystem", "-o", "canmount,keystatus,mountpoint,name", entry.Dataset)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("list %s: %w", entry.Dataset, err))
			continue
		}
		failures = errors.Join(failures, showAll(placements(listing, entry.Dataset, entry.Target, a.cfg().Volume)))
	}
	return failures
}

// @ requires forall i int :: { &found[i] } 0 <= i && i < len(found) ==> acc(&found[i], _)
func showAll(found []placement) error {
	var failures error
	// @ invariant 0 <= i && i <= len(found)
	// @ invariant forall j int :: { &found[j] } 0 <= j && j < len(found) ==> acc(&found[j], _)
	// @ decreases len(found) - i
	for i := 0; i < len(found); i++ {
		if err := show(found[i]); err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s: %w", found[i].Dataset, err))
		}
	}
	return failures
}

func show(p placement) error {
	target, err := syspath.NewAbs(p.Target)
	if err != nil {
		return err
	}
	mounted, err := hostfs.ReserveMountPoint(target, 0, 0)
	if err != nil || mounted {
		return err
	}
	if p.Locked {
		fmt.Printf("%s is locked. Load its key with `zfs load-key` and restart nas-existing-datasets.service.\n", p.Dataset)
	}
	if !p.Mount {
		return nil
	}
	return hostfs.Mount(p.Dataset, storageplanrule.ZFS, target)
}

// evictExisting unmounts the existing datasets and forgets their keys, which the
// operator loaded by hand. The managed dataset cannot be unmounted below them.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) evictExisting(ctx context.Context) error {
	entries, err := loadExisting(a.cfg().Pool, a.cfg().Volume)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
	}
	all := ""
	// @ invariant 0 <= i && i <= len(entries) && acc(a.RunnerMem(), _)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ decreases len(entries) - i
	for i := 0; i < len(entries); i++ {
		listing, err := a.zfsOutput(ctx, "list", "-H", "-r", "-t", "filesystem", "-o", "mounted,keystatus,encryptionroot,name", entries[i].Dataset)
		if err != nil {
			// A dataset that is gone holds nothing to lock.
			fmt.Fprintf(os.Stderr, "cannot list %s: %v\n", entries[i].Dataset, err)
			continue
		}
		all += listing
	}
	// A key can belong to a parent of several entries, so all of them go first.
	mounts, keys := evictions(all, a.cfg().Volume)
	// @ invariant 0 <= m && m <= len(mounts) && acc(a.RunnerMem(), _)
	// @ invariant forall j int :: { &mounts[j] } 0 <= j && j < len(mounts) ==> acc(&mounts[j])
	// @ decreases m
	for m := len(mounts); m > 0; m-- {
		if err := a.retryZFS(ctx, "unmount", mounts[m-1]); err != nil {
			return err
		}
	}
	// @ invariant 0 <= k && k <= len(keys) && acc(a.RunnerMem(), _)
	// @ invariant forall j int :: { &keys[j] } 0 <= j && j < len(keys) ==> acc(&keys[j])
	// @ decreases len(keys) - k
	for k := 0; k < len(keys); k++ {
		if err := a.retryZFS(ctx, "unload-key", keys[k]); err != nil {
			return err
		}
	}
	return nil
}

// evictions selects the mounted datasets, parents first, and the encryption
// roots whose key is loaded. The managed dataset is evicted on its own.
//
// @ ensures forall i int :: { &mounts[i] } 0 <= i && i < len(mounts) ==> acc(&mounts[i]) && outside(mounts[i], managed)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i]) && outside(keys[i], managed)
// @ decreases
func evictions(listing, managed string) (mounts, keys []string) {
	lines := strings.Split(listing, "\n")
	// @ invariant 0 <= i && i <= len(lines)
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ invariant forall j int :: { &mounts[j] } 0 <= j && j < len(mounts) ==> acc(&mounts[j]) && outside(mounts[j], managed)
	// @ invariant forall j int :: { &keys[j] } 0 <= j && j < len(keys) ==> acc(&keys[j]) && outside(keys[j], managed)
	// @ decreases len(lines) - i
	for i := 0; i < len(lines); i++ {
		fields := strings.Split(lines[i], "\t")
		if len(fields) != 4 || within(fields[3], managed) {
			continue
		}
		if fields[0] == "yes" {
			mounts = append( /*@ perm(1/2), @*/ mounts, fields[3])
		}
		root := fields[2]
		if fields[1] == "available" && !within(root, managed) && !contains(keys, root) {
			keys = append( /*@ perm(1/2), @*/ keys, root)
		}
	}
	return mounts, keys
}

// contains is slices.Contains, whose stub takes a share of the permission away.
//
// @ preserves forall i int :: { &names[i] } 0 <= i && i < len(names) ==> acc(&names[i], 1/2)
// @ decreases
func contains(names []string, name string) bool {
	// @ invariant 0 <= i && i <= len(names)
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/2)
	// @ decreases len(names) - i
	for i := 0; i < len(names); i++ {
		if names[i] == name {
			return true
		}
	}
	return false
}
