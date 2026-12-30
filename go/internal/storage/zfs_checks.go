package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// zfsProperties reads properties of one volume in the order that they are
// asked.
func (z zfs) zfsProperties(volume string, names ...string) ([]string, error) {
	out, err := z.answer("zfs", "get", "-H", "-o", "value", strings.Join(names, ","), volume)
	if err != nil {
		return nil, err
	}
	values := strings.Split(out, "\n")
	if len(values) != len(names) {
		return nil, fmt.Errorf("%w: %q", ErrAnswer, out)
	}
	return values, nil
}

// CheckMount demands that the volume is mounted exactly where the NAS expects
// it and, when it is encrypted, unlocked with the staged key.
func (z zfs) CheckMount(volume string, want Mounted) error {
	root := want.Mountpoint
	probe, err := z.run("mountpoint", "--quiet", "--", root)
	if err != nil {
		return err
	}
	if probe.Code != 0 {
		return fmt.Errorf("%s is not a mount point", root)
	}
	rows, err := z.answer("findmnt", "--raw", "--noheadings", "--output", "SOURCE,FSTYPE,TARGET", "--target", root)
	if err != nil {
		return err
	}
	visible := false
	for row := range strings.Lines(rows) {
		if fields := strings.Fields(row); len(fields) == 3 && fields[0] == volume && fields[1] == z.Filesystem() && fields[2] == root {
			visible = true
		}
	}
	if !visible {
		return fmt.Errorf("%s is not visibly backed by ZFS dataset '%s': %s", root, volume, rows)
	}
	values, err := z.zfsProperties(volume, "mountpoint", "mounted")
	if err != nil {
		return err
	}
	if values[0] != root || values[1] != "yes" {
		return fmt.Errorf("%s must have mountpoint=%s and mounted=yes", volume, root)
	}
	cipher, err := z.VolumeEncryption(volume)
	if err != nil {
		return err
	}
	encrypted := cipher != ""
	if want.Encrypted != nil && *want.Encrypted != encrypted {
		return fmt.Errorf("%s encryption state does not match the reviewed first-start choice", volume)
	}
	if !encrypted {
		return nil
	}
	values, err = z.zfsProperties(volume, "encryptionroot", "keyformat", "keylocation", "keystatus", z.programs.FingerprintProperty)
	if err != nil {
		return err
	}
	switch {
	case values[0] != volume:
		return fmt.Errorf("%s must be its own ZFS encryption root, got '%s'", volume, values[0])
	case values[1] != "hex":
		return fmt.Errorf("%s must use keyformat=hex, got '%s'", volume, values[1])
	case values[2] != "file://"+want.KeyFile:
		return fmt.Errorf("%s must use keylocation=file://%s, got '%s'", volume, want.KeyFile, values[2])
	case values[3] != "available":
		return fmt.Errorf("%s encryption key is not loaded", volume)
	}
	staged, err := want.StagedFingerprint()
	if err != nil {
		return err
	}
	if values[4] != staged {
		return fmt.Errorf("%s does not match the KeePassXC-staged key fingerprint", volume)
	}
	return z.everythingEncrypted(volume)
}

// everythingEncrypted refuses a dataset or volume below the encrypted one that
// was created or received without encryption: its files look protected and are not.
func (z zfs) everythingEncrypted(volume string) error {
	rows, err := z.answer("zfs", "get", "-H", "-r", "-t", "filesystem,volume", "-o", "name,value", "encryption", volume)
	if err != nil {
		return err
	}
	var names, ciphers []string
	for row := range strings.Lines(rows) {
		name, cipher, found := strings.Cut(strings.TrimSuffix(row, "\n"), "\t")
		if !found {
			return fmt.Errorf("%w: %q", ErrAnswer, row)
		}
		names, ciphers = append(names, name), append(ciphers, cipher)
	}
	if !slices.Contains(names, volume) {
		return fmt.Errorf("%w: %q", ErrAnswer, rows)
	}
	if at := storageplanrule.Unencrypted(ciphers); at >= 0 {
		return fmt.Errorf("%s is not encrypted, although it is below the encrypted %s. Copy its data to a new dataset below %s and destroy it", names[at], volume, volume)
	}
	return nil
}

// CheckPool reports what is wrong with the pool and its disks.
func (z zfs) CheckPool(pool string) (Report, error) {
	pools, err := z.PoolDisks()
	if err != nil {
		return Report{}, err
	}
	at := slices.IndexFunc(pools, func(found PoolDisks) bool { return found.Name == pool })
	if at < 0 {
		return Report{}, fmt.Errorf("the pool %s is not there", pool)
	}
	found := pools[at]
	report := Report{Summary: fmt.Sprintf("pool %s is %s", pool, found.State)}
	if found.State != "ONLINE" {
		report.Problems = append(report.Problems, strings.TrimSpace(fmt.Sprintf("pool %s is %s. %s", pool, found.State, found.Notice)))
	}
	if found.Damaged > 0 {
		report.Problems = append(report.Problems, fmt.Sprintf("pool %s has %d damaged places that no disk can return", pool, found.Damaged))
	}
	for _, group := range found.Groups {
		if group.State != "ONLINE" {
			report.Devices = append(report.Devices, group.Name+": "+group.State)
		}
		for _, member := range group.Members {
			if member.State != "ONLINE" {
				report.Devices = append(report.Devices, member.Path+": "+member.State)
			} else if member.Errors > 0 {
				report.Devices = append(report.Devices, fmt.Sprintf("%s: %d device error(s)", member.Path, member.Errors))
			}
		}
	}
	if len(report.Problems) == 0 && len(report.Devices) > 0 {
		report.Problems = append(report.Problems, fmt.Sprintf("pool %s has disks that need attention", pool))
	}
	return report, nil
}

// Scrub starts a check of all data of the pool.
func (z zfs) Scrub(pool string) error {
	_, err := z.answer("zpool", "scrub", pool)
	return err
}

// CreateSnapshots makes a read-only copy of the volume and of those below it.
func (z zfs) CreateSnapshots(volume, name string) error {
	_, err := z.answer("zfs", "snapshot", "-r", volume+"@"+name)
	return err
}

// sanoid runs Sanoid with the policy of the NAS for the volume. A tree of
// volumes shares one recursive snapshot, so a check of its root shows how
// fresh all of them are.
func (z zfs) sanoid(volume string, recursive bool, args ...string) (Result, error) {
	if z.programs.Sanoid == "" || z.programs.SanoidTemplate == "" {
		return Result{}, errors.New("this backend has no snapshot schedule")
	}
	template, err := os.ReadFile(z.programs.SanoidTemplate) // #nosec G304 -- a file of the Nix store
	if err != nil {
		return Result{}, err
	}
	directory, err := os.MkdirTemp("", "nas-sanoid-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(directory)
	depth := "no"
	if recursive {
		depth = "zfs"
	}
	var policy strings.Builder
	policy.Write(template)
	fmt.Fprintf(&policy, "[%s]\nuse_template=production\nrecursive=%s\n", volume, depth)
	for _, dataset := range z.programs.SnapshotExisting {
		below := depth
		// The volume of the NAS has its own snapshots.
		if strings.HasPrefix(volume, dataset+"/") {
			below = "no"
		}
		fmt.Fprintf(&policy, "[%s]\nuse_template=production\nrecursive=%s\n", dataset, below)
	}
	if err := os.WriteFile(filepath.Join(directory, "sanoid.conf"), []byte(policy.String()), 0o600); err != nil {
		return Result{}, err
	}
	argv := slices.Concat([]string{z.programs.Sanoid}, args, []string{"--configdir", directory})
	if z.programs.SanoidCacheDir != "" {
		argv = append(argv, "--cache-dir", z.programs.SanoidCacheDir)
	}
	if z.programs.SanoidRunDir != "" {
		argv = append(argv, "--run-dir", z.programs.SanoidRunDir)
	}
	return z.run(argv...)
}

// TakeDueSnapshots takes the snapshots that are due and removes the expired
// ones. Sanoid never removes a snapshot that it did not name.
func (z zfs) TakeDueSnapshots(volume string) error {
	result, err := z.sanoid(volume, true, "--cron")
	if err != nil {
		return err
	}
	if result.Code != 0 {
		return fmt.Errorf("sanoid: exit status %d: %s", result.Code, strings.TrimSpace(result.Stderr))
	}
	return nil
}

// CheckSnapshots reports whether the scheduled snapshots are as fresh as the
// schedule demands. After a time off or locked the newest ones are old, so
// Sanoid is told to look at the pool afresh.
func (z zfs) CheckSnapshots(volume string) (Report, error) {
	result, err := z.sanoid(volume, false, "--monitor-snapshots", "--force-update")
	if err != nil {
		return Report{}, err
	}
	said := strings.TrimSpace(result.Stdout + result.Stderr)
	if result.Code != 0 {
		return Report{Problems: []string{said}}, nil
	}
	return Report{Summary: said}, nil
}

// Replicate copies the volume and its snapshots with Syncoid. A raw stream
// stays encrypted on the target.
func (z zfs) Replicate(volume, target string) error {
	if z.programs.Syncoid == "" {
		return errors.New("this backend has no replication")
	}
	if target == "" || strings.HasPrefix(target, "-") {
		return errors.New("the replication target is not a place")
	}
	pool, _, _ := strings.Cut(volume, "/")
	if pool != "" && storageplanrule.InPool(target, pool) {
		return fmt.Errorf("the replication target is in the pool %s of the NAS. A copy there is lost together with the data; choose another pool or another host", pool)
	}
	_, err := z.answer(slices.Concat([]string{z.programs.Syncoid}, z.programs.SyncoidArgs, []string{volume, target})...)
	return err
}
