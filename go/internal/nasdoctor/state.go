package nasdoctor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/nasstate"
)

func (d *Doctor) operationHygieneChecks(deep bool) []Check {
	var checks []Check
	if d.cfg.InheritedToken {
		checks = append(checks, check("operations.inherited-token", Warning, "An operation coordination token is present in this diagnostic environment").
			remediation("Run nas-doctor from a clean administrator shell unless it is intentionally nested inside an active NAS operation"))
	}
	if !deep {
		return checks
	}
	root := d.operationRoot()
	info, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return append(checks, check("operations.root-policy", Warning, "Operation coordinator runtime directory is absent").detail(root).
			remediation("Verify systemd-tmpfiles created the nas-operations runtime directory before privileged administration"))
	}
	if err != nil {
		return append(checks, check("operations.root-policy", Warning, "Operation coordinator runtime directory cannot be inspected").detail(err.Error()))
	}
	group, err := user.LookupGroup(d.cfg.OperationGroup)
	if err != nil {
		return append(checks, check("operations.root-policy", Critical, "Dedicated NAS operation group is missing").detail(d.cfg.OperationGroup))
	}
	var uid, gid uint32
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = stat.Uid, stat.Gid
	}
	mode := info.Mode().Perm()
	if info.Mode()&fs.ModeSetgid != 0 {
		mode |= 0o2000
	}
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 || uid != 0 || fmt.Sprint(gid) != group.Gid || mode != 0o2770 {
		return append(checks, check("operations.root-policy", Critical, "Operation coordinator runtime directory ownership or mode is unsafe").
			detail(fmt.Sprintf("path=%s, uid=%d, gid=%d, mode=%04o; expected uid=0, gid=%s, mode=2770", root, uid, gid, mode, group.Gid)).
			remediation("Restore the systemd-tmpfiles policy and recreate the runtime directory before privileged mutations"))
	}
	return append(checks, check("operations.root-policy", OK, "Operation coordinator runtime directory has the expected owner/group/mode"))
}

func (d *Doctor) authorityChecks() ([]Check, *nasstate.Digest) {
	registry, err := d.cfg.State.Authorities()
	var digest nasstate.Digest
	if err == nil {
		digest, err = nasstate.RegistryDigest(registry)
	}
	if err != nil {
		return []Check{check("state.registry", Critical, "State authority registry is invalid").detail(err.Error())}, nil
	}
	checks := []Check{check("state.registry", OK, fmt.Sprintf("State authority registry contains %d entries", len(registry))).detail(digest.String())}
	storageReady := d.lifecycle() == unlocked
	for _, authority := range registry {
		id := "state.authority." + authority.Name().String()
		if !storageReady && d.cfg.StorageRoot != "" {
			relative, err := filepath.Rel(d.cfg.StorageRoot, authority.Source())
			if err == nil && filepath.IsLocal(relative) {
				checks = append(checks, check(id, Info, "State authority is checked after unlocking NAS storage").
					detail(authority.Source()).observed(MissingObservation))
				continue
			}
		}
		info, err := os.Lstat(authority.Source())
		switch {
		case errors.Is(err, fs.ErrNotExist) && authority.Optional():
			checks = append(checks, check(id, OK, "Optional authority is absent").detail(authority.Source()))
			continue
		case errors.Is(err, fs.ErrNotExist) && !storageReady:
			checks = append(checks, check(id, Info, "State authority is readable while the NAS is unlocked").detail(authority.Source()).observed(MissingObservation))
			continue
		case errors.Is(err, fs.ErrNotExist):
			checks = append(checks, check(id, Critical, "Required state authority is absent").detail(authority.Source()))
			continue
		case err != nil:
			checks = append(checks, check(id, Critical, "State authority is unreadable").detail(err.Error()))
			continue
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			checks = append(checks, check(id, Critical, "State authority contains an unsafe object").detail("authority root is a symlink: "+authority.Source()))
			continue
		}
		if err := nasstate.EnsureSafeTree(authority.Source()); err != nil {
			checks = append(checks, check(id, Critical, "State authority contains an unsafe object").detail(err.Error()))
			continue
		}
		checks = append(checks, check(id, OK, "State authority is present and structurally safe").detail(authority.Source()))
	}
	return checks, &digest
}
