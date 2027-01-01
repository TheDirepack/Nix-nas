package nasdoctor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"syscall"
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
