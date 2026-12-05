// +gobra

// Package hardening restricts process memory disclosure before secret input.
package hardening

import (
	"errors"

	"golang.org/x/sys/unix"
)

/*@
pred DumpsDisabled() {
	dumpsDisabled()
}

pred dumpsDisabled() {
	unix.CoreLimitZero() && unix.ProcessNotDumpable()
}
@*/

// DisableDumps prevents core files and process inspection before secrets are read.
//
// @ ensures err == nil ==> DumpsDisabled()
// @ decreases _
func DisableDumps() (err error) {
	rlimit := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	dumpable := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	err = errors.Join(rlimit, dumpable)
	// @ ghost if err == nil {
	// @     fold dumpsDisabled()
	// @     fold DumpsDisabled()
	// @ }
	return err
}
