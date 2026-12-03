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
	true
}

ghost
requires rlimit == nil && dumpable == nil
ensures DumpsDisabled()
decreases
func produceDumpsDisabled(rlimit, dumpable error) {
	fold dumpsDisabled()
	fold DumpsDisabled()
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
	// @ ghost if rlimit == nil && dumpable == nil { produceDumpsDisabled(rlimit, dumpable) }
	return err
}
