package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/stateio"
)

func run(args []string, input io.Reader, output io.Writer) error {
	if len(args) == 2 {
		switch args[0] {
		case "extract":
			return stateio.Extract(args[1], input)
		case "digest":
			digest, err := stateio.DigestPath(args[1])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(output, digest)
			return err
		case "remove":
			return stateio.RemoveAuthority(args[1])
		}
	}
	if len(args) == 3 {
		switch args[0] {
		case "verify-signature":
			return stateio.VerifySignature(args[1], args[2], input)
		case "replace":
			var policy struct {
				UID, GID  int
				RootMode  fs.FileMode `json:"root_mode"`
				Sensitive bool
			}
			if err := json.NewDecoder(input).Decode(&policy); err != nil {
				return err
			}
			return stateio.ReplaceAuthority(args[1], args[2], policy.UID, policy.GID, policy.RootMode, policy.Sensitive)
		}
	}
	return errors.New("invalid nas-state-io invocation")
}

func init() {
	// Install the parent-death signal on the process leader.
	runtime.LockOSThread()
}

func checkParent(expected string) error {
	parent, err := strconv.Atoi(expected)
	if err != nil || parent <= 0 {
		return errors.New("invalid state I/O coordinator PID")
	}
	// The Python coordinator owns the flock and recovery journal. Checking
	// after prctl also covers a coordinator exit before the signal was armed.
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	if os.Getppid() != parent {
		return errors.New("state I/O coordinator exited")
	}
	return nil
}

// main reads os.Args, a global of another package that Gobra cannot frame.
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "invalid nas-state-io invocation")
		os.Exit(1)
	}
	err := checkParent(os.Args[1])
	if err == nil {
		err = run(os.Args[2:], os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
