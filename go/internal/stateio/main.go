package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"syscall"
)

func verifySignature(keyPath, signature string, manifest io.Reader) error {
	raw, err := os.ReadFile(keyPath) // #nosec G304 G703 -- the installed wrapper selects the local signing key path
	if err != nil {
		return fmt.Errorf("state bundle signing key is unavailable: %s", keyPath)
	}
	key, err := decodeKey(raw)
	if err != nil {
		return fmt.Errorf("state bundle signing key at %s: %w", keyPath, err)
	}
	sum, err := manifestMAC(key, manifest)
	if err != nil {
		return err
	}
	expected, err := hex.DecodeString(signature)
	if err != nil || !hmac.Equal(sum, expected) {
		return errors.New("State bundle signature verification failed")
	}
	// @ assert hmac.Equal(sum, expected)
	return nil
}

// manifestMAC passes the sha256.New function value, which Gobra cannot encode.
//
// @ trusted
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func manifestMAC(key []byte, manifest io.Reader) (res []byte, err error) {
	mac := hmac.New(sha256.New, key)
	if _, err := io.Copy(mac, manifest); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}

// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func run(args []string, input io.Reader, output io.Writer) error {
	if len(args) == 2 {
		switch args[0] {
		case "extract":
			// @ assert len(args) == 2 && args[0] == "extract"
			return extract(args[1], input)
		case "digest":
			// @ assert len(args) == 2 && args[0] == "digest"
			digest, err := digestPath(args[1])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(output, digest)
			return err
		case "remove":
			// @ assert len(args) == 2 && args[0] == "remove"
			return removeAuthority(args[1])
		}
	}
	if len(args) == 3 {
		switch args[0] {
		case "verify-signature":
			// @ assert len(args) == 3 && args[0] == "verify-signature"
			return verifySignature(args[1], args[2], input)
		case "replace":
			// @ assert len(args) == 3 && args[0] == "replace"
			var policy /*@@@*/ pathPolicy
			if err := json.NewDecoder(input).Decode(&policy); err != nil {
				return err
			}
			return replaceAuthority(args[1], args[2], policy)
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
	// @ assert parent > 0 && errno == 0
	return nil
}

// main reads os.Args, a global of another package that Gobra cannot frame.
//
// @ trusted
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
