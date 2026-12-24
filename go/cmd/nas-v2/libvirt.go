package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type vmDescriptor struct {
	Virsh                  string `json:"virsh"`
	Domain                 string `json:"domain"`
	XML                    string `json:"xml"`
	ShutdownTimeoutSeconds int    `json:"shutdownTimeoutSeconds"`
}

func (vm vmDescriptor) validate() error {
	virsh, err := syspath.NewAbs(vm.Virsh)
	if err != nil || virsh.IsRoot() {
		return errors.New("virsh must be an absolute safe path")
	}
	xml, err := syspath.NewAbs(vm.XML)
	if err != nil || xml.IsRoot() {
		return errors.New("VM XML path must be an absolute safe path")
	}
	if strings.TrimSpace(vm.Domain) == "" || strings.HasPrefix(vm.Domain, "-") || strings.IndexFunc(vm.Domain, unicode.IsControl) >= 0 {
		return errors.New("VM domain must be a non-empty name without control characters or a leading hyphen")
	}
	if vm.ShutdownTimeoutSeconds < 1 || vm.ShutdownTimeoutSeconds > 3600 {
		return errors.New("shutdownTimeoutSeconds must be an integer from 1 to 3600")
	}
	return nil
}

func (vm vmDescriptor) command(parent context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, vm.Virsh, []string(args)...) // #nosec G204 G702 -- pinned virsh and a validated domain or XML path
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		detail := strings.TrimSpace(string(output))
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) != 0 {
			detail = strings.TrimSpace(string(exit.Stderr))
		}
		return "", fmt.Errorf("virsh %s failed: %w: %.2000s", args[0], err, detail)
	}
	return string(output), nil
}

// domainAbsent recognises the libvirt error for an undefined domain. Any other
// virsh failure, such as an unreachable libvirtd, says nothing about the guest.
func domainAbsent(stderr string) bool {
	return strings.Contains(stderr, "Domain not found")
}

func (vm vmDescriptor) stopped(ctx context.Context) (bool, error) {
	state, err := vm.command(ctx, "domstate", vm.Domain)
	var status *exec.ExitError
	switch {
	case errors.As(err, &status) && domainAbsent(string(status.Stderr)):
		return true, nil
	case err != nil:
		return false, err
	default:
		value := strings.ToLower(strings.TrimSpace(state))
		return value == "shut off" || value == "shutoff", nil
	}
}

func (vm vmDescriptor) stop(ctx context.Context) error {
	stopped, err := vm.stopped(ctx)
	if stopped || err != nil {
		return err
	}
	if _, err := vm.command(ctx, "shutdown", vm.Domain); err != nil {
		return err
	}
	deadline, cancel := context.WithTimeout(ctx, time.Duration(vm.ShutdownTimeoutSeconds)*time.Second)
	defer cancel()
	for deadline.Err() == nil {
		stopped, err := vm.stopped(deadline)
		if stopped {
			return nil
		}
		if err != nil && deadline.Err() == nil {
			return err
		}
		nativetool.Wait(deadline, 500*time.Millisecond)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// A guest that ignores the request must not outlive its application.
	fmt.Fprintf(os.Stderr, "nas-v2 vm-stop: VM %q did not shut down within %d seconds; powering it off\n", vm.Domain, vm.ShutdownTimeoutSeconds)
	if _, err := vm.command(ctx, "destroy", vm.Domain); err != nil {
		if stopped, _ := vm.stopped(ctx); stopped {
			return nil
		}
		return err
	}
	return nil
}

func runVM(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "vm-start" && args[0] != "vm-stop") {
		fmt.Fprintln(stderr, "usage: nas-v2 {vm-start|vm-stop} --config FILE")
		return 2
	}
	flags := flag.NewFlagSet("nas-v2 "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated VM descriptor")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	vm := vmDescriptor{ShutdownTimeoutSeconds: 180}
	err := statefile.ReadDescriptor(*path, &vm)
	if err == nil {
		err = vm.validate()
	}
	if err == nil {
		if args[0] == "vm-start" {
			_, err = vm.command(ctx, "create", vm.XML)
		} else {
			err = vm.stop(ctx)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 %s: %v\n", args[0], err)
		return 2
	}
	return 0
}
