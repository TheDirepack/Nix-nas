// Package libvirt derives the domain of a virtual machine from the XML of its owner, and starts and stops it.
package libvirt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type Descriptor struct {
	Virsh                  string `json:"virsh"`
	Domain                 string `json:"domain"`
	XML                    string `json:"xml"`
	ShutdownTimeoutSeconds int    `json:"shutdownTimeoutSeconds"`
}

func (vm Descriptor) Validate() error {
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

func (vm Descriptor) Command(parent context.Context, args ...string) (string, error) {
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

func (vm Descriptor) stopped(ctx context.Context) (bool, error) {
	state, err := vm.Command(ctx, "domstate", vm.Domain)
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

func (vm Descriptor) Stop(ctx context.Context) error {
	stopped, err := vm.stopped(ctx)
	if stopped || err != nil {
		return err
	}
	if _, err := vm.Command(ctx, "shutdown", vm.Domain); err != nil {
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
	if _, err := vm.Command(ctx, "destroy", vm.Domain); err != nil {
		if stopped, _ := vm.stopped(ctx); stopped {
			return nil
		}
		return err
	}
	return nil
}

func Validate(ctx context.Context, binary string, content []byte) (err error) {
	dir, err := os.MkdirTemp("", "nas-v2-validate-")
	if err != nil {
		return err
	}
	defer statefile.RemoveTreeInto(&err, dir)
	path := filepath.Join(dir, "domain.xml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return err
	}
	return nativetool.Validate(ctx, binary, "virt-xml-validate rejected derived domain XML", dir, nil, path)
}
