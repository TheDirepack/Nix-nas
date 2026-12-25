package unittext

import (
	"fmt"

	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// sandboxProtectedPrefixes are host paths a sandbox may never make writable or
// mask with a tmpfs.
var sandboxProtectedPrefixes = []string{
	"/run/nas-control",
	"/run/nas-secrets",
	"/var/lib/nas-control",
	"/var/lib/nas-secrets",
	"/etc/nixos",
	"/nix/store",
	"/boot",
}

// SandboxPath rejects mount-option injection, traversal and host
// control-plane paths in a sandbox writable path or tmpfs mount.
func SandboxPath(label, value string) (string, error) {
	if !nativerule.SafeSandboxMount(value) {
		if value == "/" {
			return "", fmt.Errorf("%s may not be the filesystem root", label)
		}
		return "", fmt.Errorf("%s must be absolute without parent traversal or colon", label)
	}
	absolute, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be absolute without parent traversal or colon", label)
	}
	path := absolute.String()
	for _, prefix := range sandboxProtectedPrefixes {
		if claimrule.Beneath(prefix, path) {
			return "", fmt.Errorf("%s may not include control-plane path %s", label, path)
		}
	}
	return path, nil
}

// WritablePath also rejects a directory that contains a control-plane path. A
// tmpfs over such a directory only hides it; a writable one opens it.
func WritablePath(label, value string) (string, error) {
	path, err := SandboxPath(label, value)
	if err != nil {
		return "", err
	}
	if i := claimrule.Protected(sandboxProtectedPrefixes, path); i >= 0 {
		return "", fmt.Errorf("%s %s may not contain control-plane path %s", label, path, sandboxProtectedPrefixes[i])
	}
	return path, nil
}
