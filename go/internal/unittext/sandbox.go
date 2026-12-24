package unittext

import (
	"fmt"
	"strings"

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
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return "", fmt.Errorf("%s may not include control-plane path %s", label, path)
		}
	}
	return path, nil
}
