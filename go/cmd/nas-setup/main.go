// Command nas-setup is the first-start and account provisioning CLI of the NAS
// appliance. It sequences KeePassXC, ZFS storage, Authentik identity and
// Managed Services V2; it owns none of those authorities.
package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/nassetup"
)

func main() {
	syscall.Umask(0o077)
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "nas-setup: unable to disable process dumps:", err)
		os.Exit(1)
	}
	os.Exit(nassetup.Main(os.Args[1:]))
}
