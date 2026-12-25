// Command nas-lan-management closes SSH and the administration pages on the LAN,
// so that only another network, such as a VPN, and the local console have them.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/lanmanagement"
)

func main() {
	os.Exit(lanmanagement.Main(os.Args[1:], os.Stdout, os.Stderr))
}
