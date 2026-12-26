// Command nas-installer installs the NAS from the installer image.
package main

import (
	"fmt"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/installer"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: nas-installer SOURCE REPOSITORY REVISION")
		os.Exit(2)
	}
	err := installer.Main(os.Args[1], os.Args[2], os.Args[3])
	if err == nil {
		err = installer.Restart()
	}
	if installer.Cancelled(err) {
		fmt.Println("\nStopped. Type nas-installer to begin again.")
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nnas-installer: %v.\n", err)
		os.Exit(1)
	}
}
