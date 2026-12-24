// Command nas-installer installs the NAS from the installer image.
package main

import (
	"fmt"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/installer"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: nas-installer SOURCE")
		os.Exit(2)
	}
	err := installer.Main(os.Args[1])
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
