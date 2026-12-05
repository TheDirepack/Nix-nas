// Command nas-state exports, compares, validates and restores appliance state bundles.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/nasstate"
)

func main() {
	os.Exit(nasstate.Run(os.Args[1:], nasstate.OSGetenv, os.Stdout, os.Stderr))
}
