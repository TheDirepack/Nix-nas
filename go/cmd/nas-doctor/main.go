// Command nas-doctor reports appliance authority, drift and recovery state.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/nasdoctor"
	"github.com/TheDirepack/Nix-nas/go/internal/nasstate"
)

func main() {
	os.Exit(nasdoctor.Run(os.Args[1:], nasstate.OSGetenv, os.Stdout, os.Stderr))
}
