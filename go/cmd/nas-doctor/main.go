// Command nas-doctor reports appliance authority, drift and recovery state.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/nasdoctor"
)

func main() {
	os.Exit(nasdoctor.Run(os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr))
}
