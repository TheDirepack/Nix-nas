// Command nas-update validates a revision of the NAS configuration and deploys it with a rollback.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/osupdate"
)

func main() {
	os.Exit(osupdate.Run(os.Args[1:], os.LookupEnv, os.Stdin, os.Stdout, os.Stderr))
}
