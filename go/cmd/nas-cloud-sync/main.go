// Command nas-cloud-sync runs one cloud sync task and records its result.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/cloudsync"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	status := cloudsync.Main(ctx, os.Args[1:], os.Environ(), os.Stderr)
	stop()
	os.Exit(status)
}
