// Command nas-preset installs applications from ready descriptions.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/preset"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	os.Exit(preset.Main(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}
