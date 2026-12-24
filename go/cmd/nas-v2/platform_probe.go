package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/platform"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runPlatformProbe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 platform-probe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	base := flags.String("base", "", "path to the Nix platform inventory")
	output := flags.String("output", "", "path to the runtime platform inventory")
	drm := flags.String("sys-class-drm", "/sys/class/drm", "DRM device metadata directory")
	dev := flags.String("dev-root", "/dev", "host device directory")
	driver := flags.String("proc-nvidia-gpus", "/proc/driver/nvidia/gpus", "NVIDIA driver metadata directory")
	toolkitDefault := os.Getenv("NAS_V2_NVIDIA_CTK_BIN")
	if toolkitDefault == "" {
		toolkitDefault = "nvidia-ctk"
	}
	toolkit := flags.String("nvidia-ctk-bin", toolkitDefault, "NVIDIA container toolkit executable")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *base == "" || *output == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 platform-probe --base FILE --output FILE")
		return 2
	}
	inventory, err := platform.LoadBase(*base)
	if err == nil {
		inventory, err = platform.Probe(ctx, inventory, *drm, *dev, *driver, *toolkit)
	}
	if err == nil {
		if err = ctx.Err(); err == nil {
			err = statefile.WriteJSON(*output, inventory, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 platform-probe: %v\n", err)
		return 2
	}
	return 0
}
