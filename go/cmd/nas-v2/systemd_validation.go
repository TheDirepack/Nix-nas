package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runSystemdValidation(ctx context.Context, args []string, input io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-validate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var tools projection.ValidationTools
	flags.StringVar(&tools.Analyzer, "analyzer", "", "pinned systemd-analyze executable")
	flags.StringVar(&tools.Quadlet, "quadlet", "", "pinned Quadlet generator executable")
	flags.StringVar(&tools.Libvirt, "libvirt", "", "pinned virt-xml-validate executable")
	quadletOnly := flags.Bool("quadlet-only", false, "validate Quadlet definitions with the generator in dry-run mode")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("generated systemd validation input exceeds its size limit")
	}
	var files map[string][]byte
	if err == nil {
		err = json.Unmarshal(raw, &files)
	}
	if err == nil && files == nil {
		err = errors.New("generated systemd validation input must be a file map")
	}
	if err == nil {
		for path := range files {
			if strings.ContainsAny(path, "\x00\n\r") {
				err = errors.New("generated systemd validation path contains a forbidden control character")
				break
			}
		}
	}
	if err == nil {
		err = projection.VerifySystemd(ctx, tools, files, *quadletOnly)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
