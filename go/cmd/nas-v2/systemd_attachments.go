package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
)

func runSystemdAttachments(args []string, input io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "systemd-attachments reads one descriptor from stdin")
		return 2
	}
	var state systemd.AttachmentInput
	limited := &io.LimitedReader{R: input, N: (16 << 20) + 1}
	err := statefile.DecodeDescriptor(limited, &state)
	if limited.N == 0 {
		err = errors.New("systemd attachment descriptor exceeds 16 MiB")
	}
	var lines []string
	if err == nil {
		lines, err = state.Lines()
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(lines)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
