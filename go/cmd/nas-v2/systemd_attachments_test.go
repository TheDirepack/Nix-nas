package main

import (
	"strings"
	"testing"
)

func TestAttachmentDescriptorLimit(t *testing.T) {
	const limit = 16 << 20
	packet := "{}" + strings.Repeat(" ", limit-2)
	projectionOutput(t, 0, packet, "systemd-attachments")
	for _, suffix := range []string{" ", "{}"} {
		if diag := projectionOutput(t, 1, packet+suffix, "systemd-attachments"); !strings.Contains(diag, "exceeds 16 MiB") {
			t.Fatal(diag)
		}
	}
}
