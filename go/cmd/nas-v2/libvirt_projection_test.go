package main

import (
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2service"
)

func TestPCISelectorGrammarMatchesValidation(t *testing.T) {
	for _, device := range []string{
		"pci:0000:01:00.0", "pci:00ab:0C:1f.7", "pci:0000:01:00.8", "pci:000:01:00.0", "pci:0000:01:00:0",
		"pci:", "pci:anything", "", "/dev/dri/card0", "pci:0000:01:00.0\n", "pci:0000:01:00.0x", "pci:000g:01:00.0",
	} {
		accepted := v2service.Accelerator("vm", "passthrough", device, false) == v2service.AcceleratorOK
		if accepted != v2service.PCISelector(device) {
			t.Errorf("%q: validation %v, projection %v", device, accepted, v2service.PCISelector(device))
		}
	}
}
