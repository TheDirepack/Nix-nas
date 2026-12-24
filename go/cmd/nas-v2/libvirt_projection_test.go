package main

import (
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

func TestPCISelectorGrammarMatchesValidation(t *testing.T) {
	for _, device := range []string{
		"pci:0000:01:00.0", "pci:00ab:0C:1f.7", "pci:0000:01:00.8", "pci:000:01:00.0", "pci:0000:01:00:0",
		"pci:", "pci:anything", "", "/dev/dri/card0", "pci:0000:01:00.0\n", "pci:0000:01:00.0x", "pci:000g:01:00.0",
	} {
		accepted := workloadrule.Accelerator("vm", "passthrough", device, false) == workloadrule.AcceleratorOK
		if accepted != workloadrule.PCISelector(device) {
			t.Errorf("%q: validation %v, projection %v", device, accepted, workloadrule.PCISelector(device))
		}
	}
}
