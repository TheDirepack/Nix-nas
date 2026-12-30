package installrule

import "testing"

// The assertion in modules/nas/config/validation.nix refuses the same values;
// tests/nixos/invalid has a configuration for each kind.
func TestAcceptRefusesTheHostIDsThatTheConfigurationRefuses(t *testing.T) {
	answers := Answers{Host: "nas", Interface: "eth0", Administrator: "admin", BootDisk: "/dev/disk/by-id/ata-DISK"}
	for id, want := range map[string]Field{
		"c1a05eed": NoField, "C1A05EED": HostIDField, "00000000": HostIDField, "8425e349": HostIDField, "4b327644": HostIDField,
	} {
		answers.HostID = id
		if _, refused := Accept(answers); refused != want {
			t.Errorf("%s: field %d, want %d", id, refused, want)
		}
	}
}
