package storageplanrule

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

// BlkidEntry is one block device of `blkid -o export`.
type BlkidEntry struct {
	Device string
	Type   string
	UUID   string
	Label  string
}

// ParseBlkid reads the output of `blkid -o export`. A blank line ends the
// entry of a device, and an entry without DEVNAME is dropped.
//
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> res[i].Device != ""
// @ decreases
func ParseBlkid(output string) (res []BlkidEntry) {
	lines := strings.Split(output, "\n")
	device, kind, uuid, label := "", "", "", ""
	// @ invariant 0 <= i && i <= len(lines)+1
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> res[j].Device != ""
	// @ decreases len(lines) + 1 - i
	for i := 0; i <= len(lines); i++ {
		line := ""
		if i < len(lines) {
			line = strings.TrimSpace(lines[i])
		}
		if line == "" {
			if device != "" {
				res = append( /*@ perm(1/2), @*/ res, BlkidEntry{Device: device, Type: kind, UUID: uuid, Label: label})
			}
			device, kind, uuid, label = "", "", "", ""
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "DEVNAME":
			device = value
		case "TYPE":
			kind = value
		case "UUID":
			uuid = value
		case "LABEL":
			label = value
		}
	}
	return res
}

// ValidLUKSUUID accepts hex digits and hyphens that do not begin with a
// hyphen, so the UUID is safe as an argument, a file name and part of the name
// of a mapper.
//
// @ ensures res == inputrule.WordSpec(uuid, inputrule.Hex, inputrule.HexHyphen, 128)
// @ decreases
func ValidLUKSUUID(uuid string) (res bool) {
	return inputrule.Word(uuid, inputrule.Hex, inputrule.HexHyphen, 128)
}
