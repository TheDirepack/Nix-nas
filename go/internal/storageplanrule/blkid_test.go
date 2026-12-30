package storageplanrule

import (
	"slices"
	"strings"
	"testing"
)

func TestParseBlkidKeepsTheEntriesOfDevicesApart(t *testing.T) {
	got := ParseBlkid("DEVNAME=/dev/vda\nTYPE=btrfs\nUUID=aa\nLABEL=a=b\nnoise\n\n" +
		"TYPE=crypto_LUKS\nLABEL=tank\n\n\nDEVNAME=/dev/vdb\nUUID=bb")
	want := []BlkidEntry{{Device: "/dev/vda", Type: "btrfs", UUID: "aa", Label: "a=b"}, {Device: "/dev/vdb", UUID: "bb"}}
	if !slices.Equal(got, want) || ParseBlkid("") != nil {
		t.Fatalf("got %+v", got)
	}
}

// The escaped values are the output of blkid 2.42.
func TestParseBlkidReadsTheEscapesOfTags(t *testing.T) {
	for output, want := range map[string]BlkidEntry{
		`DEVNAME=/dev/disk/by-label/a b\x20c` + "\n" + `LABEL=archive\ disk`: {Device: `/dev/disk/by-label/a b\x20c`, Label: "archive disk"},
		"DEVNAME=/dev/vda\n" + `LABEL=a\\b\"c\$d\` + "`" + `e\<f\>g\'h`:      {Device: "/dev/vda", Label: "a\\b\"c$d`e<f>g'h"},
		"DEVNAME=/dev/vda\n" + `LABEL=\ both\ `:                              {Device: "/dev/vda", Label: " both "},
		"DEVNAME=/dev/vda\nLABEL=FILM-2020":                                  {Device: "/dev/vda", Label: "FILM-2020"},
		"DEVNAME=/dev/vda\n" + `LABEL=cut\`:                                  {Device: "/dev/vda", Label: `cut\`},
	} {
		if got := ParseBlkid(output); len(got) != 1 || got[0] != want {
			t.Errorf("%s: got %+v", output, got)
		}
	}
}

func TestValidLUKSUUID(t *testing.T) {
	for uuid, want := range map[string]bool{
		"": false, "-abc": false, "xyz": false, "ab/cd": false, "ab cd": false, "ab\n": false,
		"11111111-abcd-ABCD-0123": true, "a": true,
		strings.Repeat("a", 128): true, strings.Repeat("a", 129): false,
	} {
		if ValidLUKSUUID(uuid) != want {
			t.Errorf("%q: %v", uuid, !want)
		}
	}
}
