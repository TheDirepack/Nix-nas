package storageplanrule

import (
	"slices"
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
