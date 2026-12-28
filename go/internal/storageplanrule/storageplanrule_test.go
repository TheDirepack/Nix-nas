package storageplanrule

import (
	"reflect"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

func disk(path, number, seq, start string) setuprule.DeviceIdentity {
	return setuprule.DeviceIdentity{Path: path, MajorMinor: number, SysPath: "/sys/devices/" + seq, DiskSeq: seq, Start: start, Size: "2048"}
}

func TestAuthorize(t *testing.T) {
	a, b := disk("/dev/a", "8:0", "1", ""), disk("/dev/b", "8:16", "2", "")
	other := disk("/dev/a", "8:0", "9", "")
	both := []setuprule.DeviceIdentity{a, b}
	paths := []string{"/dev/a", "/dev/b"}
	tests := []struct {
		name                    string
		poolPresent, createPool bool
		reviewed, observed      []setuprule.DeviceIdentity
		confirmed               []string
		destructive, started    bool
		want                    Verdict
		approved                int
	}{
		{"existing pool approves nothing", true, true, both, both, paths, true, false, Reuse, 0},
		{"existing pool ignores started", true, false, nil, nil, nil, false, true, Reuse, 0},
		{"no pool and no creation", false, false, both, both, paths, true, false, NoPool, 0},
		{"nothing to create", false, true, nil, nil, nil, true, false, Empty, 0},
		{"missing confirmation", false, true, both, both, paths[:1], true, false, Unconfirmed, 0},
		{"confirmed wrong path", false, true, both, both, []string{"/dev/a", "/dev/c"}, true, false, Unconfirmed, 0},
		{"not destructive", false, true, both, both, paths, false, false, NotDestructive, 0},
		{"replaced disk", false, true, both, []setuprule.DeviceIdentity{other, b}, paths, true, false, Changed, 0},
		{"different count", false, true, both[:1], both, paths, true, false, Changed, 0},
		{"storage already started", false, true, both, both, paths, true, true, AlreadyStarted, 0},
		{"same disk twice", false, true, []setuprule.DeviceIdentity{a, a}, []setuprule.DeviceIdentity{a, a}, []string{"/dev/a", "/dev/a"}, true, false, Repeated, 0},
		{"approved", false, true, both, both, paths, true, false, Create, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			approved, got := Authorize(tc.poolPresent, tc.createPool, Review(tc.reviewed), Observe(tc.observed), tc.confirmed, tc.destructive, tc.started)
			if got != tc.want || len(approved.Devices()) != tc.approved {
				t.Fatalf("Authorize = %v with %d disks, want %v with %d", got, len(approved.Devices()), tc.want, tc.approved)
			}
			if got == Create && !reflect.DeepEqual(approved.Devices(), tc.observed) {
				t.Fatalf("approved %v, want the observed disks %v", approved.Devices(), tc.observed)
			}
		})
	}
}

func TestReviewAndObserveCopy(t *testing.T) {
	source := []setuprule.DeviceIdentity{disk("/dev/a", "8:0", "1", "")}
	reviewed, observed := Review(source), Observe(source)
	source[0].Path = "/dev/z"
	if reviewed.disks[0].Path != "/dev/a" || observed.disks[0].Path != "/dev/a" {
		t.Fatal("later changes to the captured slice reached the review")
	}
}

func TestPlanLines(t *testing.T) {
	approve := func(disks ...setuprule.DeviceIdentity) setuprule.ApprovedDevices {
		confirmed := make([]string, len(disks))
		for i, d := range disks {
			confirmed[i] = d.Path
		}
		a, v := Authorize(false, true, Review(disks), Observe(disks), confirmed, true, false)
		if v != Create {
			t.Fatalf("verdict %v", v)
		}
		return a
	}
	first, second := disk("/dev/a", "8:0", "1", ""), disk("/dev/b", "8:16", "2", "2048")
	tests := []struct {
		name      string
		encrypted bool
		wipe      bool
		approved  setuprule.ApprovedDevices
		want      []string
	}{
		{"existing unencrypted", false, false, setuprule.ApprovedDevices{}, []string{"unencrypted", "existing"}},
		{"existing encrypted", true, true, setuprule.ApprovedDevices{}, []string{"encrypted", "existing"}},
		{"one disk", false, false, approve(first), []string{"unencrypted", "create", "mirror", "12", "keep", "1",
			"/dev/a", "8:0", "/sys/devices/1", "1", "-", "2048"}},
		{"two disks encrypted wiped", true, true, approve(first, second), []string{"encrypted", "create", "mirror", "12", "wipe", "2",
			"/dev/a", "8:0", "/sys/devices/1", "1", "-", "2048", "/dev/b", "8:16", "/sys/devices/2", "2", "2048", "2048"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := PlanLines(tc.encrypted, "mirror", 12, tc.wipe, tc.approved); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PlanLines = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStorageIntent(t *testing.T) {
	tests := []struct {
		name        string
		approved    int
		recorded    string
		stepStarted bool
		want        string
	}{
		{"create", 2, "", false, MutationCreate},
		{"reuse", 0, "", false, MutationReuse},
		{"stale reuse label before the step is replaced", 2, MutationReuse, false, MutationCreate},
		{"stale create label before the step is replaced", 0, MutationCreate, false, MutationReuse},
		{"started step keeps its create intent", 0, MutationCreate, true, MutationCreate},
		{"started step keeps its reuse intent", 2, MutationReuse, true, MutationReuse},
		{"started step keeps an unrecognized intent", 2, "?", true, "?"},
		{"started step without an intent follows the decision", 2, "", true, MutationCreate},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Mutation(tc.approved, tc.recorded, tc.stepStarted); got != tc.want {
				t.Fatalf("Mutation = %q, want %q", got, tc.want)
			}
		})
	}
	for recorded, want := range map[string]bool{"": false, "create": true, "reuse": true, "?": true} {
		if Started(recorded, true) != want || Started(recorded, false) {
			t.Fatalf("Started(%q) wrong", recorded)
		}
	}
	for recorded, want := range map[string]bool{"": true, "create": true, "reuse": false, "?": true} {
		if ReconcilePoolRequired(recorded) != want {
			t.Fatalf("ReconcilePoolRequired(%q) = %v", recorded, !want)
		}
	}
}

func TestCapacityLevel(t *testing.T) {
	for used, want := range map[int]Fullness{0: CapacityFine, 79: CapacityFine, 80: CapacityWarning, 89: CapacityWarning, 90: CapacityCritical, 100: CapacityCritical} {
		if got := CapacityLevel(used); got != want {
			t.Errorf("%d%%: %v", used, got)
		}
	}
}

func TestReplicationTargetInPool(t *testing.T) {
	for target, want := range map[string]bool{
		"tank": true, "tank/replicas": true, "tanks/replicas": false, "ta": false, "": false,
		"backup@host:tank/replicas": false, "other/tank": false,
	} {
		if got := InPool(target, "tank"); got != want {
			t.Errorf("%q: %v", target, got)
		}
	}
}
