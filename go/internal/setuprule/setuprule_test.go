package setuprule

import "testing"

func TestApproveBindsEveryIdentityField(t *testing.T) {
	disk := DeviceIdentity{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/a", DiskSeq: "7", Size: "8"}
	reviewed, paths := []DeviceIdentity{disk}, []string{"/dev/a"}
	approved, refusal := Approve(reviewed, []DeviceIdentity{disk}, paths, true, false)
	if refusal != Approved || len(approved.Devices()) != 1 || approved.Devices()[0] != disk {
		t.Fatalf("identical disk refused: %v %+v", refusal, approved)
	}
	for name, change := range map[string]func(*DeviceIdentity){
		"path":       func(d *DeviceIdentity) { d.Path = "/dev/b" },
		"majorMinor": func(d *DeviceIdentity) { d.MajorMinor = "8:1" },
		"sysPath":    func(d *DeviceIdentity) { d.SysPath = "/sys/devices/b" },
		"diskSeq":    func(d *DeviceIdentity) { d.DiskSeq = "8" },
		"start":      func(d *DeviceIdentity) { d.Start = "2048" },
		"size":       func(d *DeviceIdentity) { d.Size = "16" },
	} {
		other := disk
		change(&other)
		if got, refusal := Approve(reviewed, []DeviceIdentity{other}, paths, true, false); refusal != Changed || len(got.Devices()) != 0 {
			t.Errorf("%s: %v %+v", name, refusal, got)
		}
	}
	captured := []DeviceIdentity{disk}
	approved, _ = Approve(reviewed, captured, paths, true, false)
	captured[0].Path = "/dev/swapped"
	if approved.Devices()[0] != disk {
		t.Fatalf("the approval changed with the caller's slice: %+v", approved)
	}
	alias := disk
	alias.Path = "/dev/alias"
	second := DeviceIdentity{Path: "/dev/b", MajorMinor: "8:16"}
	for name, tc := range map[string]struct {
		reviewed, captured   []DeviceIdentity
		confirmed            []string
		destructive, started bool
		want                 Refusal
	}{
		"nothing captured":  {reviewed, nil, paths, true, false, NothingToCreate},
		"unconfirmed":       {reviewed, reviewed, nil, true, false, Unconfirmed},
		"other confirmed":   {reviewed, reviewed, []string{"/dev/b"}, true, false, Unconfirmed},
		"one repeated":      {[]DeviceIdentity{disk, second}, []DeviceIdentity{disk, second}, []string{"/dev/a", "/dev/a"}, true, false, Unconfirmed},
		"not destructive":   {reviewed, reviewed, paths, false, false, NotDestructive},
		"unreviewed disk":   {nil, reviewed, paths, true, false, Changed},
		"same disk twice":   {[]DeviceIdentity{disk, alias}, []DeviceIdentity{disk, alias}, []string{"/dev/a", "/dev/alias"}, true, false, Repeated},
		"mutation recorded": {reviewed, reviewed, paths, true, true, AlreadyStarted},
	} {
		if got, refusal := Approve(tc.reviewed, tc.captured, tc.confirmed, tc.destructive, tc.started); refusal != tc.want || len(got.Devices()) != 0 {
			t.Errorf("%s: %v %+v", name, refusal, got)
		}
	}
}

func TestExpiredStaysInRange(t *testing.T) {
	const now = int64(1_800_000_000) * nanosecond
	for _, tc := range []struct {
		modified, retain int64
		want             bool
	}{{now - 11*nanosecond, 10, true}, {now - 10*nanosecond, 10, false}, {now + nanosecond, 1, false}, {0, 0, false}, {0, MaxRetainSeconds, true}} {
		if got := Expired(now, tc.modified, tc.retain); got != tc.want {
			t.Errorf("Expired(%d, %d) = %v", tc.modified, tc.retain, got)
		}
	}
}

func TestSecretLineKeepsOneTerminator(t *testing.T) {
	for raw, want := range map[string]int{"a": 1, "a\n": 1, "a\r": 1, "a\r\n": 1, "é\n": 2} {
		if n, ok := SecretLine([]byte(raw)); !ok || n != want {
			t.Errorf("%q: %d %v", raw, n, ok)
		}
	}
	for _, raw := range []string{"", "\n", "\r\n", "a\n\n", "a\n\r", "a\tb", "a\x00", "a\x7f", "a\nb"} {
		if _, ok := SecretLine([]byte(raw)); ok {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestJournalPositionBlocksUnfinishedStorage(t *testing.T) {
	at := func(status, step string) JournalPosition {
		return JournalPosition{FirstStart: true, Status: status, Step: step}
	}
	for _, tc := range []struct {
		position             JournalPosition
		interrupted, blocked bool
	}{
		{at("running", "storage"), true, true},
		{at("manual-recovery-required", "storage"), true, true},
		{at("manual-recovery-required", "identity-accounts"), false, true},
		{at("reconciled", "storage"), false, false},
		{at("running", "identity-accounts"), false, false},
		{JournalPosition{Status: "running", Step: "storage"}, false, false},
	} {
		if p := tc.position; p.StorageInterrupted() != tc.interrupted || p.Blocked() != tc.blocked {
			t.Errorf("%+v: %v %v", p, p.StorageInterrupted(), p.Blocked())
		}
	}
}

func TestPoolShape(t *testing.T) {
	for _, c := range []struct {
		create, wipe bool
		topology     string
		devices      int
		want         Shape
	}{
		{false, false, "single", 0, ShapeOK}, {false, true, "single", 0, ShapeUnrequested}, {false, false, "mirror", 2, ShapeUnrequested},
		{true, false, "single", 1, ShapeOK}, {true, true, "single", 2, ShapeNotSingle}, {true, false, "single", 0, ShapeTooFew},
		{true, false, "stripe", 1, ShapeTooFew}, {true, false, "mirror", 2, ShapeOK}, {true, false, "raidz1", 2, ShapeTooFew},
		{true, false, "raidz2", 4, ShapeOK}, {true, false, "raidz3", 4, ShapeTooFew},
		{true, false, "raid0", 2, ShapeOK}, {true, false, "raid0", 1, ShapeTooFew},
		{true, false, "raid1", 2, ShapeOK}, {true, false, "raid1", 1, ShapeTooFew},
		{true, false, "raid1c3", 3, ShapeOK}, {true, false, "raid1c3", 2, ShapeTooFew},
		{true, false, "raid1c4", 4, ShapeOK}, {true, false, "raid1c4", 3, ShapeTooFew},
		{true, false, "raid10", 4, ShapeOK}, {true, false, "raid10", 3, ShapeTooFew},
		{true, false, "raid5", 3, ShapeUnknown}, {true, false, "raid6", 4, ShapeUnknown},
	} {
		if got := PoolShape(c.create, c.wipe, c.topology, c.devices); got != c.want {
			t.Errorf("PoolShape(%+v) = %v", c, got)
		}
	}
	if ValidAshift(8) || !ValidAshift(9) || !ValidAshift(16) || ValidAshift(17) {
		t.Error("ashift bounds")
	}
}
