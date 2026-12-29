package storage

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

func TestLUKSHeaderBackupAndVerify(t *testing.T) {
	dir := t.TempDir()
	uuid := "11111111-2222-3333-4444-555555555555"
	fakeRun := func(argv ...string) (Result, error) {
		if argv[0] == "blkid" {
			return Result{Stdout: "DEVNAME=/dev/vdb\nTYPE=crypto_LUKS\nUUID=" + uuid + "\nLABEL=tank\n\n"}, nil
		}
		if argv[0] == "cryptsetup" && argv[1] == "luksHeaderBackup" {
			outPath := argv[3]
			data := append(append([]byte(nil), luksMagic...), make([]byte, 4096)...)
			if err := os.WriteFile(outPath, data, 0o600); err != nil {
				return Result{Code: 1, Stderr: err.Error()}, nil
			}
			return Result{}, nil
		}
		return Result{Code: 1, Stderr: "unexpected: " + strings.Join(argv, " ")}, nil
	}
	count, err := BackupPoolLUKSHeaders(fakeRun, "cryptsetup", "blkid", dir, "tank")
	if err != nil || count != 1 {
		t.Fatalf("BackupPoolLUKSHeaders: count=%d err=%v", count, err)
	}
	missing, invalid := VerifyLUKSHeaderBackups(dir, "tank", []string{uuid})
	if len(missing) != 0 || len(invalid) != 0 {
		t.Fatalf("verify failed: missing=%v invalid=%v", missing, invalid)
	}
	// Missing UUID reported.
	missing, invalid = VerifyLUKSHeaderBackups(dir, "tank", []string{uuid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"})
	if len(missing) != 1 || len(invalid) != 0 {
		t.Fatalf("expected 1 missing, got missing=%v invalid=%v", missing, invalid)
	}
	// Corrupt gzip header detected.
	dst := LUKSHeaderBackupPath(dir, "tank", uuid)
	if err := os.WriteFile(dst, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing, invalid = VerifyLUKSHeaderBackups(dir, "tank", []string{uuid})
	if len(missing) != 0 || len(invalid) != 1 {
		t.Fatalf("expected 1 invalid, got missing=%v invalid=%v", missing, invalid)
	}
	// Valid gzip without LUKS magic detected as invalid.
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	_, _ = gz.Write([]byte("NOTLUKS0000000"))
	_ = gz.Close()
	_ = f.Close()
	if err := VerifyLUKSHeaderBackup(dst); err == nil {
		t.Fatal("expected invalid magic error")
	}

	// UUID and mapper validation helpers.
	if ValidUUID("") || ValidUUID("-bad") || ValidUUID("bad/uuid") || !ValidUUID(uuid) {
		t.Fatal("ValidUUID edge cases failed")
	}
	if _, ok := ParseMapperUUID("tank", "/dev/vdb"); ok {
		t.Fatal("ParseMapperUUID accepted raw device")
	}
	if _, ok := ParseMapperUUID("tank", "/dev/mapper/nas-tank-bad/uuid"); ok {
		t.Fatal("ParseMapperUUID accepted invalid uuid")
	}
	if got, ok := ParseMapperUUID("tank", MapperPath("tank", uuid)); !ok || got != uuid {
		t.Fatalf("ParseMapperUUID = %q, %v", got, ok)
	}
	if _, err := BackupLUKSHeader(fakeRun, "cryptsetup", dir, "tank", "/dev/vdb", "-invalid"); err == nil {
		t.Fatal("expected BackupLUKSHeader to reject invalid UUID")
	}
	if _, err := BackupLUKSHeader(func(...string) (Result, error) {
		return Result{Code: 1, Stderr: "denied"}, nil
	}, "cryptsetup", dir, "tank", "/dev/vdb", uuid); err == nil {
		t.Fatal("expected BackupLUKSHeader error on cryptsetup failure")
	}
	if _, err := BackupPoolLUKSHeaders(func(...string) (Result, error) {
		return Result{Code: 1, Stderr: "blkid failed"}, nil
	}, "cryptsetup", "blkid", dir, "tank"); err == nil {
		t.Fatal("expected BackupPoolLUKSHeaders error on blkid failure")
	}
}

func TestBtrfsBackendPoolChecksAndMount(t *testing.T) {
	dir := t.TempDir()
	uuid1 := "11111111-1111-1111-1111-111111111111"
	uuid2 := "22222222-2222-2222-2222-222222222222"
	mapper1 := MapperPath("tank", uuid1)
	mapper2 := MapperPath("tank", uuid2)

	showOut := "Label: 'tank'  uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n" +
		"\tTotal devices 2 FS bytes used 134217728\n" +
		"\tdevid    1 size 10737418240 used 1073741824 path " + mapper1 + "\n" +
		"\tdevid    2 size 21474836480 used 1073741824 path " + mapper2 + "\n"
	usageOut := "Overall:\n    Device size:\t\t 32212254720\n    Device slack:\t\t 4096\n" +
		"    Used:\t\t\t 268435456\n    Free (estimated):\t\t 10000000000\n    Data ratio:\t\t 2.00\n"
	dfJSON := `{"filesystem-df":[{"bg-type":"Data","bg-profile":"RAID1","total":1073741824,"used":134217728},{"bg-type":"Metadata","bg-profile":"RAID1","total":268435456,"used":131072}]}`
	statsJSON := `{"device-stats":[{"device":"` + mapper1 + `","devid":"1","write_io_errs":"0","read_io_errs":"0","flush_io_errs":"0","corruption_errs":"0","generation_errs":"0"},{"device":"` + mapper2 + `","devid":"2","write_io_errs":"0","read_io_errs":"0","flush_io_errs":"0","corruption_errs":"0","generation_errs":"0"}]}`

	// Pre-populate valid LUKS header backups for both disks.
	for _, u := range []string{uuid1, uuid2} {
		_, err := BackupLUKSHeader(func(argv ...string) (Result, error) {
			return Result{}, os.WriteFile(argv[3], append(append([]byte(nil), luksMagic...), make([]byte, 64)...), 0o600)
		}, "cryptsetup", dir, "tank", "/dev/vdb", u)
		if err != nil {
			t.Fatal(err)
		}
	}

	b := OpenWith(storageplanrule.Btrfs, func(argv ...string) (Result, error) {
		cmd := strings.Join(argv, " ")
		switch {
		case strings.HasPrefix(cmd, "btrfs filesystem show"):
			return Result{Stdout: showOut}, nil
		case strings.HasPrefix(cmd, "findmnt -n -r -o TARGET,SOURCE,OPTIONS"):
			return Result{Stdout: "/tank " + mapper1 + "[/nas] rw,noatime,compress=zstd,subvol=/nas\n"}, nil
		case strings.HasPrefix(cmd, "findmnt -n -r -o FSTYPE,SOURCE,OPTIONS"):
			return Result{Stdout: "btrfs " + mapper1 + "[/nas] rw,noatime,compress=zstd,subvol=/nas\n"}, nil
		case strings.HasPrefix(cmd, "btrfs filesystem usage -b"):
			return Result{Stdout: usageOut}, nil
		case strings.HasPrefix(cmd, "btrfs --format json filesystem df"):
			return Result{Stdout: dfJSON}, nil
		case strings.HasPrefix(cmd, "btrfs --format json device stats"):
			return Result{Stdout: statsJSON}, nil
		case strings.HasPrefix(cmd, "cryptsetup status"):
			if strings.Contains(cmd, uuid1) {
				return Result{Stdout: "  type:    LUKS2\n  cipher:  aes-xts-plain64\n  device:  /dev/vdb\n"}, nil
			}
			return Result{Stdout: "  type:    LUKS2\n  cipher:  aes-xts-plain64\n  device:  /dev/vdc\n"}, nil
		case strings.HasPrefix(cmd, "btrfs replace status"), strings.HasPrefix(cmd, "btrfs balance status"):
			return Result{Code: 0, Stdout: "Never started\n"}, nil
		case strings.HasPrefix(cmd, "btrfs scrub status"):
			return Result{Code: 0, Stdout: "Status: finished\n"}, nil
		}
		return Result{}, nil
	}, Programs{HeaderBackupDir: dir, StorageRoot: "/tank"})

	if b.Filesystem() != "btrfs" {
		t.Fatalf("Filesystem = %q", b.Filesystem())
	}
	if present, err := b.PoolPresent("tank"); err != nil || !present {
		t.Fatalf("PoolPresent = %v, %v", present, err)
	}
	pools, err := b.Pools()
	if err != nil || len(pools) != 1 || pools[0].Condition != Online || pools[0].UsedPercent < 0 {
		t.Fatalf("Pools = %+v, %v", pools, err)
	}
	if err := b.ListVolumes(); err != nil {
		t.Fatalf("ListVolumes: %v", err)
	}
	if settings, err := b.VolumeSettings("tank/nas"); err != nil || len(settings) != 0 {
		t.Fatalf("VolumeSettings = %v, %v", settings, err)
	}
	enc, err := b.VolumeEncryption("tank/nas")
	if err != nil || enc != "aes-xts-plain64" {
		t.Fatalf("VolumeEncryption = %q, %v", enc, err)
	}
	wantEnc := true
	if err := b.CheckMount("tank/nas", Mounted{Mountpoint: "/tank", Encrypted: &wantEnc}); err != nil {
		t.Fatalf("CheckMount failed: %v", err)
	}
	wantPlain := false
	if err := b.CheckMount("tank/nas", Mounted{Mountpoint: "/tank", Encrypted: &wantPlain}); err == nil {
		t.Fatal("CheckMount accepted encrypted pool when plain was expected")
	}
	rep, err := b.CheckPool("tank")
	if err != nil || !rep.OK() {
		t.Fatalf("CheckPool = %+v, %v", rep, err)
	}
	if work, err := b.Work(); err != nil || work != "" {
		t.Fatalf("Work = %q, %v", work, err)
	}
	if err := b.Scrub("tank"); err != nil {
		t.Fatalf("Scrub: %v", err)
	}
	rec, err := b.structure("tank", "tank/nas")
	if err != nil || rec.Backend != storageplanrule.Btrfs || rec.Encryption != "aes-xts-plain64" || len(rec.Groups) != 1 || len(rec.Groups[0].Disks) != 2 {
		t.Fatalf("structure = %+v, %v", rec, err)
	}
	if rec.Groups[0].Disks[0].Path != "/dev/vdb" || rec.Groups[0].Disks[0].LUKSUUID != uuid1 {
		t.Fatalf("disk[0] = %+v", rec.Groups[0].Disks[0])
	}
	layout, err := b.Layout("tank")
	if err != nil || layout.Redundancy != storageplanrule.Mirror || !slices.Equal(layout.Devices, []string{"/dev/vdb", "/dev/vdc"}) {
		t.Fatalf("Layout = %+v, %v", layout, err)
	}
	space, err := b.Space("tank/nas")
	if err != nil || space.Used == 0 || space.Free != 10000000000 {
		t.Fatalf("Space = %+v, %v", space, err)
	}
}

func TestBtrfsDegradedTasksImportAndErrors(t *testing.T) {
	dir := t.TempDir()
	uuid1 := "11111111-1111-1111-1111-111111111111"
	mapper1 := MapperPath("tank", uuid1)

	showOut := "Label: 'tank'  uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n" +
		"\tTotal devices 2 FS bytes used 134217728\n" +
		"\tdevid    1 size 10737418240 used 1073741824 path " + mapper1 + "\n" +
		"\t*** Some devices missing\n"
	statsJSON := `{"device-stats":[{"device":"` + mapper1 + `","devid":"1","write_io_errs":"2","read_io_errs":"0","flush_io_errs":"0","corruption_errs":"0","generation_errs":"0"}]}`
	blkidOut := "DEVNAME=/dev/vdb\nTYPE=crypto_LUKS\nUUID=" + uuid1 + "\nLABEL=tank\n\n" +
		"DEVNAME=/dev/vdc\nTYPE=btrfs\nUUID=cccc-dddd\nLABEL=archive\n\n" +
		"DEVNAME=/dev/vdd\nTYPE=crypto_LUKS\nUUID=33333333-3333-3333-3333-333333333333\nLABEL=vault\n\n"

	replaceState := "Started on Mon Jan 1 00:00:00 2026, 42.5% done"
	balanceState := ""
	scrubState := "Status: finished"

	b := OpenWith(storageplanrule.Btrfs, func(argv ...string) (Result, error) {
		cmd := strings.Join(argv, " ")
		switch {
		case strings.HasPrefix(cmd, "btrfs filesystem show"):
			return Result{Stdout: showOut}, nil
		case strings.HasPrefix(cmd, "findmnt -n -r -o TARGET,SOURCE,OPTIONS"):
			return Result{Stdout: "/tank " + mapper1 + "[/nas] ro,degraded,subvol=/nas\n"}, nil
		case strings.HasPrefix(cmd, "btrfs --format json filesystem df"):
			// Trigger plain-text fallback.
			return Result{Code: 1, Stderr: "unsupported"}, nil
		case strings.HasPrefix(cmd, "btrfs filesystem df"):
			return Result{Stdout: "Data, RAID1: total=1GiB, used=128MiB\nData, single: total=8MiB, used=1MiB\nMetadata, RAID1: total=256MiB, used=1MiB\n"}, nil
		case strings.HasPrefix(cmd, "btrfs --format json device stats"):
			return Result{Stdout: statsJSON}, nil
		case strings.HasPrefix(cmd, "btrfs replace status"):
			return Result{Code: 0, Stdout: replaceState}, nil
		case strings.HasPrefix(cmd, "btrfs balance status"):
			if balanceState != "" {
				return Result{Code: 1, Stdout: balanceState}, nil
			}
			return Result{Code: 0, Stdout: "No balance found\n"}, nil
		case strings.HasPrefix(cmd, "btrfs scrub status"):
			return Result{Code: 0, Stdout: scrubState}, nil
		case strings.HasPrefix(cmd, "blkid -o export"):
			return Result{Stdout: blkidOut}, nil
		case strings.HasPrefix(cmd, "cryptsetup status"):
			return Result{Stdout: "  type:    LUKS2\n  cipher:  aes-xts-plain64\n  device:  /dev/vdb\n"}, nil
		}
		return Result{}, nil
	}, Programs{HeaderBackupDir: dir, StorageRoot: "/tank"})

	pools, err := b.Pools()
	if err != nil || len(pools) != 1 || pools[0].Condition != Degraded {
		t.Fatalf("Pools = %+v, %v", pools, err)
	}
	// CheckPool flags degraded state, read-only notice, missing disk, device errors, and missing LUKS header backup.
	rep, err := b.CheckPool("tank")
	if err != nil || rep.OK() || len(rep.Problems) < 3 || len(rep.Devices) < 2 {
		t.Fatalf("CheckPool = %+v, %v", rep, err)
	}
	if missingRep, err := b.CheckPool("other"); err != nil || missingRep.OK() {
		t.Fatalf("CheckPool(other) = %+v, %v", missingRep, err)
	}
	// Work reports resilver, balance, and scrub.
	if work, err := b.Work(); err != nil || !strings.Contains(work, "copies its data") {
		t.Fatalf("Work(resilver) = %q, %v", work, err)
	}
	replaceState = "Never started"
	balanceState = "Balance on '/tank' is in progress\n75% left"
	if work, err := b.Work(); err != nil || !strings.Contains(work, "rebalances") {
		t.Fatalf("Work(balance) = %q, %v", work, err)
	}
	balanceState = ""
	scrubState = "Status: running"
	if work, err := b.Work(); err != nil || !strings.Contains(work, "checks its data") {
		t.Fatalf("Work(scrub) = %q, %v", work, err)
	}
	// Importable excludes mounted tank and lists unmounted archive and encrypted vault.
	imp, err := b.Importable()
	if err != nil || len(imp) != 2 || imp[0].Name != "archive" || imp[1].Name != "vault" || imp[1].Notice == "" {
		t.Fatalf("Importable = %+v, %v", imp, err)
	}
	// InspectPool and AdoptPool.
	insp, err := b.InspectPool("tank")
	if err != nil || len(insp.Volumes) != 1 {
		t.Fatalf("InspectPool = %+v, %v", insp, err)
	}
	if _, err := b.InspectPool("other"); err == nil {
		t.Fatal("expected InspectPool error for absent pool")
	}
	if err := b.AdoptPool("tank", false); err != nil {
		t.Fatalf("AdoptPool: %v", err)
	}
	if err := b.AdoptPool("other", false); err == nil {
		t.Fatal("expected AdoptPool error for absent pool")
	}
}

func TestBtrfsVolumesSnapshotsAndDiskOps(t *testing.T) {
	root := t.TempDir()
	mnt := filepath.Join(root, "tank")
	if err := os.MkdirAll(filepath.Join(mnt, ".snapshots", "manual-2026-01-01T00-00-00Z"), 0o755); err != nil {
		t.Fatal(err)
	}
	var ran []string
	showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 1 FS bytes used 100\n\tdevid 1 size 1000000 used 100 path /dev/vdb\n"

	b := OpenWith(storageplanrule.Btrfs, func(argv ...string) (Result, error) {
		cmd := strings.Join(argv, " ")
		ran = append(ran, cmd)
		switch {
		case strings.HasPrefix(cmd, "btrfs filesystem show"):
			return Result{Stdout: showOut}, nil
		case strings.HasPrefix(cmd, "findmnt -n -r -o TARGET,SOURCE,OPTIONS"):
			return Result{Stdout: mnt + " /dev/vdb[/nas] rw,subvol=/nas\n"}, nil
		case strings.HasPrefix(cmd, "btrfs --format json subvolume list"):
			return Result{Stdout: `{"subvolume-list":[{"path":"nas"},{"path":"nas/.snapshots"},{"path":"nas/app1"}]}`}, nil
		case strings.HasPrefix(cmd, "btrfs subvolume create "):
			_ = os.MkdirAll(argv[len(argv)-1], 0o755)
			return Result{}, nil
		case strings.HasPrefix(cmd, "btrfs subvolume snapshot"):
			_ = os.MkdirAll(argv[len(argv)-1], 0o755)
			return Result{}, nil
		case strings.HasPrefix(cmd, "btrfs subvolume delete "):
			_ = os.RemoveAll(argv[len(argv)-1])
			return Result{}, nil
		case strings.HasPrefix(cmd, "cryptsetup status"):
			return Result{Code: 4, Stderr: "not active"}, nil
		}
		return Result{}, nil
	}, Programs{StorageRoot: mnt})

	if present, err := b.VolumePresent("tank/nas"); err != nil || !present {
		t.Fatalf("VolumePresent(tank/nas) = %v, %v", present, err)
	}
	if present, err := b.VolumePresent("tank/nas/app1"); err != nil || !present {
		t.Fatalf("VolumePresent(tank/nas/app1) = %v, %v", present, err)
	}
	state, err := b.VolumeState("tank/nas")
	if err != nil || !state.Mounted || state.Locked {
		t.Fatalf("VolumeState = %+v, %v", state, err)
	}
	children, err := b.Children("tank/nas")
	if err != nil || !slices.Equal(children, []string{"tank/nas/app1"}) {
		t.Fatalf("Children = %v, %v", children, err)
	}
	if err := b.CreateVolume("tank/nas/app2", filepath.Join(mnt, "app2"), nil); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	if err := b.CreateSnapshots("tank/nas", "manual-2026-01-02T00-00-00Z"); err != nil {
		t.Fatalf("CreateSnapshots: %v", err)
	}
	snaps, err := b.Snapshots("tank/nas")
	if err != nil || len(snaps) < 2 {
		t.Fatalf("Snapshots = %v, %v", snaps, err)
	}
	if rep, err := b.CheckSnapshots("tank/nas"); err != nil || !rep.OK() {
		t.Fatalf("CheckSnapshots = %+v, %v", rep, err)
	}
	if err := b.Clone("tank/nas", "manual-2026-01-02T00-00-00Z", "tank/nas/clone", filepath.Join(mnt, "clone"), nil); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if cloned, err := b.ClonedFrom("tank/nas/clone", "tank/nas@x"); err != nil || cloned {
		t.Fatalf("ClonedFrom = %v, %v", cloned, err)
	}
	if err := b.Promote("tank/nas/clone"); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	if err := b.DestroySnapshot("tank/nas", "manual-2026-01-02T00-00-00Z"); err != nil {
		t.Fatalf("DestroySnapshot: %v", err)
	}
	if err := b.DestroyVolume("tank/nas/app1"); err != nil {
		t.Fatalf("DestroyVolume: %v", err)
	}
	if err := b.TakeDueSnapshots("tank/nas"); err != nil {
		t.Fatalf("TakeDueSnapshots: %v", err)
	}
	if err := b.Replicate("tank/nas", "/backup"); err == nil {
		t.Fatal("expected Replicate placeholder error")
	}
	if err := b.AddGroup("tank", "raid1", setuprule.ApprovedDevices{}); err == nil {
		t.Fatal("expected AddGroup refusal for Btrfs")
	}

	// Plain Widen, Replace, Grow.
	id := setuprule.DeviceIdentity{Path: "/dev/vdc", Size: "2097152"}
	approved, verdict := setuprule.Approve([]setuprule.DeviceIdentity{id}, []setuprule.DeviceIdentity{id}, []string{"/dev/vdc"}, true, false)
	if verdict != setuprule.Approved {
		t.Fatalf("Approve failed: %v", verdict)
	}
	if err := b.Widen("tank", Group{Name: "tank", Layout: "single"}, approved); err != nil {
		t.Fatalf("Widen: %v", err)
	}
	if err := b.Replace("tank", "1", approved); err != nil {
		t.Fatalf("Replace: %v", err)
	}
	if err := b.Grow("tank", Group{Name: "tank", Members: []Member{{ID: "1"}, {ID: "missing"}}}); err != nil {
		t.Fatalf("Grow: %v", err)
	}

	// Locked encrypted pool reported via blkid when not mounted.
	bLocked := OpenWith(storageplanrule.Btrfs, func(argv ...string) (Result, error) {
		cmd := strings.Join(argv, " ")
		switch {
		case strings.HasPrefix(cmd, "findmnt"):
			return Result{Code: 1}, nil
		case strings.HasPrefix(cmd, "btrfs filesystem show"):
			return Result{Code: 1}, nil
		case strings.HasPrefix(cmd, "blkid -o export"):
			return Result{Stdout: "DEVNAME=/dev/vdb\nTYPE=crypto_LUKS\nUUID=11111111-1111-1111-1111-111111111111\nLABEL=tank\n\n"}, nil
		}
		return Result{}, nil
	}, Programs{})
	st, err := bLocked.VolumeState("tank/nas")
	if err != nil || st.Mounted || !st.Locked {
		t.Fatalf("locked VolumeState = %+v, %v", st, err)
	}
	enc, err := bLocked.VolumeEncryption("tank/nas")
	if err != nil || enc != "aes-xts-plain64" {
		t.Fatalf("locked VolumeEncryption = %q, %v", enc, err)
	}
}
