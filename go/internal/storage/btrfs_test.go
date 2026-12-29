package storage

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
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
	if rep, err := b.CheckSnapshots("tank/nas"); err != nil || !rep.OK() {
		t.Fatalf("CheckSnapshots = %+v, %v", rep, err)
	}
	if err := b.Replicate("tank/nas", "tank/backup"); err == nil {
		t.Fatal("expected Replicate refusal for same-pool target")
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

func TestBtrfsEncryptedReplaceWidenGrowAndRebalance(t *testing.T) {
	headerDir := t.TempDir()
	oldUUID := "11111111-1111-1111-1111-111111111111"
	newUUID := "22222222-2222-2222-2222-222222222222"
	oldMapper := MapperPath("tank", oldUUID)
	newMapper := MapperPath("tank", newUUID)
	showOut := "Label: 'tank'  uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n" +
		"\tTotal devices 2 FS bytes used 134217728\n" +
		"\tdevid    1 size 10737418240 used 1073741824 path " + oldMapper + "\n" +
		"\tdevid    2 size 10737418240 used 1073741824 path /dev/mapper/nas-tank-33333333-3333-3333-3333-333333333333\n"
	dfWithSingle := `{"filesystem-df":[{"bg-type":"Data","bg-profile":"RAID1","total":1073741824,"used":134217728},{"bg-type":"Data","bg-profile":"single","total":134217728,"used":65536},{"bg-type":"Metadata","bg-profile":"RAID1","total":268435456,"used":131072}]}`

	var calls []string
	var stdinCalls []string
	replaceFailure := errors.New("native replace failed")
	failReplace := false
	run := func(argv ...string) (Result, error) {
		line := strings.Join(argv, " ")
		calls = append(calls, line)
		switch {
		case failReplace && strings.HasPrefix(line, "btrfs replace start"):
			return Result{}, replaceFailure
		case strings.HasPrefix(line, "btrfs filesystem show"):
			return Result{Stdout: showOut}, nil
		case strings.HasPrefix(line, "findmnt"):
			return Result{Stdout: "/tank " + oldMapper + " ro,degraded,subvol=/nas\n"}, nil
		case strings.HasPrefix(line, "cryptsetup status"):
			return Result{Stdout: "  type: LUKS2\n  cipher: aes-xts-plain64\n  device: /dev/vdb\n"}, nil
		case strings.HasPrefix(line, "cryptsetup luksUUID"):
			return Result{Stdout: newUUID + "\n"}, nil
		case strings.HasPrefix(line, "cryptsetup luksHeaderBackup"):
			return Result{}, os.WriteFile(argv[3], append(append([]byte(nil), luksMagic...), make([]byte, 64)...), 0o600)
		case strings.HasPrefix(line, "btrfs --format json filesystem df"):
			return Result{Stdout: dfWithSingle}, nil
		}
		return Result{}, nil
	}
	keyReader := func(string) (secret.HexKey, error) {
		return secret.NewHexKey(secret.FromBytes([]byte(strings.Repeat("a", 64))), 64, "test key")
	}
	runWithStdin := func(stdin *secret.Payload, argv ...string) (Result, error) {
		if stdin == nil {
			t.Fatalf("expected secret stdin for %q", argv)
		}
		line := strings.Join(argv, " ")
		if strings.Contains(line, strings.Repeat("a", 16)) {
			t.Fatalf("secret leaked into argv: %s", line)
		}
		defer stdin.Destroy()
		pipe, reader, err := secret.NewStdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		if err := stdin.Feed(pipe); err != nil {
			t.Fatal(err)
		}
		key, err := io.ReadAll(reader)
		if err != nil || string(key) != strings.Repeat("a", 64) {
			t.Fatalf("%s did not receive the full fixture key", argv[1])
		}
		stdinCalls = append(stdinCalls, line)
		return Result{}, nil
	}
	b := OpenWith(storageplanrule.Btrfs, run, Programs{
		HeaderBackupDir: headerDir,
		KeyReader:       keyReader,
		RunWithStdin:    runWithStdin,
	})
	id := setuprule.DeviceIdentity{Path: "/dev/vdd", Size: "2097152"}
	approved, verdict := setuprule.Approve([]setuprule.DeviceIdentity{id}, []setuprule.DeviceIdentity{id}, []string{"/dev/vdd"}, true, false)
	if verdict != setuprule.Approved {
		t.Fatalf("Approve: %v", verdict)
	}

	if err := b.Replace("tank", "1", approved); err != nil {
		t.Fatalf("encrypted Replace: %v", err)
	}
	if len(stdinCalls) != 2 || !strings.Contains(stdinCalls[0], "cryptsetup luksFormat") || !strings.Contains(stdinCalls[1], "cryptsetup open") {
		t.Fatalf("unexpected stdin calls: %q", stdinCalls)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"mount -o remount,rw /tank",
		"wipefs --all -- /dev/vdd",
		"cryptsetup luksHeaderBackup",
		"btrfs replace start -B -f 1 " + newMapper + " /tank",
		"btrfs filesystem resize 1:max /tank",
		"btrfs balance start -dprofiles=single,convert=raid1 -mprofiles=single,convert=raid1 /tank",
		"cryptsetup close -- " + MapperName("tank", oldUUID),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("encrypted Replace missing %q in:\n%s", want, joined)
		}
	}
	if err := VerifyLUKSHeaderBackup(LUKSHeaderBackupPath(headerDir, "tank", newUUID)); err != nil {
		t.Fatalf("replacement header backup invalid: %v", err)
	}

	if strings.Index(joined, "cryptsetup luksHeaderBackup") >= strings.Index(joined, "mount -o remount,rw /tank") {
		t.Fatal("replacement made the pool writable before preparing the spare")
	}
	calls, stdinCalls = nil, nil
	failReplace = true
	if err := b.Replace("tank", "1", approved); !errors.Is(err, replaceFailure) {
		t.Fatalf("expected native replace failure, got %v", err)
	}
	if got := calls[len(calls)-1]; got != "mount -o remount,ro /tank" {
		t.Fatalf("failed replacement did not restore the read-only mount: %s", got)
	}
	failReplace = false

	calls, stdinCalls = nil, nil
	if err := b.Widen("tank", Group{Name: "tank", Layout: "single"}, approved); err != nil {
		t.Fatalf("encrypted Widen: %v", err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"btrfs device add -f " + newMapper + " /tank",
		"btrfs balance start -dconvert=raid1 -mconvert=raid1 /tank",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("encrypted Widen missing %q in:\n%s", want, joined)
		}
	}

	calls = nil
	if err := b.Grow("tank", Group{Name: "tank", Members: []Member{{ID: "1"}, {ID: "missing"}}}); err != nil {
		t.Fatalf("encrypted Grow: %v", err)
	}
	joined = strings.Join(calls, "\n")
	if !strings.Contains(joined, "cryptsetup resize "+MapperName("tank", oldUUID)) || !strings.Contains(joined, "btrfs filesystem resize 1:max /tank") {
		t.Fatalf("encrypted Grow calls:\n%s", joined)
	}
}

func TestBtrfsScheduledSnapshotsCheckAndReplicate(t *testing.T) {
	mnt := t.TempDir()
	snapsDir := filepath.Join(mnt, ".snapshots")
	if err := os.MkdirAll(snapsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	// Seed 24 older hourly snapshots plus protected manual/backup/sync snapshots.
	for i := 1; i <= 24; i++ {
		name := "autosnap_" + now.Add(-time.Duration(i)*time.Hour).Format(autosnapTimeLayout) + "_hourly"
		if err := os.Mkdir(filepath.Join(snapsDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	protected := []string{
		"manual-2026-06-14T10-00-00Z",
		"nas-v2-restic-1700000000-1",
		"sync-20260614T100000Z",
	}
	for _, name := range protected {
		if err := os.Mkdir(filepath.Join(snapsDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var deleted []string
	var piped [][2][]string
	var pipeErr error
	remoteDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(remoteDir, "sync-20260614T100000Z"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(argv ...string) (Result, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.HasPrefix(line, "findmnt"):
			return Result{Stdout: mnt + " /dev/vdb rw,subvol=/nas\n"}, nil
		case strings.HasPrefix(line, "btrfs filesystem show"):
			return Result{Stdout: "Label: 'tank'  uuid: aaaa\n\tTotal devices 1 FS bytes used 100\n\tdevid 1 size 1000 used 100 path /dev/vdb\n"}, nil
		case strings.HasPrefix(line, "btrfs --format json subvolume list"):
			return Result{Stdout: `{"subvolume-list":[{"path":"nas"}]}`}, nil
		case strings.HasPrefix(line, "btrfs subvolume snapshot -r"):
			return Result{}, os.MkdirAll(argv[len(argv)-1], 0o755)
		case strings.HasPrefix(line, "btrfs subvolume delete"):
			target := argv[len(argv)-1]
			deleted = append(deleted, filepath.Base(target))
			return Result{}, os.RemoveAll(target)
		case strings.HasPrefix(line, "ssh -- backup@host ls -1 -- /srv/replicas"):
			return Result{Stdout: "sync-20260614T100000Z\n"}, nil
		}
		return Result{}, nil
	}
	b := OpenWith(storageplanrule.Btrfs, run, Programs{
		StorageRoot: mnt,
		Now:         func() time.Time { return now },
		StreamPipe: func(sendArgv, recvArgv []string) error {
			piped = append(piped, [2][]string{sendArgv, recvArgv})
			return pipeErr
		},
	})

	// Before TakeDueSnapshots, daily/weekly/monthly/yearly are missing -> CheckSnapshots fails.
	rep, err := b.CheckSnapshots("tank/nas")
	if err != nil || rep.OK() || len(rep.Problems) < 4 {
		t.Fatalf("expected missing cadences report, got %+v, %v", rep, err)
	}

	// TakeDueSnapshots creates all 5 cadences and prunes only the 25th oldest hourly snapshot.
	if err := b.TakeDueSnapshots("tank/nas"); err != nil {
		t.Fatalf("TakeDueSnapshots: %v", err)
	}
	oldestHourly := "autosnap_" + now.Add(-24*time.Hour).Format(autosnapTimeLayout) + "_hourly"
	if !slices.Equal(deleted, []string{oldestHourly}) {
		t.Fatalf("deleted = %q, want [%s]", deleted, oldestHourly)
	}
	for _, keep := range protected {
		if _, err := os.Stat(filepath.Join(snapsDir, keep)); err != nil {
			t.Fatalf("protected snapshot %s was deleted: %v", keep, err)
		}
	}

	// CheckSnapshots now passes.
	rep, err = b.CheckSnapshots("tank/nas")
	if err != nil || !rep.OK() {
		t.Fatalf("expected fresh snapshots report, got %+v, %v", rep, err)
	}

	// NewestSnapshots accepts a direct mountpoint path without invoking findmnt/btrfs.
	direct, err := Open(storageplanrule.Btrfs, func(...string) (Result, error) {
		return Result{}, errors.New("unexpected command")
	}).NewestSnapshots(mnt)
	if err != nil || len(direct) == 0 {
		t.Fatalf("direct NewestSnapshots(%s) = %d, %v", mnt, len(direct), err)
	}

	// Replicate refuses invalid/same-pool/in-mountpoint targets.
	for _, bad := range []string{"", "-flag", "tank/replicas", mnt, filepath.Join(mnt, "sub"), "relative/path", "-host:/dir", "host:rel"} {
		if err := b.Replicate("tank/nas", bad); err == nil {
			t.Errorf("Replicate accepted bad target %q", bad)
		}
	}

	// Incremental local replication uses common sync-* parent and prunes old sync-*.
	if err := b.Replicate("tank/nas", remoteDir); err != nil {
		t.Fatalf("local Replicate: %v", err)
	}
	if len(piped) != 1 || !slices.Contains(piped[0][0], "-p") || !slices.Contains(piped[0][1], remoteDir) {
		t.Fatalf("unexpected local replication pipe: %+v", piped)
	}
	if !slices.Contains(deleted, "sync-20260614T100000Z") {
		t.Fatalf("old sync snapshot was not pruned: %q", deleted)
	}

	// Remote SSH replication streams over ssh and cleans up on failure.
	pipeErr = fmt.Errorf("ssh broken")
	if err := b.Replicate("tank/nas", "backup@host:/srv/replicas"); err == nil {
		t.Fatal("expected remote replication error on pipe failure")
	}
	if len(piped) != 2 || piped[1][1][0] != "ssh" || !slices.Contains(piped[1][1], "btrfs") {
		t.Fatalf("unexpected remote replication pipe: %+v", piped[1])
	}
}

func TestBtrfsPipesStdinAndErrorPaths(t *testing.T) {
	b := btrfs{tools: tools{name: storageplanrule.Btrfs}}
	// Real OS streamPipe success and error paths.
	if err := b.streamPipe([]string{"sh", "-c", "printf hello"}, []string{"sh", "-c", "cat >/dev/null"}); err != nil {
		t.Fatalf("streamPipe ok: %v", err)
	}
	if err := b.streamPipe(nil, []string{"true"}); err == nil {
		t.Fatal("expected empty sendArgv error")
	}
	if err := b.streamPipe([]string{"false"}, []string{"true"}); err == nil {
		t.Fatal("expected send failure error")
	}
	if err := b.streamPipe([]string{"true"}, []string{"false"}); err == nil {
		t.Fatal("expected recv failure error")
	}

	// Real OS runWithStdin passes secret payload via stdin.
	key, err := secret.NewHexKey(secret.FromBytes([]byte(strings.Repeat("b", 64))), 64, "test key")
	if err != nil {
		t.Fatal(err)
	}
	defer key.Secret().Destroy()
	payload := secret.Exact(key)
	defer payload.Destroy()
	res, err := b.runWithStdin(&payload, "cat")
	if err != nil || res.Code != 0 || res.Stdout != strings.Repeat("b", 64) {
		t.Fatalf("runWithStdin cat = %+v, %v", res, err)
	}
	if _, err := b.runWithStdin(nil); err == nil {
		t.Fatal("expected empty argv error")
	}

	// listSubvolumes plain-text fallback.
	bFallback := btrfs{tools: tools{name: storageplanrule.Btrfs, run: func(argv ...string) (Result, error) {
		if slices.Contains(argv, "--format") {
			return Result{Code: 1, Stderr: "unsupported"}, nil
		}
		return Result{Stdout: "ID 256 gen 10 top level 5 path nas\nID 257 gen 11 top level 256 path nas/app1\n"}, nil
	}}}
	svs, err := bFallback.listSubvolumes("/tank")
	if err != nil || !slices.Equal(svs, []string{"nas", "nas/app1"}) {
		t.Fatalf("listSubvolumes fallback = %q, %v", svs, err)
	}

	// CheckMount error paths: wrong fstype, wrong subvol, mixed encrypted/plain, encryption mismatch.
	for name, run := range map[string]Run{
		"not mounted": func(...string) (Result, error) { return Result{Code: 1}, nil },
		"wrong fstype": func(...string) (Result, error) {
			return Result{Stdout: "ext4 /dev/vdb rw,subvol=/nas\n"}, nil
		},
		"wrong subvol": func(...string) (Result, error) {
			return Result{Stdout: "btrfs /dev/vdb rw,subvol=/other\n"}, nil
		},
		"mixed encrypted": func(argv ...string) (Result, error) {
			line := strings.Join(argv, " ")
			switch {
			case strings.HasPrefix(line, "findmnt"):
				return Result{Stdout: "btrfs /dev/vdb rw,subvol=/nas\n"}, nil
			case strings.HasPrefix(line, "btrfs filesystem show"):
				return Result{Stdout: "Label: 'tank'  uuid: aaaa\n\tTotal devices 2 FS bytes used 100\n\tdevid 1 size 100 used 10 path /dev/mapper/nas-tank-1111\n\tdevid 2 size 100 used 10 path /dev/vdc\n"}, nil
			case strings.HasPrefix(line, "cryptsetup status /dev/mapper/nas-tank-1111"):
				return Result{Stdout: "  type: LUKS2\n  cipher: aes-xts-plain64\n"}, nil
			}
			return Result{Code: 1}, nil
		},
	} {
		if err := Open(storageplanrule.Btrfs, run).CheckMount("tank/nas", Mounted{Mountpoint: "/tank"}); err == nil {
			t.Errorf("CheckMount %s unexpectedly passed", name)
		}
	}

	// prepareDiskForEncryptedPool failure paths.
	if _, err := (btrfs{programs: Programs{KeyReader: func(string) (secret.HexKey, error) {
		return secret.HexKey{}, errors.New("no key")
	}}}).prepareDiskForEncryptedPool("tank", "", "/dev/vdc"); err == nil {
		t.Fatal("expected key read failure")
	}
	validKey := func(string) (secret.HexKey, error) {
		return secret.NewHexKey(secret.FromBytes([]byte(strings.Repeat("c", 64))), 64, "k")
	}
	if _, err := (btrfs{programs: Programs{
		KeyReader:    validKey,
		RunWithStdin: func(*secret.Payload, ...string) (Result, error) { return Result{Code: 1, Stderr: "fmt err"}, nil },
	}}).prepareDiskForEncryptedPool("tank", "", "/dev/vdc"); err == nil {
		t.Fatal("expected luksFormat failure")
	}
	if _, err := (btrfs{
		tools: tools{run: func(argv ...string) (Result, error) {
			if len(argv) > 1 && argv[1] == "luksUUID" {
				return Result{Stdout: "-bad-uuid\n"}, nil
			}
			return Result{}, nil
		}},
		programs: Programs{
			KeyReader:    validKey,
			RunWithStdin: func(*secret.Payload, ...string) (Result, error) { return Result{}, nil },
		},
	}).prepareDiskForEncryptedPool("tank", "aes-xts-plain64", "/dev/vdc"); err == nil {
		t.Fatal("expected invalid UUID failure")
	}
}

func TestBtrfsCheckMountAcceptsEncryptedPoolWithMissingMember(t *testing.T) {
	const mapper = "/dev/mapper/nas-tank-1111"
	backend := Open(storageplanrule.Btrfs, func(argv ...string) (Result, error) {
		switch strings.Join(argv[:2], " ") {
		case "findmnt -n":
			return Result{Stdout: "btrfs " + mapper + " ro,degraded,subvol=/nas\n"}, nil
		case "btrfs filesystem":
			return Result{Stdout: "Label: 'tank'  uuid: aaaa\n\tTotal devices 2 FS bytes used 100\n" +
				"\tdevid 1 size 100 used 10 path " + mapper + "\n" +
				"\tdevid 2 size 0 used 0 path <missing disk> MISSING\n"}, nil
		case "cryptsetup status":
			if argv[2] != mapper {
				return Result{Code: 1}, nil
			}
			return Result{Stdout: "type: LUKS2\ncipher: aes-xts-plain64\n"}, nil
		}
		return Result{Code: 1}, nil
	})
	encrypted := true
	if err := backend.CheckMount("tank/nas", Mounted{Mountpoint: "/tank", Encrypted: &encrypted}); err != nil {
		t.Fatal(err)
	}
}
