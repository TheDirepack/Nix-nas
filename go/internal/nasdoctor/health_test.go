package nasdoctor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsync"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

func TestHealthChecksReportTheRunningMachine(t *testing.T) {
	d, _ := fixture(t)
	for _, test := range []struct {
		probe  func() Check
		output string
		code   int
		want   Status
		detail string
	}{
		{d.poolCheck, "tank\tONLINE\t40%\n", 0, OK, ""},
		{d.poolCheck, "tank\tDEGRADED\t40%\n", 0, Warning, "tank is DEGRADED"},
		{d.poolCheck, "tank\tDEGRADED\t40%\nold\tSUSPENDED\t-\n", 0, Critical, "old is SUSPENDED"},
		{d.poolCheck, "tank\tONLINE\t93%\n", 0, Critical, "93% full"},
		{d.poolCheck, "tank\tONLINE\t85%\n", 0, Warning, "85% full"},
		{d.poolCheck, "", 0, Info, ""},
		{d.poolCheck, "", 1, Indeterminate, ""},
		{d.datasetCheck, "yes\navailable\n", 0, OK, ""},
		{d.datasetCheck, "yes\n-\n", 0, OK, ""},
		{d.datasetCheck, "no\nunavailable\n", 0, Info, ""},
		{d.datasetCheck, "no\navailable\n", 0, Critical, ""},
		{d.datasetCheck, "", 1, Critical, ""},
		{d.encryptionCheck, "aes-256-gcm\n", 0, OK, ""},
		{d.encryptionCheck, "off\n", 0, Info, ""},
		{d.encryptionCheck, "", 1, Indeterminate, ""},
		{d.unitCheck, "", 0, OK, ""},
		{d.unitCheck, "a.service loaded failed failed A\nb.service loaded failed failed B\n", 0, Warning, "a.service, b.service"},
		{d.unitCheck, "", 1, Indeterminate, ""},
	} {
		d.run = compiler(test.output, test.code, "")
		if got := test.probe(); got.Status != test.want || !strings.Contains(text(got.Detail), test.detail) {
			t.Errorf("%q: %+v", test.output, got)
		}
	}
	d.freePercent = func(string) (uint64, error) { return 9, nil }
	if got := d.spaceCheck("/boot"); got.Status != Warning {
		t.Errorf("low space: %+v", got)
	}
	d.freePercent = func(string) (uint64, error) { return 0, errors.New("no statfs") }
	if got := d.spaceCheck("/boot"); got.Status != Indeterminate {
		t.Errorf("unknown space: %+v", got)
	}
}

func TestMissingPoolIsCriticalAfterSetup(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.Pool = "tank"
	d.run = compiler("other\tONLINE\t4%\n", 0, "")
	if got := d.poolCheck(); got.Status != OK {
		t.Errorf("before setup: %+v", got)
	}
	write(t, d.cfg.SetupState, "{}")
	if got := d.poolCheck(); got.Status != Info {
		t.Errorf("locked: %+v", got)
	}
	d.run = compiler("", 1, "dataset does not exist")
	if got := d.datasetCheck(); got.Status != Info {
		t.Errorf("locked dataset: %+v", got)
	}
	if got := d.encryptionCheck(); got.Status != Info {
		t.Errorf("locked encryption check: %+v", got)
	}
	write(t, d.cfg.Ready, "")
	d.run = compiler("other\tONLINE\t4%\n", 0, "")
	if got := d.poolCheck(); got.Status != Critical || text(got.Detail) != "tank is not imported" {
		t.Errorf("after setup: %+v", got)
	}
}

func TestPoolCheckNamesTheBackend(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.Pool = "tank"
	write(t, d.cfg.SetupState, "{}")
	write(t, d.cfg.Ready, "")
	poolsAre := func(show string, code int) {
		d.run = func(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
			if argv[0] == "btrfs" && slices.Contains(argv, "show") {
				return nascommon.CommandResult{ReturnCode: code, Stdout: show, Stderr: "failed"}, nil
			}
			return nascommon.CommandResult{ReturnCode: 1}, nil
		}
	}
	d.cfg.StorageBackend = storageplanrule.Btrfs
	const pool = "Label: 'tank'  uuid: aaaa\n\tTotal devices 2 FS bytes used 1\n\tdevid    1 size 10 used 5 path /dev/vda\n"
	for _, test := range []struct {
		show                      string
		code                      int
		status                    Status
		summary, detail, remedied string
	}{
		{pool + "\tdevid    2 size 10 used 5 path /dev/vdb\n", 0, OK, "1 Btrfs pool(s) are online with free space", "", ""},
		{pool + "\t*** Some devices missing\n", 0, Warning, "A Btrfs pool needs attention", "tank is DEGRADED", "btrfs device stats"},
		{"", 0, Critical, "A Btrfs pool needs attention", "tank is not present", "nas-secrets activate"},
		{strings.ReplaceAll(pool, "tank", "archive") + "\t*** Some devices missing\n", 0, Critical, "A Btrfs pool needs attention", "archive is DEGRADED; tank is not present", "replace them or free space. Run lsblk"},
		{"", 3, Indeterminate, "Btrfs pools cannot be inspected", "failed", ""},
	} {
		poolsAre(test.show, test.code)
		got := d.poolCheck()
		if got.Status != test.status || got.Summary != test.summary || !strings.Contains(text(got.Detail), test.detail) ||
			!strings.Contains(text(got.Remediation), test.remedied) || strings.Contains(text(got.Remediation), "zpool") {
			t.Errorf("%q: %+v, %s, %s", test.show, got, text(got.Detail), text(got.Remediation))
		}
		if test.detail == "tank is not present" && strings.Contains(text(got.Remediation), "device stats") {
			t.Errorf("a pool that is not there has no mount: %s", text(got.Remediation))
		}
	}
	d.cfg.Pool = ""
	poolsAre("", 0)
	if got := d.poolCheck(); got.Summary != "No Btrfs pool is present" {
		t.Errorf("no pool: %+v", got)
	}
	d.cfg.StorageBackend = storageplanrule.ZFS
	d.run = compiler("tank\tDEGRADED\t40%\n", 0, "")
	if got := d.poolCheck(); got.Summary != "A ZFS pool needs attention" || !strings.Contains(text(got.Remediation), "zpool status") {
		t.Errorf("ZFS: %+v", got)
	}
}

const unfinishedUpdate = `{"status":"manual-recovery-required","workflow":"os-update","steps":{"rollback":{"status":"failed","error":"power"}}}`

func TestUnfinishedUpdateIsCritical(t *testing.T) {
	d, _ := fixture(t)
	if got := d.updateCheck(); got.Status != OK {
		t.Errorf("no update: %+v", got)
	}
	write(t, d.cfg.Update.Journal, unfinishedUpdate)
	if got := d.updateCheck(); got.Status != Critical || !strings.Contains(text(got.Detail), "power") {
		t.Errorf("unfinished: %+v", got)
	}
	d.operationState = func() (oplock.State, error) {
		return oplock.State{Active: []oplock.ActiveInfo{{Action: "nas-update"}}}, nil
	}
	if got := d.updateCheck(); got.Status != Info {
		t.Errorf("running: %+v", got)
	}
}

func TestBackupCheckReportsEveryProblem(t *testing.T) {
	d, _ := fixture(t)
	row := func(id, state string) backupstatus.Row { return backupstatus.Row{ID: id, State: state, Label: id} }
	expect := func(name string, status backupstatus.Status, want Status) {
		t.Helper()
		if got := d.backupCheck(status); got.Status != want {
			t.Errorf("%s: want %s: %+v", name, want, got)
		}
	}
	healthy := backupstatus.Status{Rows: []backupstatus.Row{row("last-backup", "ok"), row("replication", "ok"), row("independent-restore", "unavailable")}}
	never := backupstatus.Status{Rows: []backupstatus.Row{row("last-backup", "unavailable")}}
	expect("healthy", healthy, OK)
	expect("no second copy", backupstatus.Status{Rows: append(healthy.Rows, row("user-files", "attention"))}, Warning)
	expect("failed", backupstatus.Status{Rows: []backupstatus.Row{row("replication", "attention")}}, Critical)
	expect("backup too old", backupstatus.Status{Rows: append(healthy.Rows, row("backup-age", "attention"))}, Critical)
	expect("blocked clean-up", backupstatus.Status{Rows: append(healthy.Rows, row("cleanup", "attention"))}, Critical)
	expect("no policy", backupstatus.Status{Error: "no policy"}, Warning)
	expect("new appliance", never, Info)
	write(t, d.cfg.SetupState, "{}")
	expect("just set up", never, Info)
	d.now = func() time.Time { return time.Now().Add(firstBackupDeadline + time.Hour) }
	expect("never ran", never, Critical)
	disabled := backupstatus.BackupStatus(&backupstatus.Policy{}, nil)
	expect("never set up", disabled, Critical)
	disabled.Rows = append(disabled.Rows, row("replication", "ok"))
	expect("only a replica", disabled, Warning)
}

func TestCloudSyncChecks(t *testing.T) {
	d, root := fixture(t)
	d.cfg.CloudSync = filepath.Join(root, "cloud-sync.json")
	if got := d.cloudSyncChecks(); got != nil {
		t.Fatalf("no task: %+v", got)
	}
	write(t, d.cfg.CloudSync, "{")
	expect := func(want Status, how Observation, detail string) {
		t.Helper()
		got := d.cloudSyncChecks()
		if len(got) != 1 || got[0].Status != want || got[0].Observation != how || !strings.Contains(text(got[0].Detail), detail) {
			t.Fatalf("%+v", got)
		}
	}
	expect(Indeterminate, "", "cloud-sync.json")
	write(t, d.cfg.CloudSync, `{"schemaVersion":1,"shareRoot":"/tank/shares","recordDirectory":"`+root+`","tasks":{"photos":{
		"direction":"push","folder":"photos","dataset":"tank/nas","remote":"b2:photos","maxDelete":1,"maxDeletePercent":1,"maxAgeDays":1}}}`)
	expect(Info, MissingObservation, "photos: no run has ended yet")
	record := func(status, exit string) {
		t.Helper()
		environ := []string{cloudsync.PolicyEnv + "=" + d.cfg.CloudSync, "SERVICE_RESULT=" + status, "EXIT_CODE=exited", "EXIT_STATUS=" + exit}
		if got := cloudsync.Main(context.Background(), []string{"record", "photos"}, environ, io.Discard); got != 0 {
			t.Fatal(got)
		}
	}
	record("success", "0")
	expect(OK, "", "succeeded at")
	path := filepath.Join(root, "photos.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, strings.ReplaceAll(string(raw), time.Now().UTC().Format("2006-"), "2020-"))
	expect(Critical, StaleObservation, "more than 1 days ago")
	record("exit-code", "25")
	expect(Critical, "", "The folder is empty")
}

func TestAlertsThatFailAreReportedHere(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	directory := t.TempDir()
	d := &Doctor{cfg: Config{Ready: filepath.Join(directory, "ready"), AlertsWork: filepath.Join(directory, "works")}, now: func() time.Time { return now }}
	touch := func(path string, age time.Duration) {
		write(t, path, "")
		if err := os.Chtimes(path, now, now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want ...Status) {
		t.Helper()
		var got []Status
		for _, found := range d.alertCheck() {
			got = append(got, found.Status)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	expect() // locked
	touch(d.cfg.Ready, time.Minute)
	expect() // just unlocked
	touch(d.cfg.Ready, time.Hour)
	expect(Critical)
	touch(d.cfg.AlertsWork, time.Minute)
	expect(OK)
	touch(d.cfg.AlertsWork, time.Hour)
	expect(Critical)
}
