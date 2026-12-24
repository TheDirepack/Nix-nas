package nasdoctor

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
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
		{d.poolCheck, "tank\tONLINE\t93%\n", 0, Warning, "93% full"},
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
	if got := d.poolCheck(); got.Status != Critical || text(got.Detail) != "tank is not imported" {
		t.Errorf("after setup: %+v", got)
	}
}

func TestUnfinishedUpdateIsCritical(t *testing.T) {
	d, root := fixture(t)
	d.cfg.UpdateRecovery = filepath.Join(root, "marker")
	if got := d.updateChecks(); got != nil {
		t.Errorf("no update: %+v", got)
	}
	write(t, d.cfg.UpdateRecovery, `{"reason":"power"}`)
	if got := d.updateChecks(); len(got) != 1 || got[0].Status != Critical || text(got[0].Detail) != "power" {
		t.Errorf("unfinished: %+v", got)
	}
}

func TestBackupCheckReportsEveryProblem(t *testing.T) {
	d, _ := fixture(t)
	row := func(id, state string) backupstatus.Row { return backupstatus.Row{ID: id, State: state, Label: id} }
	record := &backupstatus.Record{}
	expect := func(name string, status backupstatus.Status, want Status) {
		t.Helper()
		if got := d.backupCheck(status); got.Status != want {
			t.Errorf("%s: want %s: %+v", name, want, got)
		}
	}
	healthy := backupstatus.Status{Rows: []backupstatus.Row{row("last-backup", "ok"), row("replication", "ok"), row("independent-restore", "unavailable")}}
	never := backupstatus.Status{Rows: []backupstatus.Row{row("last-backup", "unavailable")}}
	running := backupstatus.Status{Rows: never.Rows, LastBackup: record}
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
	expect("running now", running, Info)
}
