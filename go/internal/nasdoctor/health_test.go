package nasdoctor

import (
	"errors"
	"strings"
	"testing"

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
	if got := d.spaceCheck(); got.Status != Warning {
		t.Errorf("low space: %+v", got)
	}
	d.freePercent = func(string) (uint64, error) { return 0, errors.New("no statfs") }
	if got := d.spaceCheck(); got.Status != Indeterminate {
		t.Errorf("unknown space: %+v", got)
	}
}

func TestBackupCheckFollowsTheRecordedRuns(t *testing.T) {
	row := func(id, state string) backupstatus.Row { return backupstatus.Row{ID: id, State: state, Label: id} }
	for want, status := range map[Status]backupstatus.Status{
		OK:      {Rows: []backupstatus.Row{row("repository", "attention"), row("last-backup", "ok"), row("replication", "ok")}},
		Info:    {Rows: []backupstatus.Row{row("last-backup", "unavailable"), row("replication", "ok")}},
		Warning: {Rows: []backupstatus.Row{row("last-backup", "unavailable"), row("replication", "attention")}},
	} {
		if got := backupCheck(status); got.Status != want {
			t.Errorf("want %s: %+v", want, got)
		}
	}
	if got := backupCheck(backupstatus.Status{Error: "no policy"}); got.Status != Warning {
		t.Errorf("unreadable policy: %+v", got)
	}
	if got := backupCheck(backupstatus.Status{}); got.Status != Info {
		t.Errorf("nothing configured: %+v", got)
	}
}
