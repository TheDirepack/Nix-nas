package nasdoctor

import (
	"errors"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// host is a machine whose tools answer with fixed text.
type host struct {
	units          map[string]string
	requires       string
	wants          string
	applications   string
	applicationErr string
}

func runningAppliance() *host {
	return &host{
		units: map[string]string{
			"nas-managed-services-reconcile.service": "ActiveState=inactive Type=oneshot Result=success ExecMainStartTimestampMonotonic=9",
			identitySync:                             "ActiveState=inactive Type=oneshot Result=success ExecMainStartTimestampMonotonic=9",
		},
		requires: "nas-storage-mount-guard.service postgresql.service authentik.service caddy.service",
		wants:    "network-online.target ntfy-sh.service nas-doctor.timer nas-managed-services-reconcile.service",
		applications: `{"services":[{"id":"files","label":"Files","problems":[],"milestones":{"converged":"yes"}}],
			"authentikProjection":{"outcome":"converged"}}`,
	}
}

func (h *host) run(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
	result := nascommon.CommandResult{}
	switch {
	case argv[0] == "zpool":
		result.Stdout = "tank\tONLINE\t40%\n"
	case argv[0] == "systemctl" && argv[1] == "show":
		if h.units == nil {
			return result, errors.New("no system bus")
		}
		for _, unit := range argv[4:] {
			state := h.units[unit]
			if state == "" {
				state = "ActiveState=active"
			}
			result.Stdout += "Id=" + unit + "\n" + strings.ReplaceAll(state, " ", "\n") + "\n"
			if unit == protectedTarget {
				result.Stdout += "Requires=" + h.requires + "\nWants=" + h.wants + "\n"
			}
			result.Stdout += "\n"
		}
	case len(argv) == 3 && argv[1] == "control":
		result.Stdout, result.Stderr = h.applications, h.applicationErr
		if h.applicationErr != "" {
			result.ReturnCode = 1
		}
	case len(argv) > 1 && argv[1] == "compile-snapshot":
		result.Stdout = `{"effective":{"generation":1}}`
	}
	return result, nil
}

func TestAreasAnswerWhatTheAuthoritiesSay(t *testing.T) {
	const skipped = "ActiveState=inactive Result=success ConditionResult=no ConditionTimestampMonotonic=9"
	healthy := map[string]string{
		"access": "ok", "secrets": "ok", "storage": "ok", "services": "ok",
		"configuration": "failed", "identity": "ok", "backup": "ok", "recovery": "unknown",
	}
	for _, test := range []struct {
		name    string
		change  func(*testing.T, *Doctor, *host)
		want    map[string]string
		mention string
	}{
		{"unlocked", nil, nil, ""},
		{"locked", func(_ *testing.T, d *Doctor, h *host) {
			d.cfg.Ready += ".absent"
			h.units[protectedTarget] = "ActiveState=inactive"
			h.units["ntfy-sh.service"] = "ActiveState=inactive"
		}, map[string]string{"services": "unknown", "identity": "unknown"}, "The NAS is locked"},
		{"locked application credential", func(_ *testing.T, d *Doctor, h *host) {
			d.cfg.Ready += ".absent"
			h.units[protectedTarget] = "ActiveState=inactive"
			h.applications = `{"services":[{"id":"files","problems":[],"credentials":[{"id":"token","problem":"The credential \"token\" is locked; unlock the NAS"}]}]}`
		}, map[string]string{"services": "unknown", "identity": "unknown"}, `files: The credential "token" is locked; unlock the NAS`},
		// The target is active, because systemd counts the skip as a success.
		{"essential unit skipped", func(_ *testing.T, _ *Doctor, h *host) {
			h.units["nas-storage-mount-guard.service"] = skipped
		}, map[string]string{"storage": "failed"}, "nas-storage-mount-guard.service was skipped"},
		{"sign-in down", func(_ *testing.T, _ *Doctor, h *host) {
			h.units["nas-authentik-proxy-outpost.service"] = "ActiveState=failed Result=start-limit-hit"
		}, map[string]string{"access": "failed"}, "used up its start attempts"},
		{"monitoring down", func(_ *testing.T, _ *Doctor, h *host) {
			h.units["ntfy-sh.service"] = "ActiveState=failed Result=exit-code"
		}, map[string]string{"services": "attention"}, "ntfy-sh.service failed (exit-code)"},
		{"monitoring skipped", func(_ *testing.T, _ *Doctor, h *host) {
			h.units["ntfy-sh.service"] = skipped
		}, map[string]string{"services": "attention"}, "ntfy-sh.service was skipped"},
		{"schedule stopped", func(_ *testing.T, _ *Doctor, h *host) {
			h.units["nas-doctor.timer"] = "ActiveState=inactive"
		}, map[string]string{"services": "attention"}, "nas-doctor.timer is stopped"},
		{"no answer from systemd", func(_ *testing.T, _ *Doctor, h *host) { h.units = nil },
			map[string]string{"access": "unknown", "secrets": "unknown", "services": "unknown", "identity": "unknown"}, "no system bus"},
		{"unit without an answer", func(_ *testing.T, _ *Doctor, h *host) { h.units["caddy.service"] = "ActiveState=maintenance" },
			map[string]string{"access": "unknown"}, "caddy.service"},
		{"unlocked without its services", func(_ *testing.T, _ *Doctor, h *host) { h.units[protectedTarget] = "ActiveState=failed" },
			map[string]string{"secrets": "failed"}, "were not started completely"},
		{"services without their secrets", func(_ *testing.T, d *Doctor, _ *host) { d.cfg.Ready += ".absent" },
			map[string]string{"secrets": "failed", "services": "unknown", "identity": "unknown"}, "although the machine secrets are locked"},
		{"unlock in progress", func(_ *testing.T, _ *Doctor, h *host) { h.units[protectedTarget] = "ActiveState=activating" },
			map[string]string{"secrets": "attention"}, "are starting"},
		{"bootstrap token", func(t *testing.T, d *Doctor, _ *host) { write(t, d.cfg.TokenWarning, "replace it\n") },
			map[string]string{"secrets": "attention"}, "replace it"},
		{"passwords changed since their copy", func(t *testing.T, d *Doctor, _ *host) { write(t, d.cfg.Database, "changed") },
			map[string]string{"secrets": "attention"}, "changed since its last copy"},
		{"passwords never copied", func(t *testing.T, d *Doctor, _ *host) {
			if err := os.Remove(d.cfg.DatabaseCopy); err != nil {
				t.Fatal(err)
			}
		}, map[string]string{"secrets": "attention"}, "No copy of the password database"},
		{"application without its unit", func(_ *testing.T, _ *Doctor, h *host) {
			h.applications = `{"services":[{"id":"files","problems":["files.service is stopped"],"milestones":{"converged":"no"}}],"authentikProjection":{"outcome":"converged"}}`
		}, map[string]string{"services": "attention"}, "files: files.service is stopped"},
		{"application nobody saw", func(_ *testing.T, _ *Doctor, h *host) {
			h.applications = `{"services":[{"id":"files","problems":[],"milestones":{"converged":"unknown"}}],"authentikProjection":{"outcome":"converged"}}`
		}, map[string]string{"services": "unknown"}, "The state of an application is unknown"},
		{"no application status", func(_ *testing.T, _ *Doctor, h *host) { h.applicationErr = "authority unreadable" },
			map[string]string{"services": "unknown", "identity": "unknown"}, "authority unreadable"},
		{"access rules of an earlier state", func(_ *testing.T, _ *Doctor, h *host) {
			h.applications = `{"services":[],"authentikProjection":{"outcome":"generation-not-observed"}}`
		}, map[string]string{"identity": "stale"}, "earlier state"},
		{"access rules not written", func(_ *testing.T, _ *Doctor, h *host) {
			h.applications = `{"services":[],"authentikProjection":{"outcome":"exhausted","observation":{"lastError":"import (exit 1)"}}}`
		}, map[string]string{"identity": "attention"}, "import (exit 1)"},
		{"identity check failed", func(_ *testing.T, _ *Doctor, h *host) { h.units[identitySync] = "ActiveState=failed Result=exit-code" },
			map[string]string{"identity": "attention"}, "nas-identity-sync.service failed"},
		{"identity never checked", func(_ *testing.T, _ *Doctor, h *host) { h.units[identitySync] = "ActiveState=inactive" },
			map[string]string{"identity": "unknown"}, "was not checked yet"},
		{"old backup", func(_ *testing.T, d *Doctor, _ *host) {
			d.backup = func() backupstatus.Status {
				return backupstatus.Status{Rows: []backupstatus.Row{{ID: "last-backup", State: "ok"}, {ID: "backup-age", State: "attention"}}}
			}
		}, map[string]string{"backup": "stale"}, "The backup needs attention"},
		{"failed and old backup", func(_ *testing.T, d *Doctor, _ *host) {
			d.backup = func() backupstatus.Status {
				return backupstatus.Status{Rows: []backupstatus.Row{{ID: "last-backup", State: "attention"}, {ID: "backup-age", State: "attention"}}}
			}
		}, map[string]string{"backup": "failed"}, "The backup needs attention"},
		{"interrupted update", func(t *testing.T, d *Doctor, _ *host) { write(t, d.cfg.Update.Journal, unfinishedUpdate) },
			map[string]string{"recovery": "failed"}, "power"},
	} {
		t.Run(test.name, func(t *testing.T) {
			d, _ := fixture(t)
			machine := runningAppliance()
			// The fixture has no release, so the configuration area always fails.
			write(t, d.cfg.SetupState, "{}")
			write(t, d.cfg.Ready, "")
			copyDatabase(t, d)
			if test.change != nil {
				test.change(t, d, machine)
			}
			d.run = machine.run
			report := d.Build(false)
			want := maps.Clone(healthy)
			maps.Copy(want, test.want)
			got := map[string]string{}
			for _, area := range report.Areas {
				got[area.ID] = area.State
			}
			if !maps.Equal(got, want) {
				t.Errorf("areas %v\n want %v", got, want)
			}
			if human := Human(report); !strings.Contains(human, test.mention) {
				t.Errorf("the report does not mention %q:\n%s", test.mention, human)
			}
		})
	}
}

func TestSetupJournalStatusesOfTheWriterAreKnown(t *testing.T) {
	d, _ := fixture(t)
	for status, want := range map[string]Status{
		"pending": Info, "running": Info, "resuming": Info, "reconciled": Info, "cancelled": Info,
		"complete": OK, "failed": Warning, "manual-recovery-required": Critical, "other": Warning,
	} {
		write(t, d.cfg.SetupJournal, `{"status":"`+status+`"}`)
		if got := find(d.setupChecks(), "setup.journal"); got.Status != want || status != "other" && strings.Contains(got.Summary, "unknown") {
			t.Errorf("%s: %+v", status, got)
		}
	}
}
