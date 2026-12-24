package osupdate

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

func TestArguments(t *testing.T) {
	for _, test := range []struct {
		args  string
		code  int
		words string
	}{
		{"--help", 0, "Usage: nas-update"},
		{"--nonsense", 2, "Unknown option: --nonsense"},
		{"--json", 2, "--json requires --status."},
		{"--acknowledge-recovery --apply", 2, "cannot be combined"},
	} {
		var out bytes.Buffer
		if code := run(strings.Fields(test.args), os.LookupEnv, nil, &out, &out, 1000, nil); code != test.code || !strings.Contains(out.String(), test.words) {
			t.Errorf("%s: %d %s", test.args, code, out.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"--status"}, os.LookupEnv, nil, &out, &out, 1000, nil); code != 1 || !strings.Contains(out.String(), "as root") {
		t.Errorf("without root: %d %s", code, out.String())
	}
}

func TestSettings(t *testing.T) {
	h := newHost(t)
	t.Setenv("NAS_UPDATE_STATE_RETAIN_COUNT", "21")
	h.ended(h.update(), 2, "", "NAS_UPDATE_STATE_RETAIN_COUNT must be an integer between 0 and 20.")
	t.Setenv("NAS_UPDATE_STATE_RETAIN_COUNT", "")
	t.Setenv("PATH", h.at("bin"))
	h.ended(h.update(), 1, "", "Missing command: git")
}

func TestBusyApplianceIsNotUpdated(t *testing.T) {
	h := newHost(t)
	operation, err := oplock.Acquire("other", []string{"appliance"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer operation.Release()
	// A child of the holder runs inside its operation; a stranger waits.
	h.ended(h.apply(), 0, "complete")
	t.Setenv(oplock.CoordinationTokenEnv, "")
	h.ended(h.apply(), exitBusy, "")
	t.Setenv(oplock.CoordinationTokenEnv, strings.Repeat("0", 64))
	h.ended(h.apply(), exitParentFailed, "")
}

func TestStatusReadsOnly(t *testing.T) {
	h := newHost(t)
	revision := h.git("rev-parse", "--short=12", "HEAD")
	document := h.status()
	if !document.Git || document.Revision != revision || document.Branch != "main" || document.Upstream != nil ||
		*document.Dirty || document.CurrentSystem != h.old || document.AuthorVerified || len(document.ApplyBlockers) != 0 ||
		!document.ExternalProbe.Configured || !*document.ExternalProbe.Valid {
		t.Errorf("%+v", document)
	}
	h.upstream()
	h.commit("local")
	h.write("checkout/new", "")
	h.Signers = h.at("signers")
	document = h.status()
	if *document.Upstream != "origin/main" || *document.Ahead != 1 || *document.Behind != 0 || document.FetchedAt == nil ||
		!*document.Dirty || !document.AuthorVerified {
		t.Errorf("%+v", document)
	}
	h.write("units/"+reconcileUnit, "activating")
	h.Probe = ""
	if got := h.blockers(); got != "external-probe-unconfigured managed-services-reconciling" {
		t.Error(got)
	}
	h.write("units/"+reconcileUnit, "inactive")
	h.write("v2.json", "x")
	h.Probe = "[]"
	if got := h.blockers(); got != "external-probe-invalid applications-unknown" {
		t.Error(got)
	}
	h.write("units/"+protectedTarget, "inactive")
	h.ended(h.update("--status"), 0, "", "Upstream: origin/main", "External probe: invalid:", "Protected services are stopped.")
	for line := range strings.Lines(h.log()) {
		if !strings.HasPrefix(line, "systemctl is-active ") {
			t.Errorf("status ran %s", line)
		}
	}
	h.git("checkout", "-q", "--detach")
	if got := h.status().Branch; got != "detached" {
		t.Error(got)
	}
}

func TestStatusNeedsOnlyGit(t *testing.T) {
	h := newHost(t)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	h.link(git, "only/git")
	t.Setenv("PATH", h.at("only"))
	if got := h.blockers(); got != "runtime-state-unavailable" {
		t.Error(got)
	}
}

// TestStatusDuringAnUpdate must not call the open journal of a running update
// an interrupted one.
func TestStatusDuringAnUpdate(t *testing.T) {
	h := newHost(t)
	h.hook("probe", "kill -KILL $PPID; sleep 0.1")
	h.killed()
	if h.status().ManualRecovery == nil {
		t.Fatal("the interrupted update is not reported")
	}
	operation, err := oplock.Acquire(lockAction, []string{"appliance"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer operation.Release()
	if left := h.status().ManualRecovery; left != nil {
		t.Errorf("a running update is reported as interrupted: %+v", left)
	}
}
