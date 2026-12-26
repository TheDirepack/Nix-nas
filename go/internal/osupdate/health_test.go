package osupdate

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestUnhealthySystemIsNotUpdated(t *testing.T) {
	for name, test := range map[string]struct{ file, content, words string }{
		"sshd":              {"units/sshd.service", "failed", "sshd is not active"},
		"sshd port":         {"sockets", "LISTEN 0 128 *:443 *:*\n", "sshd is not listening"},
		"caddy port":        {"sockets", "LISTEN 0 128 *:22 *:*\n", "not listening on 443"},
		"no pool":           {"pools", "", "No ZFS pool is imported."},
		"faulted pool":      {"pools", "tank\tFAULTED\t-\n", "ZFS pool tank is FAULTED."},
		"no address":        {"address--o", "", "No trusted interface has a global address"},
		"no route":          {"show-route", "", "has no route"},
		"zone":              {"zone", "public", "is in public instead of nas-lan"},
		"substrate":         {"units/authentik.service", "inactive", "authentik.service is not active"},
		"certificate":       {"ca.crt", "x", "CA certificate of Caddy is invalid"},
		"reconcile pending": {"pending", "", "reconciliation is pending or running"},
		"reconcile running": {"units/" + reconcileUnit, "activating", "reconciliation is pending or running"},
		"edit queued":       {"units/nas-managed-services-source-dirty.service", "activating", "reconciliation is pending or running"},
		"unknown units":     {"v2.json", "[]", "is invalid"},
		"no start units":    {"v2.json", `{"schemaVersion":1}`, "is invalid"},
		"unit name":         {"v2.json", `{"schemaVersion":1,"startUnits":["-x"]}`, "is invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.write(test.file, test.content)
			h.ended(h.apply(), 1, "", test.words)
			h.runs(h.old, h.old)
			if strings.Contains(h.log(), "nix ") {
				t.Errorf("evaluated:\n%s", h.log())
			}
		})
	}
	for name, words := range map[string]string{
		"copyparty.sock": "CopyParty did not answer", "cockpit.sock": "Cockpit did not answer",
		"v2.json": "refusing to guess", "ca.crt": "CA certificate of Caddy is unavailable",
	} {
		t.Run("without "+name, func(t *testing.T) {
			h := newHost(t)
			if err := os.Remove(h.at(name)); err != nil {
				t.Fatal(err)
			}
			h.ended(h.apply(), 1, "", words)
		})
	}
}

func TestToleratedProblemsDoNotStopTheUpdate(t *testing.T) {
	h := newHost(t)
	h.write("pools", "tank\tDEGRADED\t40%\n")
	h.write("units/app.service", "failed")
	h.ended(h.apply(), 0, "complete", "tank is degraded", "are already down and are not checked after the update: app.service")
}

func TestApplicationsGetTimeToStart(t *testing.T) {
	h := newHost(t)
	h.hook("systemctl", `if [ "$3" = app.service ] && new; then
echo x >> "$R/asked"
[ "$(wc -l < "$R/asked")" -gt 3 ] || { echo activating; exit 3; }
fi`)
	h.ended(h.apply(), 0, "complete")

	h = newHost(t)
	h.hook("systemctl", `if [ "$3" = app.service ] && new; then echo activating; exit 3; fi`)
	h.ended(h.apply(), 1, "cancelled", "did not become active within", "app.service (activating)")

	h = newHost(t)
	h.hook("systemctl", `if [ "$3" = app-ready.service ] && new; then echo failed; exit 3; fi`)
	h.ended(h.apply(), 1, "cancelled", "units failed: app-ready.service")
}

func TestOptionalPartsAreNotRequired(t *testing.T) {
	h := newHost(t)
	h.write("v2.json", `{"schemaVersion":1,"startUnits":[]}`)
	if err := os.Remove(h.at("copyparty.sock")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_FIREWALL_ENABLED", "0")
	h.write("zone", "public")
	h.ended(h.apply(), 0, "complete")
}

func TestProbeCommand(t *testing.T) {
	h := newHost(t)
	program := h.at("bin/probe")
	h.write("plain", "")
	for raw, want := range map[string]string{
		`["` + program + `","a b",""]`:  "nonempty JSON string array",
		`["` + program + `","a\u0000"]`: "NUL",
		`["` + program + `","\ud800"]`:  "UTF-8",
		`["` + program + `"`:            "valid JSON",
		`[]`:                            "nonempty",
		`"x"`:                           "nonempty",
		`["probe"]`:                     "not an absolute executable",
		`["` + h.at("plain") + `"]`:     "not an absolute executable",
		`["` + h.at("absent") + `"]`:    "not an absolute executable",
		strings.Repeat("[", 20000) + strings.Repeat("]", 20000): "valid JSON",
	} {
		if _, err := probeCommand(raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60s: %v", raw, err)
		}
	}
	argv, err := probeCommand(`["` + program + `","a b","\\ud800"]`)
	if err != nil || len(argv) != 3 || argv[1] != "a b" || argv[2] != `\ud800` {
		t.Errorf("%q %v", argv, err)
	}
}

func TestAnInvalidProbeStopsApply(t *testing.T) {
	h := newHost(t)
	h.Probe = "[]"
	h.ended(h.apply("--allow-local-health-only"), 1, "", "nonempty JSON string array")
	if strings.Contains(h.log(), "nix ") {
		t.Errorf("evaluated:\n%s", h.log())
	}
	h.Probe = ""
	h.ended(h.apply("--allow-local-health-only"), 0, "complete", "explicit override")
}

func TestAnAdministratorKeepsTheNewSystem(t *testing.T) {
	h := newHost(t)
	h.Probe, h.Answer = "", time.Minute
	h.ended(h.update("--keep"), 1, "", "No update waits for an answer")
	h.write("run/keep", h.old) // the answer to an earlier update
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		for h.status().WaitsForAnswer == nil {
			time.Sleep(10 * time.Millisecond)
		}
		if resolve(h.at("current")) != h.new || resolve(h.at("profiles/system")) == h.new {
			t.Error("the question comes before the activation or after the new system became persistent")
		}
		h.ended(h.update("--keep"), 0, "")
	}()
	h.ended(h.apply(), 0, "complete", "Keep the new version")
	<-answered
	h.runs(h.new, h.new)
}

func TestTheOldSystemReturnsWithoutAnAnswer(t *testing.T) {
	h := newHost(t)
	h.Probe, h.Answer = "", 50*time.Millisecond
	h.ended(h.apply(), 1, "", "Nobody confirmed")
	h.runs(h.old, h.old)
}
