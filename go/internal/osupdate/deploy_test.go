package osupdate

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func resetSignals() {
	signal.Reset(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
}

func TestApplyDeploysExactlyTheReviewedRevision(t *testing.T) {
	h := newHost(t)
	revision := h.git("rev-parse", "HEAD")
	h.ended(h.apply(), 0, "complete", "Deployment complete.")
	h.runs(h.new, h.new)

	log := h.log()
	place := 0
	for _, call := range []string{
		"nixos-rebuild build --flake git+file://" + h.at("checkout") + "?rev=" + revision + "&shallow=1#nas",
		"nas-v2 validate", "tar --create",
		"nixos-rebuild test --store-path " + h.new, "systemctl restart " + protectedTarget, "probe an argument",
		"nixos-rebuild switch --store-path " + h.new, "probe an argument",
	} {
		next := strings.Index(log[place:], call)
		if next < 0 {
			t.Fatalf("%q is missing or out of order in\n%s", call, log)
		}
		place += next + len(call)
	}

	h.forget()
	h.ended(h.apply(), 0, "complete", "Nothing was activated")
	if strings.Contains(h.log(), "--store-path") {
		t.Errorf("a running candidate was activated again:\n%s", h.log())
	}
}

func TestBuildAndQuestionChangeNothing(t *testing.T) {
	h := newHost(t)
	h.ended(h.update(), 0, "", "No files, pins, services, or generations were changed.")
	h.ended(h.updateWith("n\n", "--apply"), 0, "", "[y/N]")
	h.ended(h.updateWith("", "--apply"), 1, "", "No answer")
	h.runs(h.old, h.old)
	if strings.Contains(h.log(), "--store-path") {
		t.Errorf("activated:\n%s", h.log())
	}
	h.ended(h.updateWith("y\n", "--apply"), 0, "complete")
	h.runs(h.new, h.new)
}

func TestFailureBeforeActivationLeavesTheSystem(t *testing.T) {
	for name, test := range map[string]struct {
		tool, code string
		exit       int
	}{
		"build":        {"nixos-rebuild", "exit 9", 9},
		"applications": {"nas-v2", "exit 8", 8},
		"settings":     {"tar", "exit 7", 7},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.hook(test.tool, test.code)
			h.ended(h.apply(), test.exit, "cancelled")
			h.runs(h.old, h.old)
			if strings.Contains(h.log(), "--store-path") {
				t.Errorf("activated:\n%s", h.log())
			}
		})
	}
	t.Run("another revision", func(t *testing.T) {
		h := newHost(t)
		h.write("evaluated", strings.Repeat("0", 40))
		h.ended(h.apply(), 1, "cancelled", "instead of the checked revision")
		if strings.Contains(h.log(), "nixos-rebuild") {
			t.Errorf("built:\n%s", h.log())
		}
	})
	t.Run("dangling profile", func(t *testing.T) {
		h := newHost(t)
		h.link("system-6-link", "profiles/system")
		h.ended(h.apply(), 1, "cancelled", "without a rollback baseline")
	})
}

func TestFailureAfterActivationRollsBack(t *testing.T) {
	for name, test := range map[string]struct {
		tool, code string
		exit       int
		words      string
	}{
		"activation":       {"nixos-rebuild", `[ "$1" != test ] || { ln -sfn "$3" "$R/current"; exit 4; }`, 4, ""},
		"other system":     {"nixos-rebuild", `[ "$1" != test ] || exit 0`, 1, "The running system is not the candidate"},
		"health":           {"systemctl", `if [ "$3" = app.service ] && new; then echo failed; exit 3; fi`, 1, "units failed: app.service"},
		"outside probe":    {"probe", "exit 5", 5, ""},
		"switch":           {"nixos-rebuild", `[ "$1" != switch ] || exit 6`, 6, ""},
		"late switch":      {"nixos-rebuild", `[ "$1" != switch ] || { ln -sfn "$3" "$R/profiles/system-8-link"; ln -sfn system-8-link "$R/profiles/system"; exit 6; }`, 6, ""},
		"persistent check": {"probe", `[ "$(readlink "$R/profiles/system")" = system-7-link ] || exit 7`, 7, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.hook(test.tool, test.code)
			h.ended(h.apply(), test.exit, "cancelled", "The update was rolled back.", test.words)
			h.runs(h.old, h.old)
			log := h.log()
			if !strings.Contains(log, "tar --extract") || !strings.HasSuffix(log, "systemctl restart "+protectedTarget+"\n") {
				t.Errorf("settings or services did not return:\n%s", log)
			}
			if h.status().ManualRecovery != nil {
				t.Error("a clean rollback waits for the administrator")
			}
			if err := os.RemoveAll(h.at("hook")); err != nil {
				t.Fatal(err)
			}
			h.ended(h.apply(), 0, "complete")
		})
	}
}

func TestIncompleteRollbackWaitsForTheAdministrator(t *testing.T) {
	for name, test := range map[string]struct{ tool, code, reason string }{
		"settings": {"tar", `[ "$1" != --extract ] || exit 1`, "settings restore failed"},
		"system":   {"switch-to-configuration", "exit 1", "old generation activation failed"},
		"services": {"systemctl", `[ "$1" != restart ] || new || exit 1`, "protected stack restart failed"},
		"profile":  {"nix-env", "exit 1", "nixos generation rollback failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.hook("probe", `[ "$(readlink "$R/profiles/system")" = system-7-link ] || exit 5`)
			h.hook(test.tool, test.code)
			h.ended(h.apply(), 70, "manual-recovery-required", test.reason)

			document := h.status()
			if left := document.ManualRecovery; left == nil || left.Step != "rollback" || !strings.Contains(left.Reason, test.reason) ||
				left.CandidateSystem != h.new || left.OldSystem != h.old || left.StateSnapshot == "" {
				t.Errorf("status %+v", left)
			}
			if h.blockers() != "update-recovery-required" {
				t.Errorf("blockers %s", h.blockers())
			}
			h.forget()
			h.ended(h.apply(), 1, "manual-recovery-required", "Refusing to apply.", "--acknowledge-recovery")
			if strings.Contains(h.log(), "nixos-rebuild ") {
				t.Errorf("a system in a mixed state was updated:\n%s", h.log())
			}
			h.ended(h.update("--acknowledge-recovery"), 0, "cancelled", "The update is closed.")
			if h.status().ManualRecovery != nil {
				t.Error("still waits after the acknowledgement")
			}
			h.ended(h.update("--acknowledge-recovery"), 0, "cancelled", "No update waits")
		})
	}
}

// TestInterruptedUpdate kills the update in each step and looks at what the
// next start finds.
func TestInterruptedUpdate(t *testing.T) {
	const kill = "kill -KILL $PPID; sleep 0.1; exit 1"
	persistent := `[ "$(readlink "$R/profiles/system")" = system-7-link ] || `
	for name, test := range map[string]struct {
		tool, code string
		// reboot starts the persistent system again.
		reboot              bool
		running, persistent string
		step                string
		// admits says that the next --apply may start.
		admits bool
		words  string
	}{
		"build":                  {"nixos-rebuild", kill, false, "old", "old", "", true, ""},
		"snapshot":               {"tar", kill, false, "old", "old", "", true, ""},
		"before activation":      {"nixos-rebuild", `[ "$1" != test ] || { ` + kill + "; }", false, "old", "old", "apply", true, "settings that the new system changed were not restored"},
		"checks":                 {"probe", kill, false, "new", "old", "verify", false, "Restart the NAS"},
		"checks, then a start":   {"probe", kill, true, "old", "old", "verify", true, "runs the previous system again"},
		"half a switch":          {"nixos-rebuild", `[ "$1" != switch ] || { ln -sfn "$3" "$R/profiles/system-8-link"; ln -sfn system-8-link "$R/profiles/system"; ` + kill + "; }", false, "new", "new", "persist", true, "did not pass every check"},
		"last check":             {"probe", persistent + "{ " + kill + "; }", true, "new", "new", "confirm", true, "did not pass every check"},
		"rollback":               {"switch-to-configuration", kill, false, "new", "old", "rollback", false, "The rollback was interrupted."},
		"rollback, then a start": {"switch-to-configuration", kill, true, "old", "old", "rollback", false, "The rollback was interrupted."},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.hook(test.tool, test.code)
			if test.step == "rollback" {
				h.hook("probe", "exit 1")
			}
			h.killed()
			if test.reboot {
				h.link("store/"+filepath.Base(resolve(h.at("profiles/system"))), "current")
			}
			h.runs(h.at("store/"+test.running), h.at("store/"+test.persistent))

			left := h.status().ManualRecovery
			switch {
			case test.step == "" && left != nil:
				t.Fatalf("an update without effect waits: %+v", left)
			case test.step != "" && (left == nil || left.Step != test.step || !strings.Contains(left.Reason, test.words)):
				t.Fatalf("status %+v", left)
			}
			if blocked := h.blockers() != ""; blocked == test.admits {
				t.Errorf("blockers %q", h.blockers())
			}
			if test.admits {
				h.ended(h.apply(), 0, "complete", test.words)
				h.runs(h.new, h.new)
				return
			}
			h.ended(h.apply(), 1, "", "Refusing to apply.")
			h.runs(h.at("store/"+test.running), h.at("store/"+test.persistent))
			h.ended(h.update("--acknowledge-recovery"), 0, "cancelled")
		})
	}
}

func TestThirdSystemWaitsForTheAdministrator(t *testing.T) {
	h := newHost(t)
	h.hook("probe", "kill -KILL $PPID; sleep 0.1")
	h.killed()
	h.link("store/third", "current")
	h.write("store/third/x", "")
	left, err := Unfinished(Paths{Journal: h.at("state/journal.json"), CurrentSystem: h.at("current"), SystemProfile: h.at("profiles/system")})
	if err != nil || left == nil || !strings.Contains(left.Reason, "runs another system, and the next start uses the previous system") {
		t.Errorf("%+v %v", left, err)
	}
	h.ended(h.apply(), 1, "running", "Refusing to apply.")
}

// TestJournalThatOnlyMissesItsEnd stops an update between its last step and the
// end of its journal. Nothing is left to do or to report.
func TestJournalThatOnlyMissesItsEnd(t *testing.T) {
	for name, test := range map[string]struct {
		probe, ended string
		code         int
	}{
		"finished":    {":", "complete", 0},
		"rolled back": {"exit 5", "cancelled", 5},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.hook("probe", test.probe)
			h.ended(h.apply(), test.code, test.ended)
			raw, err := os.ReadFile(h.at("state/journal.json"))
			if err != nil {
				t.Fatal(err)
			}
			h.write("state/journal.json", strings.Replace(string(raw), `"status": "`+test.ended+`"`, `"status": "running"`, 1))
			if h.journal()["status"] != "running" {
				t.Fatal("the journal was not reopened")
			}
			if left := h.status().ManualRecovery; left != nil {
				t.Errorf("waits for the administrator: %+v", left)
			}
			h.hook("probe", ":")
			h.ended(h.apply(), 0, "complete")
			h.runs(h.new, h.new)
		})
	}
}

func TestMissingProfileWaitsForTheAdministrator(t *testing.T) {
	h := newHost(t)
	h.hook("probe", "kill -KILL $PPID; sleep 0.1")
	h.killed()
	h.link("system-9-link", "profiles/system")
	h.ended(h.apply(), 1, "running", "Refusing to apply.", "the next start uses another system")
}

func TestUnconfirmedCandidateMustPassTheChecks(t *testing.T) {
	h := newHost(t)
	h.hook("probe", `[ "$(readlink "$R/profiles/system")" = system-7-link ] || { kill -KILL $PPID; sleep 0.1; }`)
	h.killed()
	h.hook("probe", "exit 5")
	h.ended(h.apply(), 5, "running")
	h.write("units/sshd.service", "failed\n")
	h.ended(h.apply(), 1, "running", "Refusing to apply", "sshd is not active")
	h.runs(h.new, h.new)
}

func TestUnreadableJournalStopsTheUpdate(t *testing.T) {
	for _, content := range []string{"{", `{"schemaVersion":1,"workflow":"first-start","status":"running"}`} {
		h := newHost(t)
		h.write("state/journal.json", content)
		if got := h.blockers(); got != "update-recovery-required" {
			t.Errorf("blockers %q", got)
		}
		h.ended(h.apply(), 1, "")
		h.runs(h.old, h.old)
		if strings.Contains(h.log(), "nixos-rebuild") {
			t.Errorf("built:\n%s", h.log())
		}
	}
}

func TestRollbackRestoresAMigratedDatabase(t *testing.T) {
	h := newHost(t)
	h.hook("probe", "exit 5")
	h.ended(h.apply(), 5, "cancelled", "rolled back")
	if log := h.log(); strings.Contains(log, "pg_restore") {
		t.Errorf("replaced an unchanged database:\n%s", log)
	}
	h.forget()
	h.hook("nixos-rebuild", `[ "$1" != test ] || echo second > "$R/migrations"`)
	h.ended(h.apply(), 5, "cancelled", "rolled back")
	log := h.log()
	stopped, restored := strings.Index(log, "systemctl stop authentik.service"), strings.Index(log, "pg_restore")
	if activated := strings.LastIndex(log, "switch-to-configuration switch"); stopped < 0 || restored < stopped || activated < restored {
		t.Errorf("order of the rollback:\n%s", log)
	}
	if raw, err := os.ReadFile(h.at("restored")); err != nil || string(raw) != "tables\n" {
		t.Errorf("restored %q: %v", raw, err)
	}
	h.hook("runuser", `case "$*" in *pg_restore*) exit 3 ;; esac`)
	h.ended(h.apply(), exitRollbackFailed, "manual-recovery-required", "Authentik database restore failed")
	if strings.Contains(h.log()[len(log):], "RENAME TO") {
		t.Error("dropped the database without a complete copy")
	}
}

func TestRollbackAfterTheCandidateBrokePostgreSQL(t *testing.T) {
	for _, tables := range []string{"first", "second"} {
		h := newHost(t)
		h.hook("nixos-rebuild", `[ "$1" != test ] || echo `+tables+` > "$R/migrations"`)
		h.hook("runuser", `[ "$(readlink "$R/current")" != "$R/store/new" ] || exit 2`)
		h.hook("probe", "exit 5")
		h.ended(h.apply(), 5, "cancelled", "rolled back")
		h.runs(h.old, h.old)
		if restored := strings.Contains(h.log(), "pg_restore"); restored != (tables == "second") {
			t.Errorf("tables %s: restored is %t:\n%s", tables, restored, h.log())
		}
	}
}

func TestLockedNASIsUpdatedWithoutItsSettings(t *testing.T) {
	h := newHost(t)
	h.write("units/"+protectedTarget, "inactive\n")
	h.write("v2.json", "")
	h.ended(h.apply(), 1, "", "Protected services are stopped")
	h.hook("probe", "exit 5")
	h.ended(h.apply("--allow-inactive-protected-stack"), 5, "cancelled", "cannot be captured", "rolled back")
	h.runs(h.old, h.old)
	if log := h.log(); strings.Contains(log, "tar ") || strings.Contains(log, "restart") {
		t.Errorf("touched a locked stack:\n%s", log)
	}
	h.hook("runuser", "exit 2")
	h.hook("probe", ":")
	h.ended(h.apply("--allow-inactive-protected-stack"), 0, "complete", "database cannot be copied")
}

func TestRollbackPutsTheSettingsBack(t *testing.T) {
	h := newHost(t)
	h.write("services/app.yaml", "before")
	h.write("services/private/key", "secret")
	if err := os.Chmod(h.at("services/private/key"), 0o640); err != nil {
		t.Fatal(err)
	}
	h.hook("nixos-rebuild", `[ "$1" != test ] || {
		echo after > "$R/services/app.yaml"; echo new > "$R/services/new.yaml"; rm -r "$R/services/private"; mkdir "$R/absent"; }`)
	h.hook("probe", "exit 5")
	h.ended(h.apply(), 5, "cancelled", "rolled back")
	for name, want := range map[string]string{"services/app.yaml": "before", "services/private/key": "secret"} {
		if got, err := os.ReadFile(h.at(name)); err != nil || string(got) != want {
			t.Errorf("%s holds %q: %v", name, got, err)
		}
	}
	if info, err := os.Stat(h.at("services/private/key")); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v: %v", info, err)
	}
	for _, name := range []string{"services/new.yaml", "absent"} {
		if _, err := os.Lstat(h.at(name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stayed", name)
		}
	}
	copies, _ := filepath.Glob(h.at("state/pre-activation-*.tar.gz"))
	if info, err := os.Stat(copies[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the copy is not private: %v %v", info, err)
	}
}

func TestSnapshotsAreLimited(t *testing.T) {
	h := newHost(t)
	for _, name := range []string{"1", "2", "3", "4"} {
		h.write("state/pre-activation-170000000"+name+"-x.tar.gz", "x")
	}
	h.ended(h.apply(), 0, "complete")
	left, _ := filepath.Glob(h.at("state/pre-activation-*.tar.gz"))
	if len(left) != 3 || filepath.Base(left[0]) != "pre-activation-1700000003-x.tar.gz" {
		t.Errorf("kept %v", left)
	}
}

// TestSignalRollsBackAndCannotStopTheRollback stops an update that has
// activated the candidate, and tries the same during the rollback.
func TestSignalRollsBackAndCannotStopTheRollback(t *testing.T) {
	h := newHost(t)
	h.hook("probe", "kill -TERM $PPID; sleep 5")
	h.hook("switch-to-configuration", "kill -TERM $PPID; kill -HUP $PPID; kill -TERM $$")
	out, err := h.helper("--apply", "--non-interactive").CombinedOutput()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	}
	h.ended(result{code: code, out: string(out)}, 128+15, "cancelled", "rolled back")
	h.runs(h.old, h.old)
}

func TestSignalBeforeActivationStops(t *testing.T) {
	h := newHost(t)
	h.hook("nixos-rebuild", "kill -INT $PPID; sleep 5")
	out, err := h.helper("--apply", "--non-interactive").CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("%v\n%s", err, out)
	}
	h.ended(result{code: exit.ExitCode(), out: string(out)}, 128+2, "cancelled")
	h.runs(h.old, h.old)
}

func TestRollbackSurvivesAClosedTerminal(t *testing.T) {
	h := newHost(t)
	h.hook("probe", `: > "$R/here"; while [ ! -e "$R/go" ]; do sleep 0.02; done; echo lost; exit 5`)
	// This program would end at the first write to a closed terminal.
	h.hook("switch-to-configuration", "echo activating || exit 1")
	controller, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	if err := unix.IoctlSetPointerInt(int(controller.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(int(controller.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile(filepath.Join("/dev/pts", strconv.Itoa(number)), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd := h.helper("--apply", "--non-interactive")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = terminal, terminal, terminal
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = terminal.Close()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(h.at("here")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the checks never ran")
		}
	}
	_ = controller.Close()
	h.write("go", "")
	_ = cmd.Wait()
	raw, _ := os.ReadFile(h.at("state/rollback.log"))
	h.ended(result{code: cmd.ProcessState.ExitCode(), out: string(raw)}, 128+1, "cancelled", "activating")
	h.runs(h.old, h.old)
}
