package nassetup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

func retire(t *testing.T, stdout string) (retirementProof, *fakeRunner, string, error) {
	t.Helper()
	s, runner, root := newTestSetup(t)
	blueprint := s.Cfg.SetupBlueprintPath()
	mustOK(t, os.MkdirAll(filepath.Dir(blueprint), 0o755))
	mustOK(t, os.WriteFile(blueprint, []byte("version: 1\n"), 0o600))
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok(stdout), nil }
	proof, err := s.retireSetupApplication()
	if _, statErr := os.Stat(blueprint); statErr == nil {
		t.Fatal("the blueprint must not recreate the application")
	}
	_ = root
	return proof, runner, blueprint, err
}

func TestRetirementUsesTheIdentitySyncAuthentikClient(t *testing.T) {
	proof, runner, _, err := retire(t, `{"absent": true, "removed": true, "slug": "nas-setup"}`)
	mustOK(t, err)
	if !proof.retired() || runner.calls[0].line() != "env "+oplockEnv()+" nas-identity-sync retire-setup-application" {
		t.Fatalf("%+v %v", proof, runner.lines())
	}
}

func TestRetirementRejectsOutputWithoutCanonicalAbsenceProof(t *testing.T) {
	for _, stdout := range []string{`{"removed": false, "reason": "not-found"}`, `{"slug": "nas-setup"}`, "[]", "not-json", `{"absent":"yes","slug":"nas-setup"}`} {
		if _, _, _, err := retire(t, stdout); err == nil {
			t.Errorf("%s accepted", stdout)
		}
	}
}

func TestResumedJournalDoesNotTrustALegacyNotFoundResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	journal, err := opjournal.Open(path, Workflow, strings.Repeat("f", 64), nil)
	mustOK(t, err)
	mustOK(t, journal.CompleteStep("setup-application-retirement", map[string]any{"removed": false, "reason": "not-found"}))
	called := false
	_, err = runStage(journal, "setup-application-retirement", stage[retirementProof]{postcondition: retirementProof.retired},
		func() (retirementProof, error) { called = true; return retirementProof{}, nil })
	mustErr(t, err, "explicit recovery")
	if called {
		t.Fatal("a completed step must not rerun")
	}
	if readJSON(t, path)["status"] != "manual-recovery-required" {
		t.Fatal("the journal must stop for manual recovery")
	}
}

func TestResumedJournalAcceptsRecordedDeletions(t *testing.T) {
	for _, recorded := range []map[string]any{
		{"removed": true, "slug": "nas-setup"},
		{"absent": true, "removed": false, "slug": "nas-setup"},
	} {
		journal, err := opjournal.Open(filepath.Join(t.TempDir(), "journal.json"), Workflow, strings.Repeat("f", 64), nil)
		mustOK(t, err)
		mustOK(t, journal.CompleteStep("setup-application-retirement", recorded))
		got, err := runStage(journal, "setup-application-retirement", stage[retirementProof]{postcondition: retirementProof.retired},
			func() (retirementProof, error) { t.Fatal("must not rerun"); return retirementProof{}, nil })
		mustOK(t, err)
		if !got.retired() {
			t.Fatalf("%+v", got)
		}
	}
}

func TestResumedJournalRejectsRecordsOfTheWrongShape(t *testing.T) {
	journal, err := opjournal.Open(filepath.Join(t.TempDir(), "journal.json"), Workflow, strings.Repeat("f", 64), nil)
	mustOK(t, err)
	mustOK(t, journal.CompleteStep("setup-application-retirement", map[string]any{"slug": "nas-setup", "absent": true, "surprise": 1}))
	_, err = runStage(journal, "setup-application-retirement", stage[retirementProof]{postcondition: retirementProof.retired},
		func() (retirementProof, error) { return retirementProof{}, nil })
	mustErr(t, err, "explicit recovery")
}

func writeAuthentikAuthority(t *testing.T, s *Setup, environment, token string) {
	t.Helper()
	mustOK(t, os.MkdirAll(s.Cfg.AuthentikCredentials(), 0o700))
	mustOK(t, os.WriteFile(s.Cfg.AuthentikEnvironment(), []byte(environment), 0o600))
	mustOK(t, os.WriteFile(s.Cfg.AuthentikToken(), []byte(token), 0o600))
}

func TestBootstrapAdoptionCarriesTheActualRuntimePassword(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	key, token, password := strings.Repeat("a", 128), strings.Repeat("c", 64), strings.Repeat("b", 48)
	writeAuthentikAuthority(t, s, "AUTHENTIK_SECRET_KEY="+key+"\nAUTHENTIK_BOOTSTRAP_PASSWORD="+password+"\n", token)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if hasInfix(argv, "/run/nas-secrets/ready") {
			return Completed{ReturnCode: 1}, nil
		}
		return Completed{}, nil
	}
	got, err := s.adoptBootstrapAuthentikAuthority(keepassPassword(t, "db-pass-phrase here"))
	mustOK(t, err)
	if !got.Adopted {
		t.Fatal("not adopted")
	}
	adopt := runner.findLine("nas-secrets adopt-authentik-bootstrap-stdin")
	if adopt == nil || adopt.input != "db-pass-phrase here\n"+key+"\n"+token+"\n"+password+"\n" {
		t.Fatalf("adopt input %+v", adopt)
	}
	if runner.findLine("activate-stdin") != nil {
		t.Fatal("activation requires active runtime secrets")
	}
	for _, line := range runner.lines() {
		for _, value := range []string{key, token, password, "db-pass-phrase"} {
			if strings.Contains(line, value) {
				t.Fatalf("a secret reached argv: %s", line)
			}
		}
	}
}

func TestBootstrapAdoptionReactivatesAnExistingRuntime(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	writeAuthentikAuthority(t, s, "AUTHENTIK_SECRET_KEY="+strings.Repeat("a", 128)+"\nAUTHENTIK_BOOTSTRAP_PASSWORD="+strings.Repeat("c", 48)+"\n", strings.Repeat("b", 64)+"\n")
	_, err := s.adoptBootstrapAuthentikAuthority(keepassPassword(t, "keepass phrase here"))
	mustOK(t, err)
	if activate := runner.findLine("nas-secrets activate-stdin"); activate == nil || activate.input != "keepass phrase here\n" {
		t.Fatalf("%v", runner.lines())
	}
}

func TestBootstrapAdoptionFailsClosedOnMalformedAuthority(t *testing.T) {
	cases := []struct{ name, environment, token, want string }{
		{"no password", "AUTHENTIK_SECRET_KEY=" + strings.Repeat("a", 128) + "\n", strings.Repeat("c", 64), "password is missing or malformed"},
		{"bad key", "AUTHENTIK_SECRET_KEY=bad\n", strings.Repeat("b", 64), "secret key is malformed"},
		{"bad token", "AUTHENTIK_SECRET_KEY=" + strings.Repeat("a", 128) + "\nAUTHENTIK_BOOTSTRAP_PASSWORD=" + strings.Repeat("c", 48) + "\n", "zz", "token is malformed"},
		{"non-hex password", "AUTHENTIK_SECRET_KEY=" + strings.Repeat("a", 128) + "\nAUTHENTIK_BOOTSTRAP_PASSWORD=" + strings.Repeat("z", 48) + "\n", strings.Repeat("c", 64), "password is missing or malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			writeAuthentikAuthority(t, s, tc.environment, tc.token)
			_, err := s.adoptBootstrapAuthentikAuthority(keepassPassword(t, "keepass phrase here"))
			mustErr(t, err, tc.want)
			if len(runner.calls) != 0 {
				t.Fatal("nothing may run for a malformed authority")
			}
		})
	}
	s, _, _ := newTestSetup(t)
	_, err := s.adoptBootstrapAuthentikAuthority(keepassPassword(t, "keepass phrase here"))
	mustErr(t, err, "unavailable")
}

func TestSyncStartsSyncthingAndWaitsForItsAPI(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if hasPrefix(argv, []string{"systemctl", "start"}) {
			return Completed{}, nil
		}
		return ok(`{"folders": 1}`), nil
	}
	attempts, sleeps := 0, 0
	s.Dial = func(string, time.Duration) error {
		attempts++
		if attempts == 1 {
			return os.ErrDeadlineExceeded
		}
		return nil
	}
	s.Sleep = func(time.Duration) { sleeps++ }
	result, err := s.syncSyncthingForSetup()
	mustOK(t, err)
	if string(result) != `{"folders": 1}` || attempts != 2 || sleeps != 1 {
		t.Fatalf("%s attempts=%d sleeps=%d", result, attempts, sleeps)
	}
	if runner.lines()[0] != "systemctl start syncthing.service" || !strings.Contains(runner.lines()[1], "sync-syncthing") {
		t.Fatalf("%v", runner.lines())
	}
	s.Dial = func(string, time.Duration) error { return os.ErrDeadlineExceeded }
	_, err = s.syncSyncthingForSetup()
	mustErr(t, err, "did not become ready")
}

func TestBootstrapRetirementScrubsTheEnvironmentBeforeRestart(t *testing.T) {
	s, runner, root := newTestSetup(t)
	_, err := s.retireBootstrapRuntime(root, mustUser(t, "nasadmin"), keepassPassword(t, "keepass password!"))
	mustOK(t, err)
	lines := runner.lines()
	retireUser, retireSecret := index(lines, "retire-bootstrap nasadmin"), index(lines, "retire-authentik-bootstrap-stdin")
	scrub, activate := index(lines, "/^AUTHENTIK_BOOTSTRAP_/d"), index(lines, "activate-stdin")
	if !(retireUser < retireSecret && retireSecret < scrub && scrub < activate) || retireUser < 0 {
		t.Fatalf("order %v", lines)
	}
}

func TestRuntimeIdentityTokenIsValidatedAndInstalled(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, opts RunOpts, _ string) (Completed, error) {
		if hasInfix(argv, "bootstrap-runtime-token") {
			if !opts.SecretOutput {
				t.Error("the tokens were requested as plain text")
			}
			return secretOutput("runtime-token-0123456789\noutpost-token-0123456789\n"), nil
		}
		return Completed{}, nil
	}
	_, err := s.installRuntimeIdentityToken(keepassPassword(t, "keepass password!"))
	mustOK(t, err)
	set := runner.findLine("set-authentik-runtime-stdin")
	if set == nil || set.input != "keepass password!\nruntime-token-0123456789\noutpost-token-0123456789\n" {
		t.Fatalf("%+v", set)
	}
	if install := runner.findLine("install -m 0400 -o root -g root /dev/stdin " + s.Cfg.AuthentikToken()); install == nil || install.input != "runtime-token-0123456789" {
		t.Fatalf("token file: %v", runner.lines())
	}
	if install := runner.findLine(s.Cfg.AuthentikOutpostToken()); install == nil || install.input != "outpost-token-0123456789" {
		t.Fatal("outpost token file")
	}
	for _, stdout := range []string{"", "\n", "runtime-token-0123456789", "runtime-token-0123456789\n", "\noutpost-token-0123456789\n",
		"short\noutpost-token-0123456789\n", "runtime-token-0123456789\noutpost-token-0123456789\nextra\n"} {
		s, runner, _ := newTestSetup(t)
		runner.handler = func([]string, RunOpts, string) (Completed, error) { return secretOutput(stdout), nil }
		if _, err := s.installRuntimeIdentityToken(keepassPassword(t, "keepass password!")); err == nil {
			t.Errorf("%s accepted", stdout)
		}
		if len(runner.calls) != 1 {
			t.Errorf("%q was installed: %v", stdout, runner.lines())
		}
	}
}

func TestRegenerationTimers(t *testing.T) {
	type outcome struct {
		calls  [][]string
		active map[string]bool
		err    error
	}
	exercise := func(t *testing.T, syncthing bool, failAt string, timerFailure bool, initiallyActive []string) outcome {
		s, runner, root := newTestSetup(t)
		s.Cfg.SyncthingEnabled = syncthing
		active := map[string]bool{}
		for _, timer := range initiallyActive {
			active[timer] = true
		}
		triggers := map[string]string{"nas-identity-sync.service": "identity-first.timer identity-second.timer", "nas-syncthing-sync.service": "syncthing.timer"}
		drained := map[string]bool{}
		var calls [][]string
		runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
			calls = append(calls, append([]string(nil), argv...))
			switch {
			case hasPrefix(argv, []string{"systemctl", "show"}):
				return ok(triggers[argv[len(argv)-1]]), nil
			case hasPrefix(argv, []string{"systemctl", "is-active"}):
				if active[argv[len(argv)-1]] {
					return Completed{}, nil
				}
				return Completed{ReturnCode: 3}, nil
			case hasPrefix(argv, []string{"systemctl", "stop"}):
				if hasInfix(argv, "authentik.service") && len(active) > 0 {
					return exit(1, "Job for postgresql.service canceled by timer dependency start"), nil
				}
				if hasInfix(argv, "authentik.service") {
					if !drained["nas-identity-sync.service"] || (syncthing && !drained["nas-syncthing-sync.service"]) {
						t.Error("sync jobs must be drained before the identity shutdown")
					}
				}
				for _, unit := range argv[2:] {
					if timerFailure && strings.HasSuffix(unit, ".timer") {
						return exit(1, "timer stop failed"), nil
					}
				}
				for _, unit := range argv[2:] {
					delete(active, unit)
					if _, isService := triggers[unit]; isService {
						drained[unit] = true
					}
				}
			case argv[0] == failAt:
				return exit(1, "injected regeneration failure"), nil
			case hasPrefix(argv, []string{"systemctl", "start"}):
				for _, unit := range argv[2:] {
					if strings.HasSuffix(unit, ".timer") {
						active[unit] = true
					}
				}
			}
			return Completed{}, nil
		}
		mustOK(t, os.MkdirAll(filepath.Join(root, "authentik"), 0o755))
		mustOK(t, os.MkdirAll(filepath.Join(root, "postgresql"), 0o755))
		got, err := s.regenerateBootIdentityDatabases(root)
		if err == nil && (!got.Regenerated || !got.BootSide) {
			t.Fatalf("%+v", got)
		}
		return outcome{calls, active, err}
	}
	startsTimer := func(calls [][]string) (first int) {
		first = -1
		for i, call := range calls {
			if hasPrefix(call, []string{"systemctl", "start"}) {
				for _, unit := range call[2:] {
					if strings.HasSuffix(unit, ".timer") && first < 0 {
						first = i
					}
				}
			}
		}
		return first
	}
	t.Run("discovers all timers and drains jobs before identity shutdown", func(t *testing.T) {
		got := exercise(t, true, "", false, []string{"identity-second.timer", "syncthing.timer"})
		mustOK(t, got.err)
		if len(got.active) != 2 || !got.active["identity-second.timer"] || !got.active["syncthing.timer"] {
			t.Fatalf("active %v", got.active)
		}
		selector := -1
		for i, call := range got.calls {
			if strings.Join(call, " ") == "systemctl start nas-bootstrap-runtime-select.service" {
				selector = i
			}
		}
		if first := startsTimer(got.calls); selector < 0 || first <= selector {
			t.Fatalf("timers restart after selection: %d %d", first, selector)
		}
		for _, call := range got.calls {
			if hasPrefix(call, []string{"systemctl", "start"}) && hasInfix(call, "identity-first.timer") {
				t.Fatal("an initially inactive timer must stay inactive")
			}
		}
	})
	t.Run("failure keeps schedulers paused for manual recovery", func(t *testing.T) {
		got := exercise(t, true, "find", false, []string{"identity-second.timer", "syncthing.timer"})
		mustErr(t, got.err, "injected")
		if len(got.active) != 0 || startsTimer(got.calls) >= 0 {
			t.Fatalf("active %v", got.active)
		}
	})
	t.Run("initially inactive timers remain inactive", func(t *testing.T) {
		got := exercise(t, true, "", false, nil)
		mustOK(t, got.err)
		if len(got.active) != 0 || startsTimer(got.calls) >= 0 {
			t.Fatalf("active %v", got.active)
		}
	})
	t.Run("failed timer stop prevents identity shutdown and deletion", func(t *testing.T) {
		got := exercise(t, true, "", true, []string{"identity-second.timer", "syncthing.timer"})
		mustErr(t, got.err, "timer stop failed")
		for _, call := range got.calls {
			if call[0] == "find" || (hasPrefix(call, []string{"systemctl", "stop"}) && hasInfix(call, "authentik.service")) {
				t.Fatalf("unexpected %v", call)
			}
		}
	})
	t.Run("disabled syncthing is not queried or stopped", func(t *testing.T) {
		got := exercise(t, false, "", false, nil)
		mustOK(t, got.err)
		for _, call := range got.calls {
			if hasInfix(call, "nas-syncthing-sync.service") {
				t.Fatalf("%v", call)
			}
		}
		stopped := false
		for _, call := range got.calls {
			stopped = stopped || strings.Join(call, " ") == "systemctl stop nas-identity-sync.service"
		}
		if !stopped {
			t.Fatal("identity sync must be stopped")
		}
	})
	t.Run("never touches KeePass", func(t *testing.T) {
		s, runner, root := newTestSetup(t)
		mustOK(t, os.MkdirAll(filepath.Join(root, "nas-secrets"), 0o755))
		for _, name := range []string{"authentik", "postgresql"} {
			mustOK(t, os.MkdirAll(filepath.Join(root, name), 0o755))
		}
		_, err := s.regenerateBootIdentityDatabases(root)
		mustOK(t, err)
		for _, call := range runner.lines() {
			if strings.Contains(call, filepath.Join(root, "nas-secrets")) {
				t.Fatalf("%s", call)
			}
		}
		if runner.findLine("find "+filepath.Join(root, "authentik")+" -mindepth 1 -delete") == nil ||
			runner.findLine("find "+filepath.Join(root, "postgresql")+" -mindepth 1 -delete") == nil {
			t.Fatalf("%v", runner.lines())
		}
	})
}

func TestLocalAdministratorRejectsTheReservedBootstrapName(t *testing.T) {
	_, err := administrator{Username: mustUser(t, "akadmin")}.plan()
	mustErr(t, err, "reserved bootstrap")
	_, err = administrator{Username: mustUser(t, "john.smith")}.plan()
	mustErr(t, err, "Administrator username is unsafe")
	_, err = newAdministrator(setupconfig.Administrator{Username: "../x"})
	mustErr(t, err, "unsafe")
}

func TestSetupCreatesAUserChosenLinuxAdministratorWithoutPasswordArguments(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	home := filepath.Join(s.Cfg.LocalHomeRoot(), "nasadmin")
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if hasPrefix(argv, []string{"id", "--user", "nasadmin"}) {
			return Completed{ReturnCode: 1}, nil
		}
		return Completed{}, nil
	}
	details, err := s.createLocalAdministrator(administrator{mustUser(t, "nasadmin"), "NAS Administrator", "admin@example.test", newSecret("new-local-password")})
	mustOK(t, err)
	if details.Username.String() != "nasadmin" || len(details.Groups) != 1 || details.Groups[0] != roleAdmin {
		t.Fatalf("%+v", details)
	}
	lines := runner.lines()
	for _, want := range []string{
		"useradd --home-dir " + home + " --no-create-home --shell /run/current-system/sw/bin/bash nasadmin",
		"install -d -m 0711 -o root -g root " + s.Cfg.LocalHomeRoot(),
		"install -d -m 0700 -o 1002 -g 100 " + home,
		"usermod --append --groups wheel,nas-administrators,nas-operations nasadmin",
	} {
		if index(lines, want) < 0 {
			t.Errorf("%q missing from %v", want, lines)
		}
	}
	if chpasswd := runner.find("chpasswd"); chpasswd == nil || chpasswd.input != "nasadmin:new-local-password\n" {
		t.Fatalf("chpasswd %+v", chpasswd)
	}
	for _, line := range lines {
		if strings.Contains(line, "new-local-password") {
			t.Fatalf("password in argv: %s", line)
		}
	}
}

func TestSetupRecoversAMissingZFSHomeFromAPartialUseradd(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	_, err := s.createLocalAdministrator(administrator{mustUser(t, "nasadmin"), "n", "e@example.test", newSecret("new-local-password")})
	mustOK(t, err)
	if runner.findLine("install -d -m 0700 -o 1002 -g 100 "+filepath.Join(s.Cfg.LocalHomeRoot(), "nasadmin")) == nil {
		t.Fatalf("%v", runner.lines())
	}
	if runner.findLine("useradd") != nil || runner.find("systemd-run") != nil {
		t.Fatal("an existing account is neither recreated nor retired")
	}
}

func TestAdministratorPasswordAndHomeAreValidated(t *testing.T) {
	s, _, _ := newTestSetup(t)
	_, err := s.createLocalAdministrator(administrator{mustUser(t, "nasadmin"), "n", "e", newSecret("long-enough\nroot:other")})
	mustErr(t, err, "not usable")
	s.LookupUser = func(name string) (UserInfo, error) { return UserInfo{Name: name, Home: "/home/" + name}, nil }
	_, err = s.createLocalAdministrator(administrator{mustUser(t, "nasadmin"), "n", "e", newSecret("a-long-password")})
	mustErr(t, err, "not ZFS-backed")
}

func TestFinalizingLocalAdministratorRemovesBootstrapAndPersistsOnlyUsername(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	result, err := s.finalizeLocalAdministrator(mustUser(t, "nasadmin"))
	mustOK(t, err)
	if result.Username.String() != "nasadmin" {
		t.Fatalf("%+v", result)
	}
	if got := readJSON(t, s.Cfg.AdminStatePath); len(got) != 1 || got["username"] != "nasadmin" {
		t.Fatalf("persisted %v", got)
	}
	lines := runner.lines()
	if lines[1] != "chown nasadmin:users "+s.Cfg.AdminStatePath {
		t.Fatalf("%v", lines)
	}
	retirement, cleanup := runner.calls[3].argv, runner.calls[4].argv
	if retirement[0] != "systemd-run" || !hasInfix(retirement, "--property=ProtectHome=read-only") ||
		strings.Join(retirement[len(retirement)-2:], " ") != "userdel akadmin" {
		t.Fatalf("retirement %v", retirement)
	}
	if !hasInfix(cleanup, "--property=ProtectHome=no") || !hasInfix(cleanup, "--property=ReadWritePaths=/home") ||
		strings.Join(cleanup[len(cleanup)-6:], " ") != "rm --recursive --force --one-file-system -- /home/akadmin" {
		t.Fatalf("cleanup %v", cleanup)
	}
}

func TestFinalizingCleansAPartialBootstrapRetirement(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if argv[0] == "id" {
			return Completed{ReturnCode: 1}, nil
		}
		return Completed{}, nil
	}
	_, err := s.finalizeLocalAdministrator(mustUser(t, "nasadmin"))
	mustOK(t, err)
	if len(runner.calls) != 4 || runner.findLine("userdel") != nil || !strings.HasSuffix(runner.calls[3].line(), "/home/akadmin") {
		t.Fatalf("%v", runner.lines())
	}
}

func TestConfiguredAdministratorIsTheUniquePasswordedAdminAccount(t *testing.T) {
	plain := func(name string, groups ...Group) *planAccount {
		pw := newSecret(name + "-password")
		return &planAccount{Username: mustUser(t, name), Active: true, Groups: groups, Password: &pw}
	}
	plan := &accountPlan{Accounts: []*planAccount{plain("alice", roleUser), plain("operator", roleAdmin)}}
	if got := configuredAdministrator(plan); got == nil || got.Username.String() != "operator" {
		t.Fatalf("%+v", got)
	}
	if configuredAdministrator(&accountPlan{}) != nil {
		t.Fatal("no accounts")
	}
	if configuredAdministrator(&accountPlan{Accounts: []*planAccount{plain("one", roleAdmin), plain("two", roleAdmin)}}) != nil {
		t.Fatal("two administrators are ambiguous")
	}
	inactive := plain("off", roleAdmin)
	inactive.Active = false
	if configuredAdministrator(&accountPlan{Accounts: []*planAccount{inactive}}) != nil {
		t.Fatal("an inactive administrator does not count")
	}
}

func TestIncludeLocalAdministratorReplacesTheMatchingPlannedAccount(t *testing.T) {
	old := newSecret("old")
	plan := &accountPlan{Accounts: []*planAccount{{Username: mustUser(t, "operator"), Groups: []Group{roleAdmin}, Password: &old}}}
	local := &planAccount{Username: mustUser(t, "operator"), Name: "Operator", Email: "operator@nas.local", Active: true, Groups: []Group{roleAdmin}}
	includeLocalAdministrator(plan, local, newSecret("new-password"))
	if len(plan.Accounts) != 1 || plan.Accounts[0].Name != "Operator" {
		t.Fatalf("%+v", plan.Accounts)
	}
	payload, err := accountPayload(plan)
	mustOK(t, err)
	if !strings.Contains(payloadText(payload), `"password":"new-password"`) {
		t.Fatal("the replacement password must be sent")
	}
	includeLocalAdministrator(plan, &planAccount{Username: mustUser(t, "second"), Active: true}, newSecret("x-password"))
	if len(plan.Accounts) != 2 {
		t.Fatal("a new administrator is appended")
	}
}

func TestApplyAccountsValidatesResultAndConfirmationFlag(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok(`{"created":[]}`), nil }
	pw := newSecret(`pa"ss\wörd`)
	plan := &accountPlan{Accounts: []*planAccount{{Username: mustUser(t, "alice"), Name: "Alice", Email: "a@x", Active: true, Groups: []Group{roleUser}, Password: &pw}}}
	result, err := s.applyPlan(plan, true)
	mustOK(t, err)
	if string(result) != `{"created":[]}` {
		t.Fatalf("%s", result)
	}
	call := runner.calls[0]
	if !strings.HasSuffix(call.line(), "nas-identity-sync apply-accounts - --confirm-password-reapply") {
		t.Fatalf("%s", call.line())
	}
	var sent struct {
		SchemaVersion int `json:"schemaVersion"`
		Accounts      []struct {
			Username   string         `json:"username"`
			Name       string         `json:"name"`
			Email      string         `json:"email"`
			Active     bool           `json:"active"`
			Groups     []string       `json:"groups"`
			Attributes map[string]any `json:"attributes"`
			Password   string         `json:"password"`
		} `json:"accounts"`
		Deactivate bool `json:"deactivateMissingManagedAccounts"`
	}
	mustOK(t, decodeStrict([]byte(call.input), &sent))
	if sent.Accounts[0].Password != `pa"ss\wörd` || sent.Accounts[0].Groups[0] != "nas_users" || sent.SchemaVersion != 1 {
		t.Fatalf("%+v", sent)
	}
	for _, stdout := range []string{"{", "[]", "null", `"x"`} {
		runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok(stdout), nil }
		if _, err := s.applyPlan(&accountPlan{}, false); err == nil {
			t.Errorf("%s accepted", stdout)
		}
	}
}

func TestBackingDirectoriesAreNotApplicationAuthorizationState(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accounts := []shareAccount{
		{mustUser(t, "alice"), true, []Group{roleUser}},
		{mustUser(t, "admin2"), true, []Group{roleAdmin}},
		{mustUser(t, "guest"), true, []Group{roleGuest}},
		{mustUser(t, "disabled"), false, []Group{roleDisabled}},
	}
	created, err := s.provisionShareDirectories(accounts)
	mustOK(t, err)
	if len(created) != 2 || !strings.HasSuffix(created[0], "/alice") || !strings.HasSuffix(created[1], "/admin2") {
		t.Fatalf("%v", created)
	}
	rendered := strings.Join(runner.lines(), "\n")
	if strings.Contains(rendered, "nas_allow_") || strings.Contains(rendered, "nas_deny_") || strings.Contains(rendered, "/guest") {
		t.Fatalf("%s", rendered)
	}
	if runner.calls[0].line() != "install -d -m 2770 -o copyparty -g copyparty "+s.Cfg.ShareRoot {
		t.Fatalf("%v", runner.lines())
	}
}

func TestShareReadinessChecksOnlyEligibleDirectories(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accounts := []shareAccount{{mustUser(t, "alice"), true, []Group{roleUser}}, {mustUser(t, "guest"), true, []Group{roleGuest}}, {mustUser(t, "off"), false, nil}}
	path := filepath.Join(s.Cfg.ShareRoot, "users", "alice")
	if s.shareDirectoriesReady(accounts) {
		t.Fatal("a missing directory is not ready")
	}
	mustOK(t, os.MkdirAll(path, 0o755))
	if !s.shareDirectoriesReady(accounts) {
		t.Fatal("a real directory is ready")
	}
	mustOK(t, os.Remove(path))
	mustOK(t, os.Symlink(filepath.Dir(path), path))
	if s.shareDirectoriesReady(accounts) {
		t.Fatal("a symlink is never ready")
	}
	s.Euid = func() int { return 1000 }
	s.Username = func() string { return BootstrapAdminUser }
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok("directory\n"), nil }
	if !s.shareDirectoriesReady(accounts) || runner.calls[len(runner.calls)-1].line() != "sudo -n -- stat -c %F "+path {
		t.Fatalf("%v", runner.lines())
	}
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok("symbolic link\n"), nil }
	if s.shareDirectoriesReady(accounts) {
		t.Fatal("a non-directory is never ready")
	}
}
