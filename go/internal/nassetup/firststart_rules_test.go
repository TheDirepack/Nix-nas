package nassetup

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

func approvedDisk(t *testing.T) setuprule.ApprovedDevices {
	t.Helper()
	disk := setuprule.DeviceIdentity{Path: "/dev/vdb", MajorMinor: "8:16", SysPath: "/sys/devices/vdb", DiskSeq: "1", Size: "2048"}
	approved, verdict := storageplanrule.Authorize(false, true, storageplanrule.Review([]setuprule.DeviceIdentity{disk}),
		storageplanrule.Observe([]setuprule.DeviceIdentity{disk}), []string{"/dev/vdb"}, true, false)
	if verdict != storageplanrule.Create {
		t.Fatalf("verdict %v", verdict)
	}
	return approved
}

// The disks that reach the worker are the observed ones, and a replaced disk
// yields no approval and no worker call.
func TestStorageApprovalBindsTheObservedDisks(t *testing.T) {
	s, _, _ := newTestSetup(t)
	reviewed := []setuprule.DeviceIdentity{{Path: "/dev/vdb", MajorMinor: "8:16", SysPath: "/sys/devices/vdb", DiskSeq: "1", Size: "2048"}}
	replaced := []setuprule.DeviceIdentity{{Path: "/dev/vdb", MajorMinor: "8:16", SysPath: "/sys/devices/vdb", DiskSeq: "2", Size: "2048"}}
	args := FirstStartArgs{ConfirmStorageDevice: []string{"/dev/vdb"}, AllowDestructiveStorage: true}
	approved, err := s.approveStorage(reviewed, storageCheck{observed: storageplanrule.Observe(replaced)}, true, args, false)
	mustErr(t, err, "changed after the plan was confirmed")
	if len(approved.Devices()) != 0 {
		t.Fatal("a replaced disk was approved")
	}
	approved, err = s.approveStorage(reviewed, storageCheck{observed: storageplanrule.Observe(reviewed)}, true, args, false)
	mustOK(t, err)
	if len(approved.Devices()) != 1 || approved.Devices()[0] != reviewed[0] {
		t.Fatalf("approved %+v", approved.Devices())
	}
	approved, err = s.approveStorage(reviewed, storageCheck{poolPresent: true}, true, FirstStartArgs{}, true)
	if err != nil || len(approved.Devices()) != 0 {
		t.Fatalf("an existing pool must approve no disk: %v %v", approved, err)
	}
	for name, c := range map[string]struct {
		args    FirstStartArgs
		started bool
		pool    bool
		want    string
	}{
		"unconfirmed":     {FirstStartArgs{AllowDestructiveStorage: true}, false, true, "confirm-storage-device"},
		"not destructive": {FirstStartArgs{ConfirmStorageDevice: []string{"/dev/vdb"}}, false, true, "allow-destructive"},
		"started":         {args, true, true, "will not recreate"},
		"no pool":         {args, false, false, "does not exist"},
	} {
		_, err := s.approveStorage(reviewed, storageCheck{observed: storageplanrule.Observe(reviewed)}, c.pool, c.args, c.started)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	twice := append(reviewed, reviewed[0])
	_, err = s.approveStorage(twice, storageCheck{observed: storageplanrule.Observe(twice)}, true,
		FirstStartArgs{ConfirmStorageDevice: []string{"/dev/vdb", "/dev/vdb"}, AllowDestructiveStorage: true}, false)
	mustErr(t, err, "same disk twice")
}

// Reading the call graph keeps the capture and the approval on one path:
// nothing but the recheck builds Observed, nothing but approveStorage builds
// Reviewed or calls Authorize, and no code reaches setuprule.Approve around it.
func TestStorageApprovalHasOneCapturePath(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	mustOK(t, err)
	var files []*ast.File
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		mustOK(t, err)
		files = append(files, file)
	}
	callers := map[string][]string{}
	for _, file := range files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
					if pkg, ok := selector.X.(*ast.Ident); ok && (pkg.Name == "storageplanrule" || pkg.Name == "setuprule") {
						key := pkg.Name + "." + selector.Sel.Name
						callers[key] = append(callers[key], function.Name.Name)
					}
				}
				return true
			})
		}
	}
	want := map[string][]string{
		"storageplanrule.Observe":   {"validateStorageRequest"},
		"storageplanrule.Review":    {"approveStorage"},
		"storageplanrule.Authorize": {"approveStorage"},
		"storageplanrule.PlanLines": {"setupStorage"},
	}
	for call, functions := range want {
		if got := callers[call]; len(got) != len(functions) || got[0] != functions[0] {
			t.Errorf("%s is called from %v, want only %v", call, got, functions)
		}
	}
	for _, forbidden := range []string{"setuprule.Approve"} {
		if len(callers[forbidden]) != 0 {
			t.Errorf("%s called from %v", forbidden, callers[forbidden])
		}
	}
}

// A stale label of a run that never started the storage step does not describe
// the pool this run creates: acknowledging an interrupted create must still
// require the pool.
func TestStorageIntentFollowsTheDecisionBeforeTheStepStarts(t *testing.T) {
	f := newFirstStartFixture(t)
	journal, err := opjournal.Open(f.s.Cfg.JournalPath, Workflow, "fingerprint", map[string]any{"storageMutation": storageplanrule.MutationReuse})
	mustOK(t, err)
	run := &firstStart{s: f.s, args: f.args, config: &setupconfig.Config{Storage: setupconfig.Storage{CreatePool: true, Devices: []string{"/dev/vdb"}, Topology: "single", Ashift: 12}},
		journal: journal, approved: approvedDisk(t)}
	run.keepass = f.args.KeepassPassword.Password()
	_, err = run.storage(secretsReady{})
	mustOK(t, err)
	if got := readJSON(t, f.s.Cfg.JournalPath)["metadata"].(map[string]any)["storageMutation"]; got != storageplanrule.MutationCreate {
		t.Fatalf("recorded intent %v, want create", got)
	}
}

func TestUnrecognizedStorageIntentCountsAsStarted(t *testing.T) {
	view := journalFixture("failed", "storage", func(d map[string]any) {
		d["metadata"] = map[string]any{"storageMutation": 7}
	})
	if view.StorageMutation != "?" || !storageplanrule.Started(view.StorageMutation, view.HasStorageStep) {
		t.Fatalf("%+v", view)
	}
	summary := summarize(journalFixture("manual-recovery-required", "storage", func(d map[string]any) {
		d["metadata"] = map[string]any{"storageMutation": 7}
	}))
	if !storageInterrupted(summary) {
		t.Fatal("a stopped storage step with an unreadable intent must block")
	}
}

func TestFailedDestructiveStepsStopForManualRecovery(t *testing.T) {
	steps := []string{firststartrule.StepDatabase, firststartrule.StepStorage, firststartrule.StepAccounts, firststartrule.StepIdentityDatabases,
		firststartrule.StepBootstrapAuthority, firststartrule.StepFirstLogin, firststartrule.StepShares}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			s, _, _ := newTestSetup(t)
			journal, err := opjournal.Open(s.Cfg.JournalPath, Workflow, "fingerprint", map[string]any{"storageMutation": "create"})
			mustOK(t, err)
			_, err = runStage(journal, step, stage[passed]{}, func() (passed, error) { return passed{}, errors.New("boom") })
			mustErr(t, err, "boom")
			document := readJSON(t, s.Cfg.JournalPath)
			want := "failed"
			if firststartrule.ManualRecovery(step) {
				want = "manual-recovery-required"
			}
			if document["status"] != want {
				t.Fatalf("status %v, want %s", document["status"], want)
			}
			view, _, err := s.loadJournal()
			mustOK(t, err)
			summary := summarize(view)
			if step == firststartrule.StepStorage && (!storageInterrupted(summary) || !summary.position().Blocked()) {
				t.Fatalf("a failed storage step with a recorded mutation must block: %+v", summary)
			}
		})
	}
}

// The final state is published only when every required step is recorded
// complete; otherwise nothing is written and recovery is required.
func TestFinalStateRequiresEveryStep(t *testing.T) {
	f := newFirstStartFixture(t)
	journal, err := opjournal.Open(f.s.Cfg.JournalPath, Workflow, "fingerprint", nil)
	mustOK(t, err)
	run := &firstStart{s: f.s, args: f.args, config: &setupconfig.Config{}, journal: journal}
	_, err = run.finalState(verified{})
	mustErr(t, err, "required step")
	if _, statErr := os.Stat(f.s.Cfg.StatePath); statErr == nil {
		t.Fatal("completion state written from an incomplete journal")
	}
	if status := readJSON(t, f.s.Cfg.JournalPath)["status"]; status != "manual-recovery-required" {
		t.Fatalf("journal status %v", status)
	}
}

func TestFinishedJobDocumentsAreNeverReopened(t *testing.T) {
	for _, status := range []string{"complete", "failed", "bogus"} {
		t.Run(status, func(t *testing.T) {
			f := newJobFixture(t, validRequest(), validSecrets)
			writeJSON(t, f.jobPath(), map[string]any{"schemaVersion": 1, "jobId": strings.Repeat("a", 24), "status": status})
			_, err := f.s.RunFirstStartJob(f.request, f.password)
			mustErr(t, err, "cannot become")
			if f.ran != nil {
				t.Fatal("setup ran against a finished job document")
			}
			if got := readJSON(t, f.jobPath())["status"]; got != status {
				t.Fatalf("job document became %v", got)
			}
		})
	}
}

func TestReservedNamesAreRefusedBeforeAnyMutation(t *testing.T) {
	for _, name := range []string{"akadmin", "nas-automation", "ak-outpost"} {
		t.Run(name, func(t *testing.T) {
			_, err := administrator{Username: mustUser(t, name)}.plan()
			mustErr(t, err, "reserved")
			_, err = planFromConfig(setupconfig.Account{Username: name})
			mustErr(t, err, "reserved")
			s, runner, _ := newTestSetup(t)
			_, err = s.oneAccount(AccountApplyArgs{Username: name})
			mustErr(t, err, "not managed by nas-setup")
			if len(runner.calls) != 0 {
				t.Fatalf("commands ran: %v", runner.lines())
			}
		})
	}
	if _, err := planFromConfig(setupconfig.Account{Username: "alice"}); err != nil {
		t.Fatal(err)
	}
}

func TestEnablingADisabledAccountNeedsARole(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(command []string, _ RunOpts, _ string) (Completed, error) {
		if slices.Contains(command, "export-account") {
			return ok(`{"username":"alice","name":"Alice","email":"a@x","active":false,"groups":["nas_disabled"],"attributes":{}}`), nil
		}
		return ok(`{}`), nil
	}
	enabled := true
	_, err := s.oneAccount(AccountApplyArgs{Username: "alice", Active: &enabled})
	mustErr(t, err, "Combine --enabled with --group")
	if joined := strings.Join(runner.lines(), "\n"); strings.Contains(joined, "apply-accounts") {
		t.Fatalf("the account was changed: %s", joined)
	}
}

func TestTheAdministratorOfALostSystemDiskGetsItsLoginBack(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	mustOK(t, os.WriteFile(s.Cfg.AdminStatePath, []byte(`{"username":"alice"}`), 0o600))
	missing := 1
	runner.handler = func(command []string, _ RunOpts, _ string) (Completed, error) {
		if hasPrefix(command, []string{"id", "--user"}) {
			return Completed{ReturnCode: missing}, nil
		}
		return ok(`{}`), nil
	}
	password := newSecret("administrator-password")
	item := &planAccount{Username: mustUser(t, "alice"), Active: true, Groups: []Group{roleAdmin}}
	mustErr(t, s.restoreLocalAdministrator(item), "Add --set-password")
	item.Password = &password
	mustOK(t, s.restoreLocalAdministrator(item))
	if runner.findLine("useradd") == nil || runner.find("chpasswd") == nil {
		t.Fatalf("the login was not created: %v", runner.lines())
	}
	for name, change := range map[string]func(){
		"another account":     func() { item.Username = mustUser(t, "bob") },
		"an ordinary user":    func() { item.Username, item.Groups = mustUser(t, "alice"), []Group{roleUser} },
		"an existing account": func() { item.Groups, missing = []Group{roleAdmin}, 0 },
	} {
		change()
		runner.calls = nil
		mustOK(t, s.restoreLocalAdministrator(item))
		if runner.findLine("useradd") != nil {
			t.Fatalf("%s got a login: %v", name, runner.lines())
		}
		item.Username, item.Groups, missing = mustUser(t, "alice"), []Group{roleAdmin}, 1
	}
	if _, ok := homeOwner(filepath.Join(t.TempDir(), "missing")); ok {
		t.Fatal("a missing home has no owner")
	}
}

func TestDisablingAnUnknownAccountIsRefused(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(command []string, _ RunOpts, _ string) (Completed, error) {
		if slices.Contains(command, "export-account") {
			return Completed{ReturnCode: 1, Stderr: "alcie does not exist"}, nil
		}
		return ok(`{}`), nil
	}
	disabled := false
	_, err := s.oneAccount(AccountApplyArgs{Username: "alcie", Active: &disabled})
	mustErr(t, err, "no account to disable")
}

func TestAdministratorGetsExactlyTheDocumentedGroups(t *testing.T) {
	f := newFirstStartFixture(t)
	details, err := administrator{Username: mustUser(t, "nasadmin"), Password: newSecret("administrator-password")}.plan()
	mustOK(t, err)
	if len(details.Groups) != 1 || details.Groups[0] != roleAdmin {
		t.Fatalf("Authentik groups %v", details.Groups)
	}
	_, err = f.s.createLocalAdministrator(administrator{Username: mustUser(t, "nasadmin"), Password: newSecret("administrator-password")})
	mustOK(t, err)
	call := f.runner.find("usermod")
	if call == nil || filepath.Base(call.argv[0]) != "usermod" || call.argv[len(call.argv)-2] != "wheel,nas-administrators,nas-operations" {
		t.Fatalf("usermod call %v", call)
	}
}
