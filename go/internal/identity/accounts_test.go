package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
)

func accountConfig(t *testing.T) Config {
	t.Helper()
	noSleep(t)
	previous := ensureGroups
	ensureGroups = func(Authentik) (GroupsResult, error) { return GroupsResult{}, nil }
	t.Cleanup(func() { ensureGroups = previous })
	return Config{AccountJournalPath: abs(t, filepath.Join(t.TempDir(), "account-journal.json"))}
}

func accountAK(t *testing.T) *fakeAK {
	f := newFakeAK(t)
	baseRoleGroups(f)
	f.groups = append(f.groups, GroupRecord{PK: spk("app"), Name: group("application.demo.access")})
	f.nextPK = 100
	return f
}

func addManaged(f *fakeAK, n int64, name string, active bool, groups ...string) {
	addUser(f, n, name, active, groups...)
	f.users[len(f.users)-1].Attributes = Attributes{managedAttribute: []byte("true")}
}

func mustPlan(t *testing.T, accounts string, extra ...string) AccountPlan {
	t.Helper()
	plan, err := ParseAccountPlan([]byte(planWith(accounts, extra...)))
	noError(t, err)
	return plan
}

func readJournal(t *testing.T, path string) map[string]any {
	t.Helper()
	record, err := opjournal.LoadJSON(path)
	noError(t, err)
	if record == nil {
		t.Fatal("account journal was not persisted")
	}
	return record
}

func journalStatus(t *testing.T, cfg Config) string {
	return readJournal(t, cfg.AccountJournalPath.String())["status"].(string)
}

func TestApplyAccountPlanCreatesUserAndSetsPassword(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	plan := mustPlan(t, accountJSON(`attributes={"department": "home"}`, `password="temporary-secret"`))
	result, err := ApplyAccountPlan(f, cfg, plan, false)
	noError(t, err)
	wantJSON(t, result.Created, `["alice"]`)
	wantJSON(t, result.PasswordsChanged, `["alice"]`)
	body := f.called("CreateUserBody")[0]
	for _, want := range []string{`"type":"internal"`, `"path":"users"`, `"nasManagedBySetup":true`, `"department":"home"`, `"groups":["nas_users"]`} {
		if !strings.Contains(body, want) {
			t.Errorf("create body %s lacks %s", body, want)
		}
	}
	if !reflect.DeepEqual(f.called("PasswordValue"), []string{"PasswordValue temporary-secret"}) {
		t.Fatalf("calls = %v", f.calls)
	}
	for _, text := range []string{fmt.Sprintf("%+v", result), readFileString(t, cfg.AccountJournalPath.String())} {
		if strings.Contains(text, "temporary-secret") {
			t.Fatalf("password leaked: %s", text)
		}
	}
	if journalStatus(t, cfg) != "complete" {
		t.Fatalf("journal = %v", readJournal(t, cfg.AccountJournalPath.String()))
	}
}

func TestApplyAccountPlanUpdatesUserAndPreservesApplicationAssignment(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 7, "alice", true, "nas_users", "app")
	f.users[1].Attributes = attrs(t, `{"existing": "kept", "nasManagedBySetup": true}`)
	plan := mustPlan(t, accountJSON(`attributes={"new": "value"}`))
	result, err := ApplyAccountPlan(f, cfg, plan, false)
	noError(t, err)
	wantJSON(t, result.Updated, `["alice"]`)
	alice := f.users[1]
	if !slices.Contains(alice.GroupPKs, spk("app")) || !slices.Contains(alice.GroupPKs, spk("nas_users")) || alice.Name != "Alice" {
		t.Fatalf("alice = %+v", alice)
	}
	if !alice.Attributes.Equal(attrs(t, `{"existing": "kept", "new": "value", "nasManagedBySetup": true}`)) {
		t.Fatalf("attributes = %v", alice.Attributes)
	}
}

func TestApplyAccountPlanDeactivatesOnlySetupManagedMissingUsers(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addManaged(f, 8, "old-managed", true, "nas_users", "app")
	addUser(f, 9, "manual", true, "nas_users")
	plan := mustPlan(t, accountJSON(`username="admin"`, `name="Admin"`, `email="admin@example.test"`, `groups=["nas_admin"]`),
		`"deactivateMissingManagedAccounts": true`)
	plan.DeactivateMissing = true
	result, err := ApplyAccountPlan(f, cfg, plan, false)
	noError(t, err)
	wantJSON(t, result.Deactivated, `["old-managed"]`)
	managed := f.users[1]
	if managed.Active || !slices.Contains(managed.GroupPKs, spk("nas_disabled")) || !slices.Contains(managed.GroupPKs, spk("app")) ||
		slices.Contains(managed.GroupPKs, spk("nas_users")) {
		t.Fatalf("managed = %+v", managed)
	}
	if !f.users[2].Active {
		t.Fatal("an unmanaged account was deactivated")
	}
}

func TestApplyAccountPlanRejectsAdminLockoutAndMissingReservedRoles(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	plan := mustPlan(t, accountJSON(`username="admin"`, `active=false`, `groups=[]`))
	_, err := ApplyAccountPlan(f, cfg, plan, false)
	wantError(t, err, "leave no enabled members")
	if journalStatus(t, cfg) != "failed" || len(f.mutations()) != 0 {
		t.Fatalf("status=%s mutations=%v", journalStatus(t, cfg), f.mutations())
	}

	cfg = accountConfig(t)
	f = newFakeAK(t)
	f.groups = []GroupRecord{{PK: spk("a"), Name: RoleAdmin()}, {PK: spk("u"), Name: RoleUser()}}
	_, err = ApplyAccountPlan(f, cfg, mustPlan(t, ""), false)
	wantError(t, err, "Reserved groups are missing")
}

func TestPreviewAccountPlanClassifiesCreateUpdatePasswordAndDeactivate(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 2, "alice", true)
	addManaged(f, 3, "old", true)
	addUser(f, 4, "manual", true)
	plan := mustPlan(t, accountJSON(`password="new-secret"`)+", "+accountJSON(`username="bob"`))
	plan.DeactivateMissing = true
	result, err := PreviewAccountPlan(f, plan)
	noError(t, err)
	wantJSON(t, result, `{"schemaVersion": 1, "create": ["bob"], "update": ["alice"], "passwordChange": ["alice"],
		"deactivate": ["old"], "applied": false}`)
	if strings.Contains(fmt.Sprintf("%+v", result), "new-secret") || len(f.mutations()) != 0 {
		t.Fatal("preview leaked a password or mutated")
	}
}

func TestExportAccountReportsOnlyBaseRolesAndAttributes(t *testing.T) {
	f := accountAK(t)
	addUser(f, 7, "alice", true, "nas_users", "app")
	f.users[0].Attributes = attrs(t, `{"x": 1}`)
	result, err := ExportAccount(f, "alice")
	noError(t, err)
	wantJSON(t, result, `{"username": "alice", "name": "alice", "email": "alice@example.test", "active": true,
		"groups": ["nas_users"], "attributes": {"x": 1}}`)
	_, err = ExportAccount(f, "ghost")
	wantError(t, err, "does not exist")
	_, err = ExportAccount(f, "../bad")
	wantError(t, err, "not safe")
}

// resume models the retry scenarios: alice (administrator) is demoted and bob
// promoted, with alice's update rejected the first time.
type resume struct {
	t       *testing.T
	cfg     Config
	f       *fakeAK
	failFor string
	failed  bool
}

func newResume(t *testing.T) *resume {
	r := &resume{t: t, cfg: accountConfig(t)}
	r.reset()
	return r
}

func (r *resume) reset() {
	_ = os.Remove(r.cfg.AccountJournalPath.String())
	r.f = accountAK(r.t)
	addManaged(r.f, 1, "alice", true, "nas_admin", "app")
	r.f.users[0].Name, r.f.users[0].Email = "Alice", "alice@example.test"
	addUser(r.f, 2, "bob", true, "nas_users", "app")
	r.f.users[1].Name, r.f.users[1].Email = "Bob", "bob@example.test"
	r.failFor, r.failed = "1 ", false
	r.f.fail = func(op, arg string) error {
		if op == "UpdateUser" && r.failFor != "" && strings.HasPrefix(arg, r.failFor) && !r.failed {
			r.failed = true
			return syncErr("HTTP 400 update of %s rejected", strings.TrimSpace(r.failFor))
		}
		return nil
	}
}

func (r *resume) plan(deactivate, password bool) AccountPlan {
	pw := ""
	if password {
		pw = `, "password": "transient-replacement-secret"`
	}
	bob := `{"username": "bob", "name": "Bob", "email": "bob@example.test", "active": true, "groups": ["nas_admin"], "attributes": {}` + pw + `}`
	alice := `{"username": "alice", "name": "Alice", "email": "alice@example.test", "active": true, "groups": ["nas_users"], "attributes": {}}`
	if deactivate {
		plan := mustPlan(r.t, bob)
		plan.DeactivateMissing = true
		return plan
	}
	return mustPlan(r.t, alice+", "+bob)
}

func (r *resume) apply(plan AccountPlan, confirm bool) (ApplyResult, error) {
	return ApplyAccountPlan(r.f, r.cfg, plan, confirm)
}

func (r *resume) administrators() []string {
	var out []string
	for _, u := range r.f.users {
		if u.Active && slices.Contains(u.GroupPKs, spk("nas_admin")) {
			out = append(out, u.Username)
		}
	}
	return out
}

func (r *resume) user(name string) *UserRecord {
	for i := range r.f.users {
		if r.f.users[i].Username == name {
			return &r.f.users[i]
		}
	}
	return nil
}

func (r *resume) interrupted(plan AccountPlan) {
	r.t.Helper()
	_, err := r.apply(plan, false)
	wantError(r.t, err, "update of 1 rejected")
	journal := readJournal(r.t, r.cfg.AccountJournalPath.String())
	steps := journal["steps"].(map[string]any)
	if journal["status"] != "failed" || steps["account:bob"].(map[string]any)["status"] != "complete" {
		r.t.Fatalf("journal = %v", journal)
	}
	if !reflect.DeepEqual(r.administrators(), []string{"alice", "bob"}) {
		r.t.Fatalf("administrators = %v", r.administrators())
	}
	r.f.calls = nil
}

func TestResumeRevalidatesCompletedReplacementBeforeDemotionOrDeactivation(t *testing.T) {
	r := newResume(t)
	for _, deactivate := range []bool{false, true} {
		for _, drift := range []string{"grant", "disabled", "profile"} {
			t.Run(fmt.Sprintf("deactivate=%v/%s", deactivate, drift), func(t *testing.T) {
				r.t = t
				r.reset()
				plan := r.plan(deactivate, false)
				r.interrupted(plan)
				bob := r.user("bob")
				switch drift {
				case "grant":
					bob.GroupPKs = []PK{spk("nas_users"), spk("app")}
				case "disabled":
					bob.Active = false
				default:
					bob.Email = "external@example.test"
				}
				_, err := r.apply(plan, false)
				wantError(t, err, "structural drift for bob")
				if len(r.f.mutations()) != 0 || !containsString(r.administrators(), "alice") {
					t.Fatalf("mutations=%v administrators=%v", r.f.mutations(), r.administrators())
				}
				if journalStatus(t, r.cfg) != "failed" || !slices.Contains(bob.GroupPKs, spk("app")) {
					t.Fatalf("journal = %v", readJournal(t, r.cfg.AccountJournalPath.String()))
				}
			})
		}
	}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestNoDriftResumeSkipsStructuralWriteAndReportsLiveAdmins(t *testing.T) {
	r := newResume(t)
	for _, deactivate := range []bool{false, true} {
		t.Run(fmt.Sprintf("deactivate=%v", deactivate), func(t *testing.T) {
			r.t = t
			r.reset()
			plan := r.plan(deactivate, false)
			r.interrupted(plan)
			bob := r.user("bob")
			bob.GroupPKs = append(bob.GroupPKs, spk("operator-application-grant"))
			bob.Attributes = attrs(t, `{"external": "preserved", "nasManagedBySetup": true}`)
			result, err := r.apply(plan, false)
			noError(t, err)
			wantJSON(t, result.Administrators, `["bob"]`)
			if !reflect.DeepEqual(r.administrators(), []string{"bob"}) {
				t.Fatalf("administrators = %v", r.administrators())
			}
			for _, call := range r.f.called("UpdateUser 2 ") {
				t.Errorf("structural write repeated: %s", call)
			}
			for _, name := range []string{"alice", "bob"} {
				if !slices.Contains(r.user(name).GroupPKs, spk("app")) {
					t.Errorf("%s lost its application assignment", name)
				}
			}
			if !slices.Contains(bob.GroupPKs, spk("operator-application-grant")) || journalStatus(t, r.cfg) != "complete" {
				t.Fatalf("bob = %+v", bob)
			}
		})
	}
}

func TestResumeRejectsDriftInsidePlanOwnedAttributeValues(t *testing.T) {
	r := newResume(t)
	plan := r.plan(false, false)
	plan.Accounts[1].Attributes = attrs(t, `{"preferences": {"labels": []}}`)
	r.interrupted(plan)
	r.user("bob").Attributes = attrs(t, `{"preferences": {"labels": ["changed"]}, "nasManagedBySetup": true}`)
	_, err := r.apply(plan, false)
	wantError(t, err, "structural drift for bob")
	if len(r.f.mutations()) != 0 || !reflect.DeepEqual(r.administrators(), []string{"alice", "bob"}) {
		t.Fatalf("mutations=%v administrators=%v", r.f.mutations(), r.administrators())
	}
}

func TestUnappliedPromotionCannotAuthorizeDemotionOrDeactivation(t *testing.T) {
	r := newResume(t)
	for _, deactivate := range []bool{false, true} {
		t.Run(fmt.Sprintf("deactivate=%v", deactivate), func(t *testing.T) {
			r.t = t
			r.reset()
			r.failFor = ""
			r.f.ignore = func(op, arg string) bool { return op == "UpdateUser" && strings.HasPrefix(arg, "2 ") }
			_, err := r.apply(r.plan(deactivate, false), false)
			if err == nil || !(strings.Contains(err.Error(), "administrator") || strings.Contains(err.Error(), "nas_admin")) {
				t.Fatalf("err = %v", err)
			}
			if !reflect.DeepEqual(r.administrators(), []string{"alice"}) || len(r.f.called("UpdateUser 1 ")) != 0 {
				t.Fatalf("administrators=%v calls=%v", r.administrators(), r.f.calls)
			}
			if journalStatus(t, r.cfg) == "complete" {
				t.Fatal("journal completed")
			}
		})
	}
}

func (r *resume) interruptedDeactivations() AccountPlan {
	r.t.Helper()
	addUser(r.f, 3, "carol", true, "nas_users", "app")
	r.f.users[len(r.f.users)-1].Name = "Carol"
	r.f.users[len(r.f.users)-1].Attributes = Attributes{managedAttribute: []byte("true")}
	r.failFor, r.failed = "3 ", false
	plan := r.plan(true, false)
	_, err := r.apply(plan, false)
	wantError(r.t, err, "update of 3 rejected")
	journal := readJournal(r.t, r.cfg.AccountJournalPath.String())
	if journal["steps"].(map[string]any)["deactivate:alice"].(map[string]any)["status"] != "complete" || r.user("alice").Active {
		r.t.Fatalf("journal = %v", journal)
	}
	r.f.calls = nil
	return plan
}

func TestResumeStopsBeforePendingWritesWhenCompletedDeactivationDrifted(t *testing.T) {
	r := newResume(t)
	for _, drift := range []string{"reactivated", "admin grant", "unmanaged", "removed"} {
		t.Run(drift, func(t *testing.T) {
			r.t = t
			r.reset()
			plan := r.interruptedDeactivations()
			alice := r.user("alice")
			switch drift {
			case "reactivated":
				alice.Active = true
			case "admin grant":
				alice.GroupPKs = append(alice.GroupPKs, spk("nas_admin"))
			case "unmanaged":
				alice.Attributes = Attributes{}
			default:
				r.f.users = r.f.users[1:]
			}
			_, err := r.apply(plan, false)
			wantError(t, err, "structural drift for alice")
			if len(r.f.mutations()) != 0 || journalStatus(t, r.cfg) != "failed" {
				t.Fatalf("mutations = %v", r.f.mutations())
			}
		})
	}
}

func TestResumePreservesCompletedDeactivationWithUnrelatedChanges(t *testing.T) {
	r := newResume(t)
	plan := r.interruptedDeactivations()
	alice := r.user("alice")
	alice.GroupPKs = append(alice.GroupPKs, spk("operator-application-grant"))
	alice.Attributes = attrs(t, `{"external": "preserved", "nasManagedBySetup": true}`)
	result, err := r.apply(plan, false)
	noError(t, err)
	wantJSON(t, result.Deactivated, `["alice", "carol"]`)
	wantJSON(t, result.Administrators, `["bob"]`)
	if got := r.f.called("UpdateUser"); len(got) != 1 || !strings.HasPrefix(got[0], "UpdateUser 3 ") {
		t.Fatalf("updates = %v", got)
	}
}

func TestFinalReadbackCannotReportAnAdministratorWhoLostAccess(t *testing.T) {
	r := newResume(t)
	plan := r.plan(false, false)
	r.interrupted(plan)
	r.f.afterOp = func(op, arg string) {
		if op == "UpdateUser" && strings.HasPrefix(arg, "1 ") {
			r.user("bob").GroupPKs = []PK{spk("nas_users"), spk("app")}
		}
	}
	_, err := r.apply(plan, false)
	if err == nil || !(strings.Contains(err.Error(), "administrator") || strings.Contains(err.Error(), "nas_admin")) {
		t.Fatalf("err = %v", err)
	}
	if len(r.administrators()) != 0 || journalStatus(t, r.cfg) != "failed" {
		t.Fatalf("administrators = %v", r.administrators())
	}
}

func TestPasswordResumeRequiresConfirmationEvenWithoutStructuralDrift(t *testing.T) {
	r := newResume(t)
	plan := r.plan(false, true)
	r.interrupted(plan)
	if got := r.f.called("PasswordValue"); len(got) != 0 {
		r.f.calls = nil
	}
	before := readFileString(t, r.cfg.AccountJournalPath.String())
	_, err := r.apply(plan, false)
	wantError(t, err, "confirm-password-reapply")
	if readFileString(t, r.cfg.AccountJournalPath.String()) != before || len(r.f.calls) != 0 {
		t.Fatal("journal or provider changed before confirmation")
	}
	r.user("bob").Active = false
	_, err = r.apply(plan, true)
	wantError(t, err, "structural drift")
	if len(r.f.mutations()) != 0 {
		t.Fatalf("mutations = %v", r.f.mutations())
	}
	r.user("bob").Active = true
	result, err := r.apply(plan, true)
	noError(t, err)
	if len(r.f.called("SetPassword")) != 1 {
		t.Fatalf("password calls = %v", r.f.calls)
	}
	wantJSON(t, result.Administrators, `["bob"]`)
	if strings.Contains(readFileString(t, r.cfg.AccountJournalPath.String()), "transient-replacement-secret") {
		t.Fatal("password persisted in the journal")
	}
}

func TestAmbiguousMutationIsRecordedAsManualRecovery(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	f.fail = func(op, _ string) error {
		if op == "CreateUser" {
			return &SyncError{Msg: "upstream mutation outcome is uncertain", Ambiguous: true}
		}
		return nil
	}
	plan := mustPlan(t, accountJSON())
	_, err := ApplyAccountPlan(f, cfg, plan, false)
	if !IsAmbiguous(err) {
		t.Fatalf("err = %v", err)
	}
	journal := readJournal(t, cfg.AccountJournalPath.String())
	steps := journal["steps"].(map[string]any)
	if journal["status"] != "manual-recovery-required" || steps["account:alice"].(map[string]any)["status"] != "manual-recovery-required" {
		t.Fatalf("journal = %v", journal)
	}
	revision, _ := journalRevision(journal)
	_, err = CancelFailedAccountPlan(cfg, journal["fingerprint"].(string), revision, "reviewed")
	wantError(t, err, "Only a failed account journal")
	_, err = ApplyAccountPlan(f, cfg, plan, false)
	wantError(t, err, "requires explicit recovery acknowledgement")
}

const failedFingerprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const cancelNote = "Reviewed the partially applied account changes."

func newCancelConfig(t *testing.T) Config {
	return Config{AccountJournalPath: abs(t, filepath.Join(t.TempDir(), "account.json"))}
}

func writeJournal(t *testing.T, cfg Config, status, fingerprint, stepStatus string) map[string]any {
	t.Helper()
	journal := map[string]any{"schemaVersion": 1, "workflow": accountWorkflow, "fingerprint": fingerprint, "status": status,
		"steps": map[string]any{"account:alice": map[string]any{"status": stepStatus,
			"result": map[string]any{"email": "[EMAIL]", "password": "never-return"}}}}
	writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, journal))
	return readJournal(t, cfg.AccountJournalPath.String())
}

func currentRevision(t *testing.T, cfg Config) string {
	revision, err := journalRevision(readJournal(t, cfg.AccountJournalPath.String()))
	noError(t, err)
	return revision
}

func sameRecord(a, b map[string]any) bool { return asJSONString(a) == asJSONString(b) }

func asJSONString(v any) string { return fmt.Sprint(asMap(v)) }

func TestFailedPlanIsArchivedBeforeExplicitCancellation(t *testing.T) {
	cfg := newCancelConfig(t)
	original := writeJournal(t, cfg, "failed", failedFingerprint, "failed")
	status, err := AccountJournalStatus(cfg)
	noError(t, err)
	if !status.Exists || status.Fingerprint != failedFingerprint || status.Revision != currentRevision(t, cfg) {
		t.Fatalf("status = %+v", status)
	}
	if text := fmt.Sprintf("%+v", status); strings.Contains(text, "[EMAIL]") || strings.Contains(text, "never-return") {
		t.Fatalf("status leaks journal results: %s", text)
	}
	wantJSON(t, status.Steps, `{"account:alice": "failed"}`)

	result, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote)
	noError(t, err)
	if result.Disposition != "stopped-after-attempted-changes" {
		t.Fatalf("disposition = %q", result.Disposition)
	}
	archive, err := opjournal.LoadJSON(result.ArchivedJournal)
	noError(t, err)
	if !sameRecord(archive, original) {
		t.Fatalf("archive differs: %v", archive)
	}
	info, _ := os.Stat(result.ArchivedJournal)
	parent, _ := os.Stat(filepath.Dir(result.ArchivedJournal))
	if info.Mode().Perm() != 0o600 || parent.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", info.Mode().Perm(), parent.Mode().Perm())
	}
	changed := readJournal(t, cfg.AccountJournalPath.String())
	if changed["status"] != "cancelled" || changed["cancelledArchive"] != result.ArchivedJournal || changed["cancelNote"] != cancelNote {
		t.Fatalf("journal = %v", changed)
	}
	restarted, err := opjournal.Open(cfg.AccountJournalPath.String(), accountWorkflow, strings.Repeat("b", 64), nil)
	noError(t, err)
	if restarted.Value["status"] != "pending" {
		t.Fatalf("restarted = %v", restarted.Value)
	}
	again, _ := opjournal.LoadJSON(result.ArchivedJournal)
	if !sameRecord(again, original) {
		t.Fatal("archive mutated by a corrected plan")
	}
}

func TestCancellationBeforeAnyStepRecordsDisposition(t *testing.T) {
	cfg := newCancelConfig(t)
	writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, map[string]any{
		"schemaVersion": 1, "workflow": accountWorkflow, "fingerprint": failedFingerprint,
		"status": "failed", "steps": map[string]any{},
	}))
	result, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote)
	noError(t, err)
	if result.Disposition != "cancelled-before-changes" {
		t.Fatalf("disposition = %q", result.Disposition)
	}
	record, err := opjournal.LoadJSON(result.CancellationRecord)
	noError(t, err)
	if record["disposition"] != result.Disposition {
		t.Fatalf("record = %v", record)
	}
}

func TestCancellationMetadataSurvivesACorrectedPlan(t *testing.T) {
	cfg := newCancelConfig(t)
	original := writeJournal(t, cfg, "failed", failedFingerprint, "failed")
	result, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote)
	noError(t, err)
	record, err := opjournal.LoadJSON(result.CancellationRecord)
	noError(t, err)
	revision, _ := journalRevision(original)
	info, _ := os.Stat(result.CancellationRecord)
	if filepath.Dir(result.CancellationRecord) != filepath.Dir(result.ArchivedJournal) || info.Mode().Perm() != 0o600 ||
		record["fingerprint"] != failedFingerprint || record["note"] != cancelNote || record["journalRevision"] != revision ||
		record["archivedJournal"] != result.ArchivedJournal {
		t.Fatalf("record = %v", record)
	}
	_, err = opjournal.Open(cfg.AccountJournalPath.String(), accountWorkflow, strings.Repeat("b", 64), nil)
	noError(t, err)
	after, _ := opjournal.LoadJSON(result.CancellationRecord)
	if !sameRecord(after, record) {
		t.Fatal("cancellation record changed")
	}
}

func TestRunningUncertainCompletedAndWrongWorkflowAreRejected(t *testing.T) {
	cfg := newCancelConfig(t)
	for _, status := range []string{"running", "pending", "manual-recovery-required", "complete", "cancelled"} {
		original := writeJournal(t, cfg, status, failedFingerprint, "failed")
		if _, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote); err == nil {
			t.Errorf("status %s cancelled", status)
		}
		if !sameRecord(readJournal(t, cfg.AccountJournalPath.String()), original) {
			t.Errorf("status %s journal modified", status)
		}
	}
	for _, step := range []string{"running", "manual-recovery-required"} {
		original := writeJournal(t, cfg, "failed", failedFingerprint, step)
		if _, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote); err == nil ||
			!sameRecord(readJournal(t, cfg.AccountJournalPath.String()), original) {
			t.Errorf("step status %s: err = %v", step, err)
		}
	}
	writeFile(t, cfg.AccountJournalPath.String(), `{"schemaVersion": 1, "workflow": "other", "fingerprint": "`+failedFingerprint+`", "status": "failed", "steps": {}}`)
	_, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote)
	wantError(t, err, "different workflow")
	writeFile(t, cfg.AccountJournalPath.String(), `{"schemaVersion": 1, "workflow": "`+accountWorkflow+`", "fingerprint": "`+failedFingerprint+`", "status": "failed", "steps": []}`)
	_, err = CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote)
	wantError(t, err, "malformed steps")
	if err := os.Remove(cfg.AccountJournalPath.String()); err != nil {
		t.Fatal(err)
	}
	_, err = CancelFailedAccountPlan(cfg, failedFingerprint, failedFingerprint, cancelNote)
	wantError(t, err, "No account journal exists")
}

func TestStaleFingerprintRevisionAndMissingNoteDoNotCancel(t *testing.T) {
	cfg := newCancelConfig(t)
	original := writeJournal(t, cfg, "failed", failedFingerprint, "failed")
	valid := currentRevision(t, cfg)
	for _, tc := range []struct{ fingerprint, revision, note string }{
		{strings.Repeat("b", 64), valid, cancelNote}, {failedFingerprint, valid, ""}, {failedFingerprint, valid, "   "},
		{failedFingerprint, valid, strings.Repeat("n", 1001)}, {"abc", valid, cancelNote},
		{failedFingerprint, strings.Repeat("b", 64), cancelNote}, {failedFingerprint, "abc", cancelNote},
		{strings.ToUpper(failedFingerprint), valid, cancelNote},
	} {
		if _, err := CancelFailedAccountPlan(cfg, tc.fingerprint, tc.revision, tc.note); err == nil {
			t.Errorf("cancelled with %+v", tc)
		}
		if !sameRecord(readJournal(t, cfg.AccountJournalPath.String()), original) {
			t.Errorf("journal modified by %+v", tc)
		}
	}
}

func TestStaleRevisionAfterAResumedFailureIsRejected(t *testing.T) {
	cfg := newCancelConfig(t)
	writeJournal(t, cfg, "failed", failedFingerprint, "failed")
	inspected := currentRevision(t, cfg)
	resumed := readJournal(t, cfg.AccountJournalPath.String())
	resumed["steps"].(map[string]any)["password:alice"] = map[string]any{"status": "failed", "error": "transient failure"}
	writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, resumed))
	_, err := CancelFailedAccountPlan(cfg, failedFingerprint, inspected, cancelNote)
	wantError(t, err, "state changed")
}

func TestCancellationRefusesAnInsecureHistoryDirectory(t *testing.T) {
	cfg := newCancelConfig(t)
	writeJournal(t, cfg, "failed", failedFingerprint, "failed")
	history := filepath.Join(filepath.Dir(cfg.AccountJournalPath.String()), "account-plan-history")
	noError(t, os.Mkdir(history, 0o755))
	noError(t, os.Chmod(history, 0o755))
	_, err := CancelFailedAccountPlan(cfg, failedFingerprint, currentRevision(t, cfg), cancelNote)
	wantError(t, err, "private real directory")
	if readJournal(t, cfg.AccountJournalPath.String())["status"] != "failed" {
		t.Fatal("journal modified")
	}
}

func TestAccountJournalStatusWithoutAJournalAndWithMalformedFiles(t *testing.T) {
	cfg := newCancelConfig(t)
	status, err := AccountJournalStatus(cfg)
	noError(t, err)
	wantJSON(t, status, `{"exists": false, "path": "`+cfg.AccountJournalPath.String()+`"}`)
	writeFile(t, cfg.AccountJournalPath.String(), `{"schemaVersion": 1, "steps": []}`)
	_, err = AccountJournalStatus(cfg)
	wantError(t, err, "malformed steps")
	writeFile(t, cfg.AccountJournalPath.String(), `[]`)
	_, err = AccountJournalStatus(cfg)
	wantError(t, err, "not a JSON object")
}
