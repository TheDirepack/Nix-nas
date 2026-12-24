package firstrunrule

import (
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournalrule"
)

func allSteps() []string {
	return []string{StepDatabase, StepAuthority, StepSecrets, StepStorage, StepRuntime, StepAdministrator, StepIdentityDatabases,
		StepPermanentAuthority, StepActivation, StepIdentityBootstrap, StepToken, StepAccounts, StepSetupApplication,
		StepBootstrapAuthority, StepBootstrapLinux, StepShares, StepVerification}
}

func TestComplete(t *testing.T) {
	required := allSteps()
	for skip := range required {
		done := append(append([]string(nil), required[:skip]...), required[skip+1:]...)
		if Complete(done, false) {
			t.Errorf("complete without %s", required[skip])
		}
	}
	if !Complete(required, false) || !Complete(append(required, StepFinal, "other"), false) {
		t.Fatal("a full run must complete")
	}
	if Complete(required, true) || !Complete(append(required, StepSyncthing), true) {
		t.Fatal("Syncthing is required exactly when it is enabled")
	}
	if Complete(nil, false) {
		t.Fatal("an empty journal completed")
	}
}

func TestStepRules(t *testing.T) {
	manual := map[string]bool{StepStorage: true, StepIdentityDatabases: true, StepBootstrapAuthority: true}
	for _, step := range append(allSteps(), StepSyncthing, StepFinal, "unknown") {
		if ManualRecovery(step) != manual[step] {
			t.Errorf("ManualRecovery(%s) = %v", step, !manual[step])
		}
	}
}

func TestAdmit(t *testing.T) {
	tests := []struct {
		name                                           string
		stateUnreadable, statePresent, stateComplete   bool
		journalUnreadable, journalComplete, identityOK bool
		want                                           Admission
	}{
		{"fresh appliance", false, false, false, false, false, false, Proceed},
		{"interrupted journal resumes", false, false, false, false, false, true, Proceed},
		{"unreadable state", true, false, false, false, false, false, StateUnreadable},
		{"unreadable state wins", true, true, true, true, true, true, StateUnreadable},
		{"unsupported state status", false, true, false, false, false, false, StateUnsupported},
		{"completed state", false, true, true, false, false, false, StateComplete},
		{"completed state wins over the journal", false, true, true, true, true, true, StateComplete},
		{"unreadable journal", false, false, false, true, false, false, JournalUnreadable},
		{"completed journal of unknown identity", false, false, false, false, true, false, JournalUnsupported},
		{"completed journal", false, false, false, false, true, true, JournalComplete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Admit(tc.stateUnreadable, tc.statePresent, tc.stateComplete, tc.journalUnreadable, tc.journalComplete, tc.identityOK); got != tc.want {
				t.Fatalf("Admit = %v, want %v", got, tc.want)
			}
		})
	}
	for _, c := range []struct {
		recorded, same bool
		want           Resumption
	}{{false, false, Run}, {false, true, Run}, {true, true, Finish}, {true, false, RefuseDifferent}} {
		if got := Resume(c.recorded, c.same); got != c.want {
			t.Errorf("Resume(%v, %v) = %v", c.recorded, c.same, got)
		}
	}
}

func TestJobWrite(t *testing.T) {
	statuses := []string{"", "running", "complete", "failed", "?", "pending"}
	legal := map[[2]string]bool{{"", "running"}: true, {"", "failed"}: true, {"running", "complete"}: true, {"running", "failed"}: true}
	for _, from := range statuses {
		for _, to := range statuses {
			if JobWrite(from, to) != legal[[2]string{from, to}] {
				t.Errorf("JobWrite(%q, %q) = %v", from, to, !legal[[2]string{from, to}])
			}
		}
	}
}

func TestIdentifiers(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("a1", n)[:n] }
	for _, c := range []struct {
		name  string
		valid func(string) bool
		n     int
	}{{"job", ValidJobID, 24}} {
		for value, want := range map[string]bool{
			hex(c.n): true, hex(c.n - 1): false, hex(c.n + 1): false, "": false,
			strings.ToUpper(hex(c.n)): false, hex(c.n-1) + "g": false, hex(c.n-1) + "\n": false, "../" + hex(c.n-3): false,
		} {
			if c.valid(value) != want {
				t.Errorf("%s %q = %v", c.name, value, !want)
			}
		}
	}
}

func TestAccounts(t *testing.T) {
	tests := []struct {
		name          string
		account, host bool
	}{
		{"alice", true, true},
		{"a.b", true, false},
		{"Alice", true, false},
		{"akadmin", false, false},
		{"nas-automation", false, false},
		{"ak-outpost", false, false},
		{"ak-", false, false},
		{"-x", false, false},
		{"", false, false},
		{strings.Repeat("a", 65), false, false},
		{"root", true, true},
	}
	for _, tc := range tests {
		if AccountOK(tc.name) != tc.account || AdministratorOK(tc.name) != tc.host {
			t.Errorf("%q: AccountOK=%v AdministratorOK=%v", tc.name, AccountOK(tc.name), AdministratorOK(tc.name))
		}
	}
	if AdministratorLinuxGroups != "wheel,nas-administrators,nas-operations" {
		t.Fatal(AdministratorLinuxGroups)
	}
}

// The proofs cover every answer; this pins the ones that recovery depends on.
func TestCompletionOfAnInterruptedRun(t *testing.T) {
	const running, failed, reconciled = opjournalrule.Running, opjournalrule.Failed, opjournalrule.Reconciled
	for _, c := range []struct{ got, want any }{
		{FindEvidence(running, true, false, false, true), NoEvidence},
		{FindEvidence(running, false, true, false, true), EvidenceForeign},
		{FindEvidence(opjournalrule.Complete, true, false, true, false), EvidenceUnproved},
		{FindEvidence(opjournalrule.Complete, true, true, false, false), EvidenceResult},
		{FindEvidence(failed, true, false, true, false), EvidenceEarly},
		{FindEvidence(opjournalrule.Manual, true, false, true, true), EvidenceStopped},
		{FindEvidence(failed, true, true, true, true), EvidenceStep},
		{FindEvidence(reconciled, true, false, true, false), EvidencePending},
		{Settle(running, false, true, true, true, true, true), SettleForeign},
		{Settle(running, true, false, true, true, true, true), SettleDiffers},
		{Settle(opjournalrule.Complete, true, true, false, true, true, false), SettleDiffers},
		{Settle(opjournalrule.Complete, true, true, true, true, false, false), SettleDone},
		{Settle(failed, true, true, false, true, true, false), SettleStopped},
		{Settle(reconciled, true, true, false, false, false, false), SettleUnproved},
		{Settle(running, true, true, false, false, false, false), SettleNow},
		{Enter(false, opjournalrule.Unknown, false, false, false, false), EnterEnrolled},
		{Enter(true, running, false, false, false, false), EntryForeign},
		{Enter(true, opjournalrule.Unknown, true, false, false, false), EntryUnknown},
		{Enter(true, failed, true, false, false, true), EntryCompleted},
		{Enter(true, failed, true, false, false, false), EnterJournal},
	} {
		if c.got != c.want {
			t.Errorf("%T: %v, want %v", c.got, c.got, c.want)
		}
	}
}
