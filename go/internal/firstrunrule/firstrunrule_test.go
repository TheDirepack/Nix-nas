package firstrunrule

import (
	"strings"
	"testing"
)

func allSteps() []string {
	return []string{StepDatabase, StepAuthority, StepSecrets, StepStorage, StepRuntime, StepAdministrator, StepIdentityDatabases,
		StepPermanentAuthority, StepActivation, StepIdentityBootstrap, StepToken, StepAccounts, StepSetupApplication,
		StepBootstrapAuthority, StepBootstrapLinux, StepShares, StepPolicy, StepVerification}
}

func TestComplete(t *testing.T) {
	required := allSteps()
	for skip := range required {
		done := append(append([]string(nil), required[:skip]...), required[skip+1:]...)
		if Complete(done, false, false) {
			t.Errorf("complete without %s", required[skip])
		}
	}
	if !Complete(required, false, false) || !Complete(append(required, StepFinal, "other"), false, false) {
		t.Fatal("a full run must complete")
	}
	if Complete(required, true, false) || !Complete(append(required, StepSyncthing), true, false) {
		t.Fatal("Syncthing is required exactly when it is enabled")
	}
	if Complete(required, false, true) || !Complete(append(required, StepPreflight), false, true) {
		t.Fatal("preflight is required exactly when it ran")
	}
	if Complete(nil, false, false) {
		t.Fatal("an empty journal completed")
	}
}

func TestStepRules(t *testing.T) {
	manual := map[string]bool{StepStorage: true, StepIdentityDatabases: true, StepBootstrapAuthority: true, StepBootstrapLinux: true}
	for _, step := range append(allSteps(), StepSyncthing, StepPreflight, StepFinal, "unknown") {
		if ManualRecovery(step) != manual[step] {
			t.Errorf("ManualRecovery(%s) = %v", step, !manual[step])
		}
	}
	if status, ran := FinalStatus(true, false); status != "complete" || !ran {
		t.Fatal("preflight ran")
	}
	for _, c := range [][2]bool{{true, true}, {false, false}, {false, true}} {
		if status, ran := FinalStatus(c[0], c[1]); status != "complete-unverified" || ran {
			t.Fatalf("%v", c)
		}
	}
	for status, want := range map[string]bool{"pending": true, "running": true, "resuming": true, "failed": false,
		"manual-recovery-required": false, "reconciled": false, "complete": false, "": false} {
		if FinishInterrupted(status) != want {
			t.Errorf("FinishInterrupted(%q) = %v", status, !want)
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
	}{{"job", ValidJobID, 24}, {"reservation", ValidReservation, 32}} {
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
