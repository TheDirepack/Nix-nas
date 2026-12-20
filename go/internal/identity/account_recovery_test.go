package identity

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestReviewAccountRecoveryAmbiguousOutcomes(t *testing.T) {
	for _, step := range []string{"password:alice", "deactivate:old"} {
		t.Run(step, func(t *testing.T) {
			cfg := accountConfig(t)
			f := accountAK(t)
			addManaged(f, 8, "old", false, "nas_disabled")
			addManaged(f, 9, "alice", true, "nas_users")
			f.users[1].Email = "secret-email@example.test"
			plan := mustPlan(t, accountJSON(`password="sensitive-password"`), `"deactivateMissingManagedAccounts": true`)
			doc := map[string]any{"schemaVersion": 1, "workflow": accountWorkflow, "fingerprint": plan.Fingerprint(), "status": "manual-recovery-required", "steps": map[string]any{
				"reserved-groups": map[string]any{"status": "complete"}, step: map[string]any{"status": "manual-recovery-required", "error": "private-provider-error"},
			}}
			writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, doc))
			before := readFileString(t, cfg.AccountJournalPath.String())
			review, err := ReviewAccountRecovery(f, cfg, plan)
			noError(t, err)
			if review.Revision != currentRevision(t, cfg) || review.PasswordOutcome != "unknown" || len(review.Uncertain) != 1 || review.Uncertain[0] != step {
				t.Fatalf("review = %+v", review)
			}
			if len(f.mutations()) != 0 || before != readFileString(t, cfg.AccountJournalPath.String()) {
				t.Fatal("review mutated state")
			}
			body, err := json.Marshal(review)
			noError(t, err)
			for _, secret := range []string{"sensitive-password", "secret-email@example.test", "private-provider-error"} {
				if strings.Contains(string(body), secret) {
					t.Fatalf("review leaks %q", secret)
				}
			}
			if step == "deactivate:old" {
				found := false
				for _, item := range review.Observations {
					if item.Username == "old" && item.Exists && !item.Active && item.Managed {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing deactivation readback: %+v", review.Observations)
				}
			}
		})
	}
}

func TestReviewAccountRecoveryRejectsInvalidJournalAndStalePlan(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"workflow", func(d map[string]any) { d["workflow"] = "other" }},
		{"schema", func(d map[string]any) { d["schemaVersion"] = 2 }},
		{"fingerprint", func(d map[string]any) { d["fingerprint"] = failedFingerprint }},
		{"status", func(d map[string]any) { d["status"] = "complete" }},
		{"missing steps", func(d map[string]any) { delete(d, "steps") }},
		{"unknown step", func(d map[string]any) {
			d["steps"] = map[string]any{"secret:token": map[string]any{"status": "complete"}}
		}},
		{"invalid step status", func(d map[string]any) {
			d["steps"] = map[string]any{"account:alice": map[string]any{"status": "mystery"}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := accountConfig(t)
			f := accountAK(t)
			plan := mustPlan(t, accountJSON())
			doc := map[string]any{"schemaVersion": 1, "workflow": accountWorkflow, "fingerprint": plan.Fingerprint(), "status": "failed", "steps": map[string]any{}}
			test.change(doc)
			writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, doc))
			if _, err := ReviewAccountRecovery(f, cfg, plan); err == nil {
				t.Fatal("invalid journal accepted")
			}
			if len(f.calls) != 0 {
				t.Fatalf("provider called before journal validation: %v", f.calls)
			}
		})
	}
}

type reviewProvider struct {
	Authentik
	read func() ([]UserRecord, error)
}

func (p reviewProvider) Users() ([]UserRecord, error) { return p.read() }

func TestReviewAccountRecoveryRejectsJournalChangeDuringReadback(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	plan := mustPlan(t, accountJSON())
	doc := map[string]any{"schemaVersion": 1, "workflow": accountWorkflow, "fingerprint": plan.Fingerprint(), "status": "failed", "steps": map[string]any{}}
	writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, doc))
	p := reviewProvider{Authentik: f, read: func() ([]UserRecord, error) {
		doc["status"] = "running"
		writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, doc))
		return nil, nil
	}}
	_, err := ReviewAccountRecovery(p, cfg, plan)
	wantError(t, err, "changed during recovery review")
}

func TestReviewAccountRecoveryStopsOnProviderReadFailure(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	plan := mustPlan(t, accountJSON())
	doc := map[string]any{"schemaVersion": 1, "workflow": accountWorkflow, "fingerprint": plan.Fingerprint(), "status": "failed", "steps": map[string]any{}}
	writeFile(t, cfg.AccountJournalPath.String(), asJSON(t, doc))
	before := readFileString(t, cfg.AccountJournalPath.String())
	p := reviewProvider{Authentik: f, read: func() ([]UserRecord, error) { return nil, errors.New("provider unavailable") }}
	_, err := ReviewAccountRecovery(p, cfg, plan)
	wantError(t, err, "provider unavailable")
	if before != readFileString(t, cfg.AccountJournalPath.String()) {
		t.Fatal("review mutated journal")
	}
}
