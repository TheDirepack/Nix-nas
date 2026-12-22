package identity

import (
	"sort"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// RecoveryObservation contains only non-secret provider state relevant to a plan.
type RecoveryObservation struct {
	Username string `json:"username"`
	Exists   bool   `json:"exists"`
	Active   bool   `json:"active"`
	Managed  bool   `json:"managed"`
}

// AccountRecoveryReview is a point-in-time review, not authorization to resume.
type AccountRecoveryReview struct {
	Fingerprint     string                `json:"fingerprint"`
	Revision        string                `json:"revision"`
	Status          string                `json:"status"`
	Completed       []string              `json:"completed"`
	Uncertain       []string              `json:"uncertain"`
	Outstanding     []string              `json:"outstanding"`
	Provider        PreviewResult         `json:"providerPreview"`
	Observations    []RecoveryObservation `json:"providerObservations"`
	PasswordOutcome string                `json:"passwordOutcome"`
	Guidance        string                `json:"guidance"`
}

// ReviewAccountRecovery reads the provider once and never changes the journal or provider.
// Passwords do not participate in a plan fingerprint and cannot be read back.
func ReviewAccountRecovery(a Authentik, cfg Config, plan AccountPlan) (AccountRecoveryReview, error) {
	path := cfg.AccountJournalPath.String()
	raw, err := opjournal.LoadJSON(path)
	if err != nil {
		return AccountRecoveryReview{}, journalAsSyncError(err)
	}
	if raw == nil {
		return AccountRecoveryReview{}, syncErr("No account journal exists to review")
	}
	if _, ok := raw["steps"].(map[string]any); !ok {
		return AccountRecoveryReview{}, syncErr("Account journal has malformed steps")
	}
	view, err := viewJournal(raw)
	if err != nil {
		return AccountRecoveryReview{}, err
	}
	if view.SchemaVersion != 1 || view.Workflow != accountWorkflow || !setuprule.ValidDigest(view.Fingerprint) || view.Fingerprint != plan.Fingerprint() {
		return AccountRecoveryReview{}, syncErr("Account journal identity or plan fingerprint does not match; inspect the original plan")
	}
	switch view.Status {
	case "pending", "running", "resuming", "failed", "manual-recovery-required":
	default:
		return AccountRecoveryReview{}, syncErr("Account journal is not an incomplete operation")
	}
	revision, err := journalRevision(raw)
	if err != nil {
		return AccountRecoveryReview{}, err
	}
	desired := map[string]Account{}
	expected := map[string]bool{"reserved-groups": true}
	names := map[string]bool{}
	for _, account := range plan.Accounts {
		name := account.Username.String()
		desired[name] = account
		names[name] = true
		expected["account:"+name] = true
		if account.Password != nil {
			expected["password:"+name] = true
		}
	}
	result := AccountRecoveryReview{Fingerprint: view.Fingerprint, Revision: revision, Status: view.Status,
		Completed: []string{}, Uncertain: []string{}, Outstanding: []string{}, Observations: []RecoveryObservation{},
		PasswordOutcome: "unknown", Guidance: "Review is not authorization to resume. The preview does not verify profile fields or roles. Ambiguous mutations remain blocked; passwords cannot be read back and a retry requires explicit password reapply confirmation."}
	for step, record := range view.Steps {
		if !expected[step] {
			kind, name, ok := strings.Cut(step, ":")
			_, desiredName := desired[name]
			_, nameErr := NewUsername(name)
			if !ok || kind != "deactivate" || !plan.DeactivateMissing || desiredName || nameErr != nil || identityrule.Reserved(name) {
				return AccountRecoveryReview{}, syncErr("Account journal has an unsupported step")
			}
			names[name] = true
		}
		switch record.Status {
		case "complete":
			result.Completed = append(result.Completed, step)
		case "running", "manual-recovery-required":
			result.Uncertain = append(result.Uncertain, step)
		case "failed":
			result.Outstanding = append(result.Outstanding, step)
		default:
			return AccountRecoveryReview{}, syncErr("Account journal has an unsupported step status")
		}
		delete(expected, step)
	}
	users, err := a.Users()
	if err != nil {
		return AccountRecoveryReview{}, err
	}
	result.Provider = previewAccountUsers(users, plan)
	for _, name := range result.Provider.Deactivate {
		if _, err := NewUsername(name); err != nil {
			return AccountRecoveryReview{}, syncErr("Provider returned an invalid managed username")
		}
		names[name] = true
		step := "deactivate:" + name
		if _, recorded := view.Steps[step]; !recorded {
			expected[step] = true
		}
	}
	for step := range expected {
		result.Outstanding = append(result.Outstanding, step)
	}
	observed := map[string]UserRecord{}
	for _, user := range users {
		if names[user.Username] {
			if _, duplicate := observed[user.Username]; duplicate {
				return AccountRecoveryReview{}, syncErr("Provider returned duplicate usernames")
			}
			observed[user.Username] = user
		}
	}
	for name := range names {
		user, exists := observed[name]
		result.Observations = append(result.Observations, RecoveryObservation{Username: name, Exists: exists, Active: exists && user.Active, Managed: exists && hasManagedMark(user)})
	}
	current, err := opjournal.LoadJSON(path)
	if err != nil || current == nil {
		return AccountRecoveryReview{}, syncErr("Account journal changed during recovery review")
	}
	currentRevision, err := journalRevision(current)
	if err != nil || currentRevision != revision {
		return AccountRecoveryReview{}, syncErr("Account journal changed during recovery review")
	}
	sort.Strings(result.Completed)
	sort.Strings(result.Uncertain)
	sort.Strings(result.Outstanding)
	sort.Slice(result.Observations, func(i, j int) bool { return result.Observations[i].Username < result.Observations[j].Username })
	return result, nil
}
