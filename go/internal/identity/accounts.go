package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
)

const maxAccountPlanBytes = 8 << 20

// ensureGroups is replaceable so account tests need not model group creation.
var ensureGroups = EnsureGroups

var sha256Hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

const managedAttribute = "nasManagedBySetup"

// ReadAccountPlan reads a plan from a file or, for "-", from stdin.
func ReadAccountPlan(source string, stdin io.Reader) (AccountPlan, error) {
	var data []byte
	var err error
	if source == "-" {
		data, err = io.ReadAll(io.LimitReader(stdin, maxAccountPlanBytes+1))
		if err == nil && len(data) > maxAccountPlanBytes {
			err = errors.New("account plan is too large")
		}
	} else {
		var text string
		text, err = readBoundedText(source, maxAccountPlanBytes)
		data = []byte(text)
	}
	if err != nil {
		return AccountPlan{}, syncErrFrom(err, "Unable to read account plan from %s: %s", source, err)
	}
	return ParseAccountPlan(data)
}

func recordAccountStepFailure(journal *opjournal.OperationJournal, step string, cause error) error {
	if IsAmbiguous(cause) {
		// The shared helper only escalates the operation status; the step
		// itself must also be manual-recovery-required so cancellation never
		// treats a possibly applied provider mutation as a reviewable failure.
		if err := journal.FailStep(step, cause.Error(), true); err != nil {
			return err
		}
		if steps, ok := journal.Value["steps"].(map[string]any); ok {
			if record, ok := steps[step].(map[string]any); ok {
				record["status"] = "manual-recovery-required"
			}
		}
		return journal.Save()
	}
	return journal.FailStep(step, cause.Error(), false)
}

// runStep runs one journaled step unless it already completed.
func runStep(journal *opjournal.OperationJournal, step string, result map[string]any, action func() error) error {
	if journal.StepComplete(step) {
		return nil
	}
	if err := journal.StartStep(step); err != nil {
		return err
	}
	if err := action(); err != nil {
		if recordErr := recordAccountStepFailure(journal, step, err); recordErr != nil {
			return recordErr
		}
		return err
	}
	return journal.CompleteStep(step, result)
}

// CancelResult is the outcome of cancelling a failed account plan.
type CancelResult struct {
	Cancelled          bool   `json:"cancelled"`
	Disposition        string `json:"disposition"`
	ArchivedJournal    string `json:"archivedJournal"`
	CancellationRecord string `json:"cancellationRecord"`
	Warning            string `json:"warning"`
}

type cancellationRecord struct {
	SchemaVersion   int               `json:"schemaVersion"`
	Disposition     string            `json:"disposition"`
	Workflow        string            `json:"workflow"`
	JournalPath     string            `json:"journalPath"`
	Fingerprint     string            `json:"fingerprint"`
	JournalRevision string            `json:"journalRevision"`
	CancelledAt     int64             `json:"cancelledAt"`
	Note            string            `json:"note"`
	ArchivedJournal string            `json:"archivedJournal"`
	Steps           map[string]string `json:"steps"`
}

// CancelFailedAccountPlan explicitly abandons a failed plan without claiming
// its effects were undone. Running, indeterminate and manual-recovery
// operations cannot be abandoned. The original journal is archived verbatim
// and the cancellation record is stored beside the archive so a corrected
// plan cannot overwrite the operator's evidence.
func CancelFailedAccountPlan(cfg Config, fingerprint, revision, note string) (CancelResult, error) {
	note = strings.TrimSpace(note)
	if note == "" || utf8.RuneCountInString(note) > 1000 {
		return CancelResult{}, syncErr("Cancellation requires a nonempty operator note of at most 1000 characters")
	}
	if !sha256Hex64.MatchString(fingerprint) {
		return CancelResult{}, syncErr("Cancellation requires the exact 64-character account journal fingerprint")
	}
	if !sha256Hex64.MatchString(revision) {
		return CancelResult{}, syncErr("Cancellation requires the exact 64-character journal revision")
	}
	path := cfg.AccountJournalPath.String()
	previous, err := opjournal.LoadJSON(path)
	if err != nil {
		return CancelResult{}, journalAsSyncError(err)
	}
	if previous == nil {
		return CancelResult{}, syncErr("No account journal exists to cancel")
	}
	view, err := viewJournal(previous)
	if err != nil {
		return CancelResult{}, err
	}
	if view.SchemaVersion != 1 || view.Workflow != accountWorkflow {
		return CancelResult{}, syncErr("Refusing to cancel a journal for a different workflow or schema")
	}
	if view.Fingerprint != fingerprint {
		return CancelResult{}, syncErr("Account journal fingerprint changed; inspect the active journal before cancellation")
	}
	cancelledRevision, err := journalRevision(previous)
	if err != nil {
		return CancelResult{}, err
	}
	if revision != cancelledRevision {
		return CancelResult{}, syncErr("Account journal state changed after it was inspected; " +
			"rerun account-journal and review the current steps before cancelling")
	}
	statuses := make([]string, 0, len(view.Steps))
	for _, step := range view.Steps {
		statuses = append(statuses, step.Status)
	}
	if !identityrule.Cancellable(view.Status, statuses) {
		return CancelResult{}, syncErr("Only a failed account journal whose steps all completed or definitely failed may be cancelled; " +
			"running or uncertain work needs manual recovery")
	}

	disposition := "stopped-after-attempted-changes"
	warning := "Previously attempted Authentik mutations were not rolled back; inspect current identities before applying a corrected plan."
	if len(view.Steps) == 0 {
		disposition = "cancelled-before-changes"
		warning = "No account mutation steps were recorded. Inspect current identities before applying a corrected plan."
	}
	historyDir := filepath.Join(filepath.Dir(path), "account-plan-history")
	cancelledAt := now().Unix()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return CancelResult{}, err
	}
	archived := filepath.Join(historyDir, fmt.Sprintf("%d-%s-%s.json", cancelledAt, fingerprint[:12], hex.EncodeToString(suffix)))
	cancellation := strings.TrimSuffix(archived, ".json") + "-cancellation.json"
	archiveErr := func() error {
		if err := os.Mkdir(historyDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := os.Lstat(historyDir)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return syncErr("Account journal history must be a private real directory")
		}
		if err := opjournal.AtomicWriteJSON(archived, previous, 0o600); err != nil {
			return err
		}
		record := cancellationRecord{SchemaVersion: 1, Disposition: disposition, Workflow: accountWorkflow, JournalPath: path,
			Fingerprint: fingerprint, JournalRevision: cancelledRevision, CancelledAt: cancelledAt, Note: note,
			ArchivedJournal: archived, Steps: stepStatuses(view.Steps)}
		if err := opjournal.AtomicWriteJSON(cancellation, record, 0o600); err != nil {
			return err
		}
		changed := map[string]any{}
		for key, value := range previous {
			changed[key] = value
		}
		changed["status"], changed["cancelledAt"], changed["cancelNote"] = "cancelled", cancelledAt, note
		changed["cancelledArchive"], changed["cancellationRecord"] = archived, cancellation
		changed["cancellationDisposition"] = disposition
		return (&opjournal.OperationJournal{Path: path, Value: changed}).Save()
	}()
	if archiveErr != nil {
		if IsSyncError(archiveErr) {
			return CancelResult{}, archiveErr
		}
		return CancelResult{}, syncErrFrom(archiveErr, "Could not archive and cancel the failed account journal: %s", archiveErr)
	}
	return CancelResult{Cancelled: true, Disposition: disposition, ArchivedJournal: archived, CancellationRecord: cancellation, Warning: warning}, nil
}

// ApplyResult is the outcome of an applied account plan.
type ApplyResult struct {
	Created          []string `json:"created"`
	Updated          []string `json:"updated"`
	PasswordsChanged []string `json:"passwordsChanged"`
	Deactivated      []string `json:"deactivated"`
	Administrators   []string `json:"administrators"`
	Managed          []string `json:"managed"`
	Journal          string   `json:"journal"`
	Note             string   `json:"note"`
}

// ApplyAccountPlan creates and updates Authentik accounts from a transient
// plan, journaling every step so a retry resumes safely.
func ApplyAccountPlan(a Authentik, cfg Config, plan AccountPlan, confirmPasswordReapply bool) (ApplyResult, error) {
	path := cfg.AccountJournalPath.String()
	existing, err := opjournal.LoadJSON(path)
	if err != nil {
		return ApplyResult{}, journalAsSyncError(err)
	}
	if existing != nil {
		view, viewErr := viewJournal(existing)
		resuming := viewErr != nil || (view.Status != "complete" && view.Status != "cancelled")
		var passwordAccounts []string
		for _, account := range plan.Accounts {
			if account.Password != nil {
				passwordAccounts = append(passwordAccounts, account.Username.String())
			}
		}
		if resuming && len(passwordAccounts) > 0 && !confirmPasswordReapply {
			return ApplyResult{}, syncErr("The incomplete account operation includes password changes for %s; "+
				"repeat with --confirm-password-reapply after confirming the intended passwords",
				strings.Join(sortedNames(passwordAccounts), ", "))
		}
	}
	journal, err := opjournal.Open(path, accountWorkflow, plan.Fingerprint(),
		map[string]any{"usernames": plan.usernames(), "deactivateMissing": plan.DeactivateMissing})
	if err != nil {
		return ApplyResult{}, journalAsSyncError(err)
	}
	result, err := runAccountPlan(a, cfg, journal, plan)
	if err != nil {
		var journalErr *opjournal.JournalError
		if errors.As(err, &journalErr) {
			return ApplyResult{}, syncErr("%s", journalErr.Msg)
		}
		if journal.Value["status"] != "manual-recovery-required" {
			if failErr := journal.Fail(err.Error(), IsAmbiguous(err)); failErr != nil {
				return ApplyResult{}, journalAsSyncError(failErr)
			}
		}
		return ApplyResult{}, err
	}
	return result, nil
}

// accountState is one reading of the accounts and groups in Authentik.
type accountState struct {
	byName         map[string]UserRecord
	order          []string
	groupByName    map[GroupName]GroupRecord
	nameByPK       map[string]GroupName
	administrators []string
}

func readAccountState(a Authentik) (*accountState, error) {
	groups, err := a.Groups()
	if err != nil {
		return nil, err
	}
	users, err := a.Users()
	if err != nil {
		return nil, err
	}
	state := &accountState{byName: map[string]UserRecord{}, groupByName: map[GroupName]GroupRecord{}, nameByPK: groupNames(groups)}
	for _, group := range groups {
		if group.Rejected == "" {
			state.groupByName[group.Name] = group
		}
	}
	for _, user := range users {
		if _, dup := state.byName[user.Username]; !dup {
			state.order = append(state.order, user.Username)
		}
		state.byName[user.Username] = user
	}
	administrators, err := EnabledAdministratorNames(users, groups)
	if err != nil {
		return nil, err
	}
	state.administrators = sortedUsernames(administrators)
	return state, nil
}

func (s *accountState) roles(user UserRecord) GroupSet {
	out := GroupSet{}
	for name := range lookupGroups(user, s.nameByPK) {
		if isRole(name) {
			out[name] = struct{}{}
		}
	}
	return out
}

func (s *accountState) nonRolePKs(user UserRecord) map[string]PK {
	kept := map[string]PK{}
	for _, pk := range user.GroupPKs {
		if name, known := s.nameByPK[pk.String()]; !known || !isRole(name) {
			kept[pk.String()] = pk
		}
	}
	return kept
}

func sortedPKList(set map[string]PK) []PK {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]PK, len(keys))
	for i, key := range keys {
		out[i] = set[key]
	}
	return out
}

func hasManagedMark(user UserRecord) bool {
	return canonicalJSON(user.Attributes[managedAttribute]) == "true"
}

func (s *accountState) requireCompleted(username string, roles GroupSet, active bool, profile map[string]string, attributes Attributes) error {
	current, ok := s.byName[username]
	drift := !ok || current.Active != active || !hasManagedMark(current) || !maps.Equal(s.roles(current), roles)
	if !drift {
		drift = (profile["name"] != "" && current.Name != profile["name"]) ||
			(profile["email"] != "" && current.Email != profile["email"]) || !current.Attributes.Includes(attributes)
	}
	if drift {
		return syncErr("Completed account step has live structural drift for %s; "+
			"reconcile Authentik state or explicitly cancel the failed plan before retrying", username)
	}
	return nil
}

func sortedUsernames(set map[Username]struct{}) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name.String())
	}
	sort.Strings(out)
	return out
}

func runAccountPlan(a Authentik, cfg Config, journal *opjournal.OperationJournal, plan AccountPlan) (ApplyResult, error) {
	if err := runStep(journal, "reserved-groups", map[string]any{"ensured": true}, func() error {
		_, err := ensureGroups(a)
		return err
	}); err != nil {
		return ApplyResult{}, err
	}
	state, err := readAccountState(a)
	if err != nil {
		return ApplyResult{}, err
	}
	var missing []string
	for _, role := range Roles() {
		if _, ok := state.groupByName[role]; !ok {
			missing = append(missing, role.String())
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return ApplyResult{}, syncErr("Reserved groups are missing after bootstrap: %s", strings.Join(missing, ", "))
	}
	desiredNames := map[string]struct{}{}
	for _, account := range plan.Accounts {
		desiredNames[account.Username.String()] = struct{}{}
	}

	// A completed journal step records a past observation, not current authority.
	for _, account := range plan.Accounts {
		if !journal.StepComplete("account:" + account.Username.String()) {
			continue
		}
		attributes := account.Attributes.Clone()
		attributes[managedAttribute] = json.RawMessage("true")
		if err := state.requireCompleted(account.Username.String(), account.Roles, account.Active,
			map[string]string{"name": account.Name, "email": account.Email}, attributes); err != nil {
			return ApplyResult{}, err
		}
	}
	if plan.DeactivateMissing {
		steps, _ := journal.Value["steps"].(map[string]any)
		names := make([]string, 0, len(steps))
		for name := range steps {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, step := range names {
			if kind, username, _ := strings.Cut(step, ":"); kind == "deactivate" && journal.StepComplete(step) {
				if err := state.requireCompleted(username, GroupSet{RoleDisabled(): {}}, false, nil, nil); err != nil {
					return ApplyResult{}, err
				}
			}
		}
	}

	currentAdministrators := map[Username]struct{}{}
	for _, name := range state.administrators {
		currentAdministrators[Username{s: name}] = struct{}{}
	}
	resulting := map[Username]struct{}{}
	for name := range currentAdministrators {
		resulting[name] = struct{}{}
	}
	for _, account := range plan.Accounts {
		if account.Active && account.Roles.Has(RoleAdmin()) {
			resulting[account.Username] = struct{}{}
		} else {
			delete(resulting, account.Username)
		}
	}
	if plan.DeactivateMissing {
		for _, username := range state.order {
			if _, desired := desiredNames[username]; desired || identityrule.Reserved(username) {
				continue
			}
			if hasManagedMark(state.byName[username]) {
				delete(resulting, Username{s: username})
			}
		}
	}
	if len(resulting) == 0 {
		return ApplyResult{}, syncErr("Account plan would leave no enabled members of %s; add or retain at least one administrator", RoleAdmin())
	}

	priority := func(account Account) int {
		if account.Active && account.Roles.Has(RoleAdmin()) {
			return 0
		}
		if _, ok := currentAdministrators[account.Username]; ok {
			return 2
		}
		return 1
	}
	order := make([]int, len(plan.Accounts))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return priority(plan.Accounts[order[i]]) < priority(plan.Accounts[order[j]]) })

	var created, updated, passwordChanged, deactivated []string
	for _, index := range order {
		account := plan.Accounts[index]
		username := account.Username.String()
		coreStep := "account:" + username
		if journal.StepComplete(coreStep) {
			if prior, _ := asMap(journal.Result(coreStep))["action"].(string); prior == "created" {
				created = append(created, username)
			} else {
				updated = append(updated, username)
			}
			if _, exists := state.byName[username]; !exists {
				return ApplyResult{}, syncErr("Completed journal step has no current Authentik user: %s", username)
			}
		} else {
			if err := runStepWithResult(journal, coreStep, func() (map[string]any, error) {
				action, err := writeAccount(a, account)
				if err != nil {
					return nil, err
				}
				if action == "created" {
					created = append(created, username)
				} else {
					updated = append(updated, username)
				}
				return map[string]any{"username": username, "action": action}, nil
			}); err != nil {
				return ApplyResult{}, err
			}
		}

		if account.Password != nil {
			passwordStep := "password:" + username
			if err := journal.StartStep(passwordStep); err != nil {
				return ApplyResult{}, err
			}
			if err := writePassword(a, account); err != nil {
				if recordErr := recordAccountStepFailure(journal, passwordStep, err); recordErr != nil {
					return ApplyResult{}, recordErr
				}
				return ApplyResult{}, err
			}
			if err := journal.CompleteStep(passwordStep, map[string]any{"username": username, "changed": true}); err != nil {
				return ApplyResult{}, err
			}
			passwordChanged = append(passwordChanged, username)
		}
	}

	if plan.DeactivateMissing {
		for _, username := range append([]string{}, state.order...) {
			current := state.byName[username]
			if _, desired := desiredNames[username]; desired || identityrule.Reserved(username) || !hasManagedMark(current) {
				continue
			}
			step := "deactivate:" + username
			if err := runStep(journal, step, map[string]any{"username": username, "deactivated": true}, func() error {
				return deactivateAccount(a, username)
			}); err != nil {
				return ApplyResult{}, err
			}
			deactivated = append(deactivated, username)
		}
	}

	final, err := readAccountState(a)
	if err != nil {
		return ApplyResult{}, err
	}
	observed := map[Username]struct{}{}
	for _, name := range final.administrators {
		observed[Username{s: name}] = struct{}{}
	}
	if len(observed) == 0 || !maps.Equal(observed, resulting) {
		return ApplyResult{}, syncErr("Account plan administrator read-back does not match the intended enabled nas_admin members")
	}
	managed := make([]string, 0, len(desiredNames))
	for name := range desiredNames {
		managed = append(managed, name)
	}
	result := ApplyResult{Created: sortedNames(created), Updated: sortedNames(updated),
		PasswordsChanged: sortedNames(passwordChanged), Deactivated: sortedNames(deactivated),
		Administrators: sortedUsernames(observed), Managed: sortedNames(managed), Journal: cfg.AccountJournalPath.String(),
		Note: "Passwords were accepted only in the transient account plan and are not returned."}
	if err := journal.Complete(asMap(result)); err != nil {
		return ApplyResult{}, err
	}
	return result, nil
}

// accountRefusal explains a refused account request.
func accountRefusal(refusal identityplan.Refusal, username string) error {
	// Only two refusals get custom wording; the rest share refused()'s text,
	// and Approved never reaches here.
	//exhaustive:ignore
	switch refusal {
	case identityplan.NoOtherAdministrator:
		return syncErr("Refusing to demote or deactivate %s: no other enabled explicit %s administrator", username, RoleAdmin())
	case identityplan.Foreign:
		return syncErr("Refusing to deactivate %s: it is not managed by account setup", username)
	case identityplan.Approved, identityplan.Spent, identityplan.Reserved,
		identityplan.Invalid, identityplan.Role, identityplan.Exists,
		identityplan.NotDeletable, identityplan.Policy, identityplan.NotNeeded:
		// Every other verdict is rendered by refused below.
	}
	return refused(refusal, username)
}

// writeAccount creates or updates one planned account from a reading taken for
// this request: its groups, attributes and the administrators that remain are
// the ones in Authentik now.
func writeAccount(a Authentik, account Account) (action string, err error) {
	username := account.Username.String()
	fresh, err := readAccountState(a)
	if err != nil {
		return "", err
	}
	current, exists := fresh.byName[username]
	attributes := Attributes{}
	if exists {
		attributes = current.Attributes.Clone()
	}
	for key, value := range account.Attributes {
		attributes[key] = value
	}
	attributes[managedAttribute] = json.RawMessage("true")
	desiredPKs := map[string]PK{}
	if exists {
		// Application capability assignments are Authentik-owned and
		// outside the base roles, so account setup preserves them.
		desiredPKs = fresh.nonRolePKs(current)
	}
	for role := range account.Roles {
		pk := fresh.groupByName[role].PK
		desiredPKs[pk.String()] = pk
	}
	groupPKs := sortedPKList(desiredPKs)
	admin := account.Roles.Has(RoleAdmin())
	if !exists {
		ap, refusal := newRead().ApproveCreateUser(username, account.Active, admin, false)
		if refusal != identityplan.Approved {
			return "", accountRefusal(refusal, username)
		}
		if _, err := a.CreateUser(ap, NewUser{Username: username, Path: "users", Type: "internal", Name: account.Name,
			Email: account.Email, IsActive: account.Active, Groups: groupPKs, Attributes: attributes}); err != nil {
			return "", err
		}
		return "created", nil
	}
	pk, err := current.DetailPK()
	if err != nil {
		return "", err
	}
	ap, refusal := newRead().ApproveUpdateUser(username, strconv.FormatInt(pk, 10), account.Active, admin, fresh.administrators)
	if refusal != identityplan.Approved {
		return "", accountRefusal(refusal, username)
	}
	name, email, active := account.Name, account.Email, account.Active
	if err := a.UpdateUser(ap, UserPatch{Name: &name, Email: &email, IsActive: &active,
		Groups: &groupPKs, Attributes: &attributes}); err != nil {
		return "", err
	}
	return "updated", nil
}

// writePassword sets the password of a planned account that exists now.
func writePassword(a Authentik, account Account) error {
	username := account.Username.String()
	fresh, err := readAccountState(a)
	if err != nil {
		return err
	}
	current, exists := fresh.byName[username]
	if !exists {
		return syncErr("Authentik user %s is missing", username)
	}
	pk, err := current.DetailPK()
	if err != nil {
		return err
	}
	ap, refusal := newRead().ApprovePassword(username, strconv.FormatInt(pk, 10))
	if refusal != identityplan.Approved {
		return accountRefusal(refusal, username)
	}
	return a.SetPassword(ap, *account.Password)
}

// deactivateAccount disables an account that setup manages and the plan no
// longer lists, if another enabled administrator remains.
func deactivateAccount(a Authentik, username string) error {
	fresh, err := readAccountState(a)
	if err != nil {
		return err
	}
	current, exists := fresh.byName[username]
	if !exists {
		return syncErr("Authentik user %s is missing", username)
	}
	kept := fresh.nonRolePKs(current)
	disabled := fresh.groupByName[RoleDisabled()].PK
	kept[disabled.String()] = disabled
	pk, err := current.DetailPK()
	if err != nil {
		return err
	}
	ap, refusal := newRead().ApproveDeactivate(username, strconv.FormatInt(pk, 10), hasManagedMark(current), fresh.administrators)
	if refusal != identityplan.Approved {
		return accountRefusal(refusal, username)
	}
	inactive, groups := false, sortedPKList(kept)
	return a.UpdateUser(ap, UserPatch{IsActive: &inactive, Groups: &groups})
}

// runStepWithResult is runStep for steps whose result is known only after
// the action ran.
func runStepWithResult(journal *opjournal.OperationJournal, step string, action func() (map[string]any, error)) error {
	if err := journal.StartStep(step); err != nil {
		return err
	}
	result, err := action()
	if err != nil {
		if recordErr := recordAccountStepFailure(journal, step, err); recordErr != nil {
			return recordErr
		}
		return err
	}
	return journal.CompleteStep(step, result)
}

// PreviewResult is a password-free account diff.
type PreviewResult struct {
	SchemaVersion  int      `json:"schemaVersion"`
	Create         []string `json:"create"`
	Update         []string `json:"update"`
	PasswordChange []string `json:"passwordChange"`
	Deactivate     []string `json:"deactivate"`
	Applied        bool     `json:"applied"`
}

// PreviewAccountPlan shows the diff of plan against Authentik without applying it.
func PreviewAccountPlan(a Authentik, plan AccountPlan) (PreviewResult, error) {
	users, err := a.Users()
	if err != nil {
		return PreviewResult{}, err
	}
	return previewAccountUsers(users, plan), nil
}

func previewAccountUsers(users []UserRecord, plan AccountPlan) PreviewResult {
	existing := map[string]UserRecord{}
	for _, user := range users {
		existing[user.Username] = user
	}
	result := PreviewResult{SchemaVersion: 1, Create: []string{}, Update: []string{}, PasswordChange: []string{},
		Deactivate: []string{}}
	desired := map[string]struct{}{}
	for _, account := range plan.Accounts {
		name := account.Username.String()
		desired[name] = struct{}{}
		if _, ok := existing[name]; ok {
			result.Update = append(result.Update, name)
		} else {
			result.Create = append(result.Create, name)
		}
		if account.Password != nil {
			result.PasswordChange = append(result.PasswordChange, name)
		}
	}
	if plan.DeactivateMissing {
		for name, user := range existing {
			if _, ok := desired[name]; !ok && !identityrule.Reserved(name) && hasManagedMark(user) {
				result.Deactivate = append(result.Deactivate, name)
			}
		}
	}
	for _, list := range [][]string{result.Create, result.Update, result.PasswordChange, result.Deactivate} {
		sort.Strings(list)
	}
	return result
}

// ExportResult is a password-free setup object of one account.
type ExportResult struct {
	Username   string     `json:"username"`
	Name       string     `json:"name"`
	Email      string     `json:"email"`
	Active     bool       `json:"active"`
	Groups     []string   `json:"groups"`
	Attributes Attributes `json:"attributes"`
}

// ExportAccount exports one account with only its base roles.
func ExportAccount(a Authentik, username string) (ExportResult, error) {
	name, err := NewUsername(username)
	if err != nil {
		return ExportResult{}, err
	}
	users, err := a.Users()
	if err != nil {
		return ExportResult{}, err
	}
	groups, err := a.Groups()
	if err != nil {
		return ExportResult{}, err
	}
	byPK := groupNames(groups)
	for _, user := range users {
		if user.Username != name.String() {
			continue
		}
		roles := GroupSet{}
		for group := range lookupGroups(user, byPK) {
			if isRole(group) {
				roles[group] = struct{}{}
			}
		}
		attributes := user.Attributes.Clone()
		return ExportResult{Username: name.String(), Name: orText(user.Name, name.String()),
			Email: orText(user.Email, name.String()+"@invalid.local"), Active: user.Active,
			Groups: roles.Strings(), Attributes: attributes}, nil
	}
	return ExportResult{}, syncErr("Authentik account does not exist: %s", name)
}
