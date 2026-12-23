package identity

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

const maxAccountPlanBytes = 8 << 20

// ensureGroups is replaceable so account tests need not model group creation.
var ensureGroups = EnsureGroups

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

// ApplyResult is the outcome of an applied account plan.
type ApplyResult struct {
	Created          []string `json:"created"`
	Updated          []string `json:"updated"`
	PasswordsChanged []string `json:"passwordsChanged"`
	Deactivated      []string `json:"deactivated"`
	Administrators   []string `json:"administrators"`
	Managed          []string `json:"managed"`
	Note             string   `json:"note"`
}

// ApplyAccountPlan creates and updates Authentik accounts from a transient
// plan. It checks the plan before the first write, and each step reads the live
// accounts before it writes, so a plan that stopped halfway is simply applied
// again.
func ApplyAccountPlan(a Authentik, plan AccountPlan) (ApplyResult, error) {
	var result ApplyResult
	err := applyAccountPlan(a, plan, &result)
	if err == nil {
		return result, nil
	}
	if changed := slices.Concat(result.Created, result.Updated, result.Deactivated); len(changed) > 0 {
		return ApplyResult{}, syncErrFrom(err, "%s. Already changed: %s. Repeat the command to finish the rest",
			err, strings.Join(sortedNames(changed), ", "))
	}
	return ApplyResult{}, err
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

func sortedUsernames(set map[Username]struct{}) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name.String())
	}
	sort.Strings(out)
	return out
}

func applyAccountPlan(a Authentik, plan AccountPlan, result *ApplyResult) error {
	if _, err := ensureGroups(a); err != nil {
		return err
	}
	state, err := readAccountState(a)
	if err != nil {
		return err
	}
	var missing []string
	for _, role := range Roles() {
		if _, ok := state.groupByName[role]; !ok {
			missing = append(missing, role.String())
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return syncErr("Reserved groups are missing after bootstrap: %s", strings.Join(missing, ", "))
	}
	desiredNames := map[string]struct{}{}
	for _, account := range plan.Accounts {
		desiredNames[account.Username.String()] = struct{}{}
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
		return syncErr("Account plan would leave no enabled members of %s; add or retain at least one administrator", RoleAdmin())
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

	for _, index := range order {
		account := plan.Accounts[index]
		username := account.Username.String()
		action, err := writeAccount(a, account)
		if err != nil {
			return err
		}
		if action == "created" {
			result.Created = append(result.Created, username)
		} else {
			result.Updated = append(result.Updated, username)
		}
		if account.Password != nil {
			if err := writePassword(a, account); err != nil {
				return err
			}
			result.PasswordsChanged = append(result.PasswordsChanged, username)
		}
	}

	if plan.DeactivateMissing {
		for _, username := range state.order {
			if _, desired := desiredNames[username]; desired || identityrule.Reserved(username) || !hasManagedMark(state.byName[username]) {
				continue
			}
			if err := deactivateAccount(a, username); err != nil {
				return err
			}
			result.Deactivated = append(result.Deactivated, username)
		}
	}

	final, err := readAccountState(a)
	if err != nil {
		return err
	}
	observed := map[Username]struct{}{}
	for _, name := range final.administrators {
		observed[Username{s: name}] = struct{}{}
	}
	// Someone else may change other administrators while the plan runs.
	matches := len(observed) > 0
	for _, account := range plan.Accounts {
		_, administers := observed[account.Username]
		matches = matches && administers == (account.Active && account.Roles.Has(RoleAdmin()))
	}
	for _, name := range result.Deactivated {
		_, administers := observed[Username{s: name}]
		matches = matches && !administers
	}
	if !matches {
		return syncErr("Account plan administrator read-back does not match the intended enabled nas_admin members")
	}
	managed := make([]string, 0, len(desiredNames))
	for name := range desiredNames {
		managed = append(managed, name)
	}
	*result = ApplyResult{Created: sortedNames(result.Created), Updated: sortedNames(result.Updated),
		PasswordsChanged: sortedNames(result.PasswordsChanged), Deactivated: sortedNames(result.Deactivated),
		Administrators: sortedUsernames(observed), Managed: sortedNames(managed),
		Note: "Passwords were accepted only in the transient account plan and are not returned."}
	return nil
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
	name, active := account.Name, account.Active
	patch := UserPatch{Name: &name, IsActive: &active, Groups: &groupPKs, Attributes: &attributes}
	if account.Email != "" {
		patch.Email = &account.Email
	}
	if err := a.UpdateUser(ap, patch); err != nil {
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

func sortedNames(names []string) []string {
	out := append([]string{}, names...)
	sort.Strings(out)
	return out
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
			Email: user.Email, Active: user.Active,
			Groups: roles.Strings(), Attributes: attributes}, nil
	}
	return ExportResult{}, syncErr("Authentik account does not exist: %s", name)
}
