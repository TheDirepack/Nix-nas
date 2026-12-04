package identity

import (
	"encoding/json"
	"sort"
	"strings"
)

// accountEntry is the wire form of one account of a plan. Every field but
// the password is required.
type accountEntry struct {
	Username   *string     `json:"username"`
	Name       *string     `json:"name"`
	Email      *string     `json:"email"`
	Active     *bool       `json:"active"`
	Groups     *[]string   `json:"groups"`
	Attributes *Attributes `json:"attributes"`
	Password   *string     `json:"password"`
}

type planFile struct {
	SchemaVersion                    *int            `json:"schemaVersion"`
	Accounts                         *[]accountEntry `json:"accounts"`
	DeactivateMissingManagedAccounts *bool           `json:"deactivateMissingManagedAccounts"`
}

// Account is one validated account of a plan.
type Account struct {
	Username   Username
	Name       string
	Email      string
	Active     bool
	Roles      GroupSet
	Attributes Attributes
	Password   *Password
}

// AccountPlan is a validated, duplicate-free account plan.
type AccountPlan struct {
	Accounts          []Account
	DeactivateMissing bool
}

// NewAccount validates the index-th entry of a plan.
func newAccount(entry accountEntry, index int) (Account, error) {
	if entry.Username == nil || entry.Name == nil || entry.Email == nil || entry.Active == nil ||
		entry.Groups == nil || entry.Attributes == nil {
		return Account{}, syncErr("accounts[%d] must define username, name, email, active, groups and attributes", index)
	}
	username, err := NewUsername(*entry.Username)
	if err != nil {
		return Account{}, err
	}
	if username.IsBootstrap() {
		return Account{}, syncErr("akadmin is the Authentik bootstrap account and cannot be managed by account plans")
	}
	name, email := strings.TrimSpace(*entry.Name), strings.TrimSpace(*entry.Email)
	if name == "" {
		return Account{}, syncErr("accounts[%d].name must be a non-empty string", index)
	}
	if email == "" {
		return Account{}, syncErr("accounts[%d].email must be a non-empty string", index)
	}
	roles := GroupSet{}
	var extra []string
	for _, raw := range *entry.Groups {
		group := strings.TrimSpace(raw)
		if group == "" {
			continue
		}
		role, err := ParseRole(group)
		if err != nil {
			extra = append(extra, group)
			continue
		}
		roles[role] = struct{}{}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return Account{}, syncErr("accounts[%d] contains non-role group(s): %s; "+
			"application capability assignments are Authentik-owned", index, strings.Join(extra, ", "))
	}
	if *entry.Active {
		delete(roles, RoleDisabled())
		if !roles.Has(RoleAdmin()) && !roles.Has(RoleGuest()) {
			roles[RoleUser()] = struct{}{}
		}
	} else {
		if roles.Has(RoleAdmin()) {
			return Account{}, syncErr("accounts[%d] cannot disable an account while granting %s", index, RoleAdmin())
		}
		roles = GroupSet{RoleDisabled(): {}}
	}
	account := Account{Username: username, Name: name, Email: email, Active: *entry.Active, Roles: roles,
		Attributes: entry.Attributes.Clone()}
	if entry.Password != nil {
		password, err := NewPassword(*entry.Password)
		if err != nil {
			return Account{}, syncErr("accounts[%d].password must contain exactly one non-empty line", index)
		}
		account.Password = &password
	}
	return account, nil
}

// ParseAccountPlan decodes and validates a plan: unknown fields, missing
// fields, wrong types, unsupported schema versions and duplicate usernames
// are all rejected.
func ParseAccountPlan(data []byte) (AccountPlan, error) {
	var file planFile
	if err := decodeStrict(data, &file); err != nil {
		return AccountPlan{}, syncErrFrom(err, "Invalid account plan: %s", err)
	}
	if file.SchemaVersion == nil || file.Accounts == nil || file.DeactivateMissingManagedAccounts == nil {
		return AccountPlan{}, syncErr("Account plan must define schemaVersion, accounts and deactivateMissingManagedAccounts")
	}
	if *file.SchemaVersion != 1 {
		return AccountPlan{}, syncErr("Unsupported account-plan schemaVersion")
	}
	plan := AccountPlan{Accounts: make([]Account, 0, len(*file.Accounts)), DeactivateMissing: *file.DeactivateMissingManagedAccounts}
	seen := map[Username]struct{}{}
	var duplicates []string
	for index, entry := range *file.Accounts {
		account, err := newAccount(entry, index)
		if err != nil {
			return AccountPlan{}, err
		}
		if _, dup := seen[account.Username]; dup {
			duplicates = append(duplicates, account.Username.String())
		}
		seen[account.Username] = struct{}{}
		plan.Accounts = append(plan.Accounts, account)
	}
	if len(duplicates) > 0 {
		sort.Strings(duplicates)
		return AccountPlan{}, syncErr("Duplicate account-plan usernames: %s", strings.Join(duplicates, ", "))
	}
	return plan, nil
}

type fingerprintAccount struct {
	Username    string     `json:"username"`
	Name        string     `json:"name"`
	Email       string     `json:"email"`
	Active      bool       `json:"active"`
	Groups      []string   `json:"groups"`
	Attributes  Attributes `json:"attributes"`
	HasPassword bool       `json:"hasPassword"`
}

// Fingerprint identifies the plan without its passwords.
func (p AccountPlan) Fingerprint() string {
	view := struct {
		Accounts          []fingerprintAccount `json:"accounts"`
		DeactivateMissing bool                 `json:"deactivateMissing"`
	}{Accounts: []fingerprintAccount{}, DeactivateMissing: p.DeactivateMissing}
	for _, account := range p.Accounts {
		view.Accounts = append(view.Accounts, fingerprintAccount{
			Username: account.Username.String(), Name: account.Name, Email: account.Email, Active: account.Active,
			Groups: account.Roles.Strings(), Attributes: account.Attributes, HasPassword: account.Password != nil,
		})
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		return ""
	}
	return sha256Hex(encoded)
}

func (p AccountPlan) usernames() []string {
	names := make([]string, len(p.Accounts))
	for i, account := range p.Accounts {
		names[i] = account.Username.String()
	}
	sort.Strings(names)
	return names
}
