package nassetup

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

// existingAccount returns the exported Authentik account, or nil when it
// does not exist.
func (s *Setup) existingAccount(username Username) (*exportedAccount, error) {
	completed, err := s.runRoot([]string{"nas-identity-sync", "export-account", username.String()}, RunOpts{NoCheck: true})
	if err != nil {
		return nil, err
	}
	if completed.ReturnCode == 0 {
		var account exportedAccount
		if err := decodeLenient([]byte(completed.Stdout), &account); err != nil {
			return nil, setupErrorf("nas-identity-sync returned an invalid exported account")
		}
		return &account, nil
	}
	if strings.Contains(completed.Stderr, "does not exist") {
		return nil, nil
	}
	detail := strings.TrimSpace(completed.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(completed.Stdout)
	}
	if detail == "" {
		detail = "exit status " + strconv.Itoa(completed.ReturnCode)
	}
	return nil, setupErrorf("Unable to inspect existing Authentik account %s: %s", username, detail)
}

// AccountApplyArgs are the options of `account apply`.
type AccountApplyArgs struct {
	Username      string
	Name          string
	Email         string
	Groups        []string
	Administrator bool
	// Active is nil unless --enabled or --disabled was given.
	Active        *bool
	SetPassword   bool
	PasswordStdin bool
}

type accountApplyResult struct {
	Account          json.RawMessage `json:"account"`
	ShareDirectories []string        `json:"shareDirectories"`
}

func rolesOf(groups []Group) identityrule.Roles {
	return identityrule.Roles{
		Admin: hasGroup(groups, roleAdmin), User: hasGroup(groups, roleUser),
		Guest: hasGroup(groups, roleGuest), Disabled: hasGroup(groups, roleDisabled),
	}
}

func groupsOf(roles identityrule.Roles) []any {
	var groups []any
	for _, role := range []struct {
		granted bool
		group   Group
	}{{roles.Admin, roleAdmin}, {roles.User, roleUser}, {roles.Guest, roleGuest}, {roles.Disabled, roleDisabled}} {
		if role.granted {
			groups = append(groups, role.group.String())
		}
	}
	return groups
}

func (s *Setup) oneAccount(args AccountApplyArgs) (accountApplyResult, error) {
	username, err := NewUsername(args.Username)
	if err != nil {
		return accountApplyResult{}, setupErrorf("Account username is unsafe: %v", err)
	}
	if !firststartrule.AccountOK(username.String()) {
		return accountApplyResult{}, setupErrorf("%s is Authentik's bootstrap account or reserved for the appliance and is not managed by nas-setup", username)
	}
	explicit := make([]Group, 0, len(args.Groups))
	for _, name := range args.Groups {
		group, err := NewGroup(name)
		if err != nil {
			return accountApplyResult{}, setupErrorf("--group %q: %v", name, err)
		}
		if !nascommon.ReservedGroups().Has(name) {
			return accountApplyResult{}, setupErrorf("--group %s is not an identity role; assign application.<service>.<capability> groups in Authentik after V2 reconciliation", name)
		}
		explicit = append(explicit, group)
	}
	release, err := s.maintainedSudoAuthorization()
	if err != nil {
		return accountApplyResult{}, err
	}
	defer release()
	current, err := s.existingAccount(username)
	if err != nil {
		return accountApplyResult{}, err
	}
	var known, wasActive bool
	var held identityrule.Roles
	if current != nil {
		known, wasActive = true, current.Active
		held = rolesOf(current.Groups)
	}
	roles, active, verdict := identityrule.Assign(known, wasActive, held, identityrule.RoleChange{
		Named: len(explicit) > 0, Roles: rolesOf(explicit), Administrator: args.Administrator,
		Enable: args.Active != nil && *args.Active, Disable: args.Active != nil && !*args.Active,
	})
	switch verdict {
	case identityrule.RolesAssigned:
		// The code after the switch applies the roles.
	case identityrule.RolesNoAccount:
		return accountApplyResult{}, setupErrorf("%s has no account to disable", username)
	case identityrule.RolesConflict:
		return accountApplyResult{}, setupErrorf("Do not combine --disabled with --group or --administrator")
	case identityrule.RolesMarker:
		return accountApplyResult{}, setupErrorf("%s is not a role; use --disabled", nascommon.DisabledGroup)
	case identityrule.RolesInactive:
		return accountApplyResult{}, setupErrorf("%s is disabled. Combine the change with --enabled", username)
	case identityrule.RolesUnknown:
		return accountApplyResult{}, setupErrorf("%s was disabled, which removed its roles. Combine --enabled with --group or --administrator", username)
	}
	name, email := username.String(), username.String()+"@invalid.local"
	attributes := map[string]any{}
	if current != nil {
		name, email = current.Name, current.Email
		for key, raw := range current.Attributes {
			value, err := nascommon.JSONLoads(string(raw))
			if err != nil {
				return accountApplyResult{}, setupErrorf("Existing account attribute %s is invalid", key)
			}
			attributes[key] = value
		}
	}
	if args.Name != "" {
		name = args.Name
	}
	if args.Email != "" {
		email = args.Email
	}
	normalized, err := setupconfig.NormalizeAccount(map[string]any{
		"username": username.String(), "name": name, "email": email, "active": active,
		"groups": groupsOf(roles), "attributes": attributes,
	}, 0)
	if err != nil {
		return accountApplyResult{}, err
	}
	item, err := planFromConfig(normalized)
	if err != nil {
		return accountApplyResult{}, err
	}
	plan := &accountPlan{Accounts: []*planAccount{item}}
	defer plan.destroyPasswords()
	switch {
	case args.PasswordStdin:
		password, err := setupconfig.ReadSecretStdin(s.Stdin, "Password for "+normalized.Username)
		if err != nil {
			return accountApplyResult{}, err
		}
		item.Password = &password
	case args.SetPassword:
		password, err := s.Prompt("Password for " + normalized.Username)
		if err != nil {
			return accountApplyResult{}, err
		}
		item.Password = &password
	}
	if err := s.restoreLocalAdministrator(item); err != nil {
		return accountApplyResult{}, err
	}
	result, err := s.applyPlan(plan)
	if err != nil {
		return accountApplyResult{}, err
	}
	shares, err := s.provisionShareDirectories(shareAccountsOf(plan))
	if err != nil {
		return accountApplyResult{}, err
	}
	if err := s.syncChangedAccount(); err != nil {
		return accountApplyResult{}, err
	}
	return accountApplyResult{Account: result, ShareDirectories: shares}, nil
}

// syncChangedAccount hands a change that Authentik already has to Syncthing.
func (s *Setup) syncChangedAccount() error {
	if !s.Cfg.SyncthingEnabled {
		return nil
	}
	if _, err := s.syncSyncthingChild(); err != nil {
		return setupErrorf("The account was changed in Authentik, but not yet in Syncthing: %v. nas-syncthing-sync.service repeats this", err)
	}
	return nil
}

func (s *Setup) syncSyncthingChild() (json.RawMessage, error) {
	command, err := s.coordinatedChild([]string{"nas-identity-sync", "sync-syncthing"})
	if err != nil {
		return nil, err
	}
	completed, err := s.runRoot(command, RunOpts{})
	if err != nil {
		return nil, err
	}
	value := json.RawMessage(bytes.TrimSpace([]byte(completed.Stdout)))
	if !json.Valid(value) {
		return nil, setupErrorf("nas-identity-sync returned invalid Syncthing JSON")
	}
	return value, nil
}

func (s *Setup) disableAccount(name string) (json.RawMessage, error) {
	username, err := NewUsername(name)
	if err != nil {
		return nil, setupErrorf("Account username is unsafe: %v", err)
	}
	release, err := s.maintainedSudoAuthorization()
	if err != nil {
		return nil, err
	}
	defer release()
	exported, err := s.runRoot([]string{"nas-identity-sync", "export-account", username.String()}, RunOpts{})
	if err != nil {
		return nil, err
	}
	var existing map[string]json.RawMessage
	if err := decodeLenient([]byte(exported.Stdout), &existing); err != nil || existing == nil {
		return nil, setupErrorf("nas-identity-sync returned an invalid exported account")
	}
	existing["active"] = json.RawMessage("false")
	groups, _ := json.Marshal([]Group{roleDisabled})
	existing["groups"] = groups
	encoded, err := json.Marshal(struct {
		SchemaVersion int                          `json:"schemaVersion"`
		Accounts      []map[string]json.RawMessage `json:"accounts"`
	}{1, []map[string]json.RawMessage{existing}})
	if err != nil {
		return nil, err
	}
	result, err := s.applyAccounts(secret.Lines(secret.FromBytes(encoded)))
	if err != nil {
		return nil, err
	}
	if err := s.syncChangedAccount(); err != nil {
		return nil, err
	}
	return result, nil
}
