package nassetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func role(name string) Group {
	group, err := NewGroup(name)
	if err != nil {
		return Group{}
	}
	return group
}

// The identity roles come from the NAS policy environment.
var (
	roleAdmin    = role(nascommon.AdminGroup)
	roleUser     = role(nascommon.UserGroup)
	roleGuest    = role(nascommon.GuestGroup)
	roleDisabled = role(nascommon.DisabledGroup)
)

func hasGroup(groups []Group, want Group) bool {
	for _, group := range groups {
		if group == want {
			return true
		}
	}
	return false
}

// planAccount is one account of an identity plan. Password is a secret and
// never serializes; it reaches nas-identity-sync only through its stdin.
type planAccount struct {
	Username   Username
	Name       string
	Email      string
	Active     bool
	Groups     []Group
	Attributes map[string]json.RawMessage
	Password   *secret.Secret
}

type accountPlan struct {
	Accounts []*planAccount
}

// accountFields is the non-secret wire form of a planAccount.
type accountFields struct {
	Username   Username                   `json:"username"`
	Name       string                     `json:"name"`
	Email      string                     `json:"email"`
	Active     bool                       `json:"active"`
	Groups     []Group                    `json:"groups"`
	Attributes map[string]json.RawMessage `json:"attributes"`
}

func (a *planAccount) fields() accountFields {
	groups, attributes := a.Groups, a.Attributes
	if groups == nil {
		groups = []Group{}
	}
	if attributes == nil {
		attributes = map[string]json.RawMessage{}
	}
	return accountFields{a.Username, a.Name, a.Email, a.Active, groups, attributes}
}

func planFromConfig(account setupconfig.Account) (*planAccount, error) {
	username, err := NewUsername(account.Username)
	if err != nil {
		return nil, setupErrorf("Account username is unsafe: %v", err)
	}
	if !firstrunrule.AccountOK(account.Username) {
		return nil, setupErrorf("Account username %s is reserved for Authentik or the appliance", username)
	}
	item := &planAccount{Username: username, Name: account.Name, Email: account.Email, Active: account.Active,
		Attributes: map[string]json.RawMessage{}}
	for _, name := range account.Groups {
		group, err := NewGroup(name)
		if err != nil {
			return nil, setupErrorf("Account %s has an invalid group: %v", username, err)
		}
		item.Groups = append(item.Groups, group)
	}
	for key, value := range account.Attributes {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		item.Attributes[key] = encoded
	}
	return item, nil
}

// destroyPasswords wipes every secret of the plan.
func (p *accountPlan) destroyPasswords() {
	for _, account := range p.Accounts {
		if account.Password != nil {
			account.Password.Destroy()
			account.Password = nil
		}
	}
}

// identityPlan reads only the declared password files.
func identityPlan(config *setupconfig.Config) (*accountPlan, error) {
	plan := &accountPlan{}
	for _, account := range config.Accounts {
		item, err := planFromConfig(account)
		if err != nil {
			plan.destroyPasswords()
			return nil, err
		}
		if account.PasswordFile != nil && *account.PasswordFile != "" {
			password, err := setupconfig.ReadPasswordFile(*account.PasswordFile, account.Username)
			if err != nil {
				plan.destroyPasswords()
				return nil, err
			}
			item.Password = &password
		}
		plan.Accounts = append(plan.Accounts, item)
	}
	return plan, nil
}

// accountPayload renders the apply-accounts stdin document.
func accountPayload(plan *accountPlan) (secret.Payload, error) {
	builder := secret.NewBuilder()
	builder.Literal(`{"schemaVersion":1,"accounts":[`)
	for index, account := range plan.Accounts {
		if index > 0 {
			builder.Literal(",")
		}
		encoded, err := json.Marshal(account.fields())
		if err != nil {
			builder.Wipe()
			return secret.Payload{}, err
		}
		if account.Password == nil {
			builder.Literal(string(encoded))
			continue
		}
		builder.Literal(string(encoded[:len(encoded)-1]) + `,"password":`)
		if err := builder.JSONString(*account.Password); err != nil {
			builder.Wipe()
			return secret.Payload{}, setupErrorf("The password of %s is not usable: %v", account.Username, err)
		}
		builder.Literal("}")
	}
	builder.Literal("]}\n")
	return builder.Payload(), nil
}

// applyAccounts hands the plan to nas-identity-sync and returns its result object.
func (s *Setup) applyAccounts(payload secret.Payload) (json.RawMessage, error) {
	command, err := s.coordinatedChild([]string{"nas-identity-sync", "apply-accounts", "-"})
	if err != nil {
		payload.Destroy()
		return nil, err
	}
	result, err := s.runRoot(command, RunOpts{Input: &payload, OwnErrors: true})
	if err != nil {
		return nil, err
	}
	value, err := jsonObject(result.Stdout)
	if err != nil {
		return nil, setupErrorf("nas-identity-sync returned an invalid account result")
	}
	return value, nil
}

func (s *Setup) applyPlan(plan *accountPlan) (json.RawMessage, error) {
	payload, err := accountPayload(plan)
	if err != nil {
		return nil, err
	}
	return s.applyAccounts(payload)
}

// administrator is the first-start administrator account.
type administrator struct {
	Username Username
	Name     string
	Email    string
	Password secret.Secret
}

func newAdministrator(a setupconfig.Administrator) (administrator, error) {
	username, err := NewUsername(a.Username)
	if err != nil {
		return administrator{}, setupErrorf("Administrator username is unsafe: %v", err)
	}
	return administrator{username, a.Name, a.Email, a.Password}, nil
}

// plan also requires a Linux account name: the administrator is the one
// identity that id, useradd and chown receive by name.
func (a administrator) plan() (*planAccount, error) {
	if _, err := syspath.NewAccount(a.Username.String()); err != nil {
		return nil, setupErrorf("Administrator username is unsafe: %v", err)
	}
	if !firstrunrule.AdministratorOK(a.Username.String()) {
		return nil, setupErrorf("Administrator username is the reserved bootstrap identity")
	}
	return &planAccount{
		Username: a.Username, Name: a.Name, Email: a.Email, Active: true,
		Groups: []Group{roleAdmin}, Attributes: map[string]json.RawMessage{},
	}, nil
}

// requireUnusedAdministrator refuses a name that belongs to another account or
// group of the system. It runs before the journal opens: later the name is
// bound to the run and the disks may already be overwritten.
func (s *Setup) requireUnusedAdministrator(username Username) error {
	name := username.String()
	account, err := s.LookupUser(name)
	var unknown user.UnknownUserError
	switch {
	case err == nil && account.Home == filepath.Join(s.Cfg.LocalHomeRoot(), name):
		return nil
	case err == nil:
		return setupErrorf("%s is already an account of this system; choose another administrator name", name)
	case !errors.As(err, &unknown):
		return setupErrorf("Unable to look up the account %s: %v", name, err)
	}
	group, err := s.GroupExists(name)
	if err != nil {
		return setupErrorf("Unable to look up the group %s: %v", name, err)
	}
	if group {
		return setupErrorf("%s is already a group of this system; choose another administrator name", name)
	}
	return nil
}

func (s *Setup) createLocalAdministrator(a administrator) (*planAccount, error) {
	details, err := a.plan()
	if err != nil {
		return nil, err
	}
	username := details.Username.String()
	login, err := syspath.NewAccount(username)
	if err != nil {
		return nil, err
	}
	expectedHome := filepath.Join(s.Cfg.LocalHomeRoot(), username)
	existing, err := s.runRoot([]string{"id", "--user", username}, RunOpts{NoCheck: true})
	if err != nil {
		return nil, err
	}
	if existing.ReturnCode != 0 {
		command := []string{"useradd", "--home-dir", expectedHome, "--no-create-home", "--shell", "/run/current-system/sw/bin/bash"}
		// A home on the pool outlives the system disk; its owner keeps the files.
		if owner, ok := homeOwner(expectedHome); ok {
			command = append(command, "--uid", strconv.Itoa(owner))
		}
		if _, err := s.runRoot(append(command, username), RunOpts{}); err != nil {
			return nil, err
		}
	}
	account, err := s.LookupUser(username)
	if err != nil {
		return nil, setupErrorf("Unable to look up the administrator account %s: %v", username, err)
	}
	if account.Home != expectedHome {
		return nil, setupErrorf("Administrator home directory is not ZFS-backed: %s", account.Home)
	}
	if _, err := s.runRoot([]string{"install", "-d", "-m", "0711", "-o", "root", "-g", "root", s.Cfg.LocalHomeRoot()}, RunOpts{}); err != nil {
		return nil, err
	}
	if _, err := s.runRoot([]string{"install", "-d", "-m", "0700", "-o", strconv.Itoa(account.UID), "-g", strconv.Itoa(account.GID), account.Home}, RunOpts{}); err != nil {
		return nil, err
	}
	payload, err := secret.LoginLine(login, a.Password)
	if err != nil {
		return nil, setupErrorf("Administrator password is not usable: %v", err)
	}
	if _, err := s.runRoot([]string{"chpasswd"}, RunOpts{Input: &payload}); err != nil {
		return nil, err
	}
	if _, err := s.runRoot([]string{"usermod", "--append", "--groups", firstrunrule.AdministratorLinuxGroups, username}, RunOpts{}); err != nil {
		return nil, err
	}
	return details, nil
}

// homeOwner is the user that owns an existing home directory. System accounts
// own none.
func homeOwner(home string) (int, bool) {
	info, err := os.Lstat(home)
	if err != nil || !info.IsDir() {
		return 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid < 1000 {
		return 0, false
	}
	return int(stat.Uid), true
}

// restoreLocalAdministrator creates the Linux account of the administrator
// again when the system disk that held it was replaced.
func (s *Setup) restoreLocalAdministrator(item *planAccount) error {
	username := item.Username.String()
	if username != s.localAdministratorUsername() || !item.Active || !hasGroup(item.Groups, roleAdmin) {
		return nil
	}
	existing, err := s.runRoot([]string{"id", "--user", username}, RunOpts{NoCheck: true})
	if err != nil || existing.ReturnCode == 0 {
		return err
	}
	if item.Password == nil {
		return setupErrorf("%s has no login on this system. Add --set-password to create it again", username)
	}
	_, err = s.createLocalAdministrator(administrator{item.Username, item.Name, item.Email, *item.Password})
	return err
}

// configuredAdministrator is the unique active administrator account that
// carries a password.
func configuredAdministrator(plan *accountPlan) *administrator {
	var found []*planAccount
	for _, account := range plan.Accounts {
		if account.Active && account.Password != nil && hasGroup(account.Groups, roleAdmin) {
			found = append(found, account)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return &administrator{found[0].Username, found[0].Name, found[0].Email, *found[0].Password}
}

// includeLocalAdministrator replaces the matching planned account or appends it.
func includeLocalAdministrator(plan *accountPlan, local *planAccount, password secret.Secret) {
	entry := *local
	entry.Password = &password
	for index, account := range plan.Accounts {
		if account.Username == local.Username {
			plan.Accounts[index] = &entry
			return
		}
	}
	plan.Accounts = append(plan.Accounts, &entry)
}

func retirementUnit(unit, protectHome string, extra ...string) []string {
	command := []string{
		"systemd-run", "--wait", "--pipe", "--collect", "--quiet", "--unit", unit,
		"--property=Type=oneshot",
		"--property=User=root",
		"--property=Group=root",
		"--property=UMask=0077",
		"--property=NoNewPrivileges=yes",
		"--property=PrivateTmp=yes",
		"--property=ProtectSystem=yes",
		"--property=ProtectHome=" + protectHome,
	}
	return append(command, extra...)
}

type adminState struct {
	Username Username `json:"username"`
}

// finalizeLocalAdministrator persists the permanent administrator identity
// and removes the disposable bootstrap Linux account and home.
func (s *Setup) finalizeLocalAdministrator(username Username) (adminState, error) {
	name := username.String()
	owner := name + ":users"
	if err := s.FS.Chown(filepath.Dir(s.Cfg.KeepassDatabase), name, "users"); err != nil {
		return adminState{}, err
	}
	if _, err := os.Lstat(s.Cfg.KeepassDatabase); err == nil {
		if err := s.FS.Chown(s.Cfg.KeepassDatabase, name, "users"); err != nil {
			return adminState{}, err
		}
	}
	state := adminState{username}
	if err := opjournal.AtomicWriteJSON(s.Cfg.AdminStatePath, state, 0o600); err != nil {
		return adminState{}, err
	}
	if _, err := s.runRoot([]string{"chown", owner, s.Cfg.AdminStatePath}, RunOpts{}); err != nil {
		return adminState{}, err
	}
	existing, err := s.runRoot([]string{"id", "--user", BootstrapAdminUser}, RunOpts{NoCheck: true})
	if err != nil {
		return adminState{}, err
	}
	if existing.ReturnCode == 0 {
		// The owner may still be logged in on the console with this account.
		command := append(retirementUnit("nas-bootstrap-account-retirement.service", "read-only"), "--", "userdel", "--force", BootstrapAdminUser)
		if _, err := s.runRoot(command, RunOpts{}); err != nil {
			return adminState{}, err
		}
	}
	command := retirementUnit("nas-bootstrap-home-retirement.service", "no", "--property=ReadWritePaths=/home")
	command = append(command, "--", "rm", "--recursive", "--force", "--one-file-system", "--", "/home/"+BootstrapAdminUser, s.Cfg.FirstLoginIssue)
	if _, err := s.runRoot(command, RunOpts{}); err != nil {
		return adminState{}, err
	}
	return state, nil
}

// localAdministratorReady reports whether the permanent administrator
// exists with its ZFS-backed home.
// The persisted administrator state is written only by the later
// bootstrap-linux-retirement phase, so it cannot be part of this check.
func (s *Setup) localAdministratorReady(username Username) bool {
	account, err := s.LookupUser(username.String())
	if err != nil || account.Home != filepath.Join(s.Cfg.LocalHomeRoot(), username.String()) {
		return false
	}
	info, err := os.Stat(account.Home)
	return err == nil && info.IsDir()
}

// shareAccount is the part of an account that decides its personal share.
type shareAccount struct {
	Username Username
	Active   bool
	Groups   []Group
}

func shareAccountsOf(plan *accountPlan) []shareAccount {
	out := make([]shareAccount, 0, len(plan.Accounts))
	for _, account := range plan.Accounts {
		out = append(out, shareAccount{account.Username, account.Active, account.Groups})
	}
	return out
}

// personalSharePaths requires explicit activation; guest membership always
// excludes a personal share.
func (s *Setup) personalSharePaths(accounts []shareAccount) []string {
	var paths []string
	for _, account := range accounts {
		if account.Active && !hasGroup(account.Groups, roleGuest) {
			paths = append(paths, filepath.Join(s.Cfg.ShareRoot, "users", account.Username.String()))
		}
	}
	return paths
}

// provisionShareDirectories prepares backing directories independently of
// Authentik application assignments.
func (s *Setup) provisionShareDirectories(accounts []shareAccount) ([]string, error) {
	install := func(path string) error { return s.FS.MkdirOwned(path, "copyparty", "copyparty", 0o2770) }
	if err := install(s.Cfg.ShareRoot); err != nil {
		return nil, err
	}
	if err := install(filepath.Join(s.Cfg.ShareRoot, "users")); err != nil {
		return nil, err
	}
	created := []string{}
	for _, path := range s.personalSharePaths(accounts) {
		if err := install(path); err != nil {
			return nil, err
		}
		created = append(created, path)
	}
	return created, nil
}

// shareDirectoriesReady rejects missing paths and symlinks.
func (s *Setup) shareDirectoriesReady(accounts []shareAccount) bool {
	for _, path := range s.personalSharePaths(accounts) {
		if s.Euid() == 0 {
			info, err := os.Lstat(path)
			if err != nil || !info.IsDir() {
				return false
			}
			continue
		}
		result, err := s.runRootNoninteractive([]string{"stat", "-c", "%F", path}, RunOpts{NoCheck: true})
		if err != nil || result.ReturnCode != 0 || strings.TrimSpace(result.Stdout) != "directory" {
			return false
		}
	}
	return true
}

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

func (s *Setup) oneAccount(args AccountApplyArgs) (accountApplyResult, error) {
	username, err := NewUsername(args.Username)
	if err != nil {
		return accountApplyResult{}, setupErrorf("Account username is unsafe: %v", err)
	}
	if !firstrunrule.AccountOK(username.String()) {
		return accountApplyResult{}, setupErrorf("%s is Authentik's bootstrap account or reserved for the appliance and is not managed by nas-setup", username)
	}
	explicit := make([]Group, 0, len(args.Groups))
	for _, name := range args.Groups {
		group, err := NewGroup(name)
		if err != nil {
			return accountApplyResult{}, setupErrorf("--group %q: %v", name, err)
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
	if current == nil && args.Active != nil && !*args.Active {
		return accountApplyResult{}, setupErrorf("%s has no account to disable", username)
	}
	var groups []Group
	switch {
	case len(explicit) > 0:
		groups = explicit
	case current != nil:
		groups = append(groups, current.Groups...)
	default:
		groups = []Group{roleUser}
	}
	if args.Active != nil && !*args.Active {
		if len(explicit) > 0 || args.Administrator {
			return accountApplyResult{}, setupErrorf("Do not combine --disabled with --group or --administrator")
		}
		groups = []Group{roleDisabled}
	} else if args.Administrator && !hasGroup(groups, roleAdmin) {
		groups = append(groups, roleAdmin)
	}
	if args.Active != nil && *args.Active {
		// Disabling removed the roles, so the earlier role is not known here.
		groups = slices.DeleteFunc(groups, func(group Group) bool { return group == roleDisabled })
		if len(groups) == 0 {
			return accountApplyResult{}, setupErrorf("%s was disabled, which removed its roles. Combine --enabled with --group or --administrator", username)
		}
	}
	name, email, active := username.String(), username.String()+"@invalid.local", true
	attributes := map[string]any{}
	if current != nil {
		name, email, active = current.Name, current.Email, current.Active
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
	if args.Active != nil {
		active = *args.Active
	}
	rawGroups := make([]any, len(groups))
	for i, group := range groups {
		rawGroups[i] = group.String()
	}
	normalized, err := setupconfig.NormalizeAccount(map[string]any{
		"username": username.String(), "name": name, "email": email, "active": active,
		"groups": rawGroups, "attributes": attributes,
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
