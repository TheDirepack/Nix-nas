package nassetup

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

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
