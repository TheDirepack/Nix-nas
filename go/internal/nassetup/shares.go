package nassetup

import (
	"os"
	"path/filepath"
	"strings"
)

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
