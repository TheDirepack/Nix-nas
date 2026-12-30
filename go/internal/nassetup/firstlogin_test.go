package nassetup

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestFirstLoginPasswordIsRandomAndShownOnlyOnTheConsole(t *testing.T) {
	s, runner, root := newTestSetup(t)
	s.Cfg.ShadowPath = filepath.Join(root, "shadow")
	s.Cfg.FirstLoginIssue = filepath.Join(root, "issue.d/login.issue")
	s.Cfg.SetupCode, s.Cfg.SetupCodeIssue = filepath.Join(root, "run/web-code"), filepath.Join(root, "issue.d/code.issue")
	marker := filepath.Join(root, "setup", firstLoginMarker)
	shadow := func(entry string) {
		t.Helper()
		mustOK(t, os.WriteFile(s.Cfg.ShadowPath, []byte("root:!:1::::::\nakadmin2:!:0::::::\n"+entry+"\n"), 0o600))
	}
	shown := func() string {
		t.Helper()
		raw, err := os.ReadFile(s.Cfg.FirstLoginIssue)
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		mustOK(t, err)
		password := regexp.MustCompile(`(?m)^    ([a-z]{16})$`).FindStringSubmatch(string(raw))
		info, err := os.Stat(s.Cfg.FirstLoginIssue)
		if password == nil || strings.Contains(string(raw), `\`) || err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("console text %q, mode %v", raw, info.Mode())
		}
		return password[1]
	}
	prepare := func() string {
		t.Helper()
		runner.calls = nil
		code, stdout, stderr := runCLI(t, s, "", "prepare-first-login")
		password := shown()
		if code != 0 || password != "" && strings.Contains(stdout+stderr+strings.Join(runner.lines(), "\n"), password) {
			t.Fatalf("%d %q %q %v", code, stdout, stderr, runner.lines())
		}
		if set := runner.find("chpasswd"); (set != nil) != (password != "") || set != nil && set.input != "akadmin:"+password+"\n" {
			t.Fatalf("shown %q, commands %v", password, runner.lines())
		}
		return password
	}

	lookup := s.LookupUser
	s.LookupUser = func(name string) (UserInfo, error) { return UserInfo{}, user.UnknownUserError(name) }
	shadow("akadmin:!:20000::::::")
	first := prepare()
	if first == "" || runner.find("useradd") == nil || index(runner.lines(), "chage --lastday 0 akadmin") < index(runner.lines(), "chpasswd") {
		t.Fatalf("%q %v", first, runner.lines())
	}
	s.LookupUser = lookup

	shadow("akadmin:$y$hash:0::::::")
	if second := prepare(); second == "" || second == first || runner.find("useradd") != nil {
		t.Fatalf("an unused password must be replaced: %q %q", first, second)
	}
	for _, chosen := range []string{"akadmin:$y$hash:20001::::::", "akadmin:!$y$hash:20001::::::", "akadmin:!$y$hash:0::::::"} {
		shadow(chosen)
		if password := prepare(); password != "" {
			t.Fatalf("%s: the owner's choice was replaced", chosen)
		}
	}

	shadow("akadmin:!:20000::::::")
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if argv[0] == "chage" {
			return exit(1, "interrupted"), nil
		}
		return Completed{}, nil
	}
	if code, _, _ := runCLI(t, s, "", "prepare-first-login"); code == 0 || shown() != "" {
		t.Fatal("a password that need not be changed was shown")
	}
	runner.handler = nil
	shadow("akadmin:$y$hash:20001::::::")
	if password := prepare(); password == "" {
		t.Fatal("an interrupted preparation left an unknown password")
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker: %v", err)
	}
}

func TestSetupCodeStaysForThisStartAndIsShownOnTheConsole(t *testing.T) {
	s, runner, root := newTestSetup(t)
	s.Cfg.SetupCode, s.Cfg.SetupCodeIssue = filepath.Join(root, "run/web-code"), filepath.Join(root, "issue.d/code.issue")
	s.Cfg.PublicHost = "nas.local"
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		mustOK(t, err)
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", path, info.Mode(), err)
		}
		return string(raw)
	}
	mustOK(t, s.prepareSetupCode())
	code := read(s.Cfg.SetupCode)
	if !regexp.MustCompile(`^[a-z]{4}-[a-z]{4}-[a-z]{4}$`).MatchString(code) {
		t.Fatalf("code %q", code)
	}
	if text := read(s.Cfg.SetupCodeIssue); !strings.Contains(text, "https://nas.local/setup/") || !strings.Contains(text, "    "+code+"\n") {
		t.Fatalf("console text %q", text)
	}
	mustOK(t, s.prepareSetupCode())
	if again := read(s.Cfg.SetupCode); again != code {
		t.Fatalf("a restart of the unit changed the code: %q %q", code, again)
	}
	mustOK(t, os.Remove(s.Cfg.SetupCode))
	mustOK(t, s.prepareSetupCode())
	if next := read(s.Cfg.SetupCode); next == code {
		t.Fatal("the next start has the same code")
	}
	if strings.Contains(strings.Join(runner.lines(), "\n"), code) {
		t.Fatalf("the code reached argv: %v", runner.lines())
	}
}
