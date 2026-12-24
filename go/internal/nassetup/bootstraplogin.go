package nassetup

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	// firstLoginLetters keep their place on the usual keyboard layouts and do
	// not look like a digit. agetty would interpret a backslash.
	firstLoginLetters = "bcdefghjknprstuvx"
	firstLoginLength  = 16
	// firstLoginMarker says that a password was set but maybe not yet expired.
	firstLoginMarker = "first-login-pending"
)

// firstLoginPassword is a random password of about 65 bits.
func firstLoginPassword() (secret.Secret, error) {
	password := make([]byte, 0, firstLoginLength)
	raw := make([]byte, 4*firstLoginLength)
	limit := byte(256 / len(firstLoginLetters) * len(firstLoginLetters))
	for len(password) < firstLoginLength {
		if _, err := rand.Read(raw); err != nil {
			return secret.Secret{}, err
		}
		for _, value := range raw {
			if value < limit && len(password) < firstLoginLength {
				password = append(password, firstLoginLetters[int(value)%len(firstLoginLetters)])
			}
		}
	}
	clear(raw)
	return secret.FromBytes(password), nil
}

// firstLoginOpen reports whether nobody chose a password for the account yet.
// A locked password keeps its hash behind the mark, so it is a choice too.
func firstLoginOpen(shadow, account string) (bool, error) {
	for line := range strings.SplitSeq(shadow, "\n") {
		fields := strings.Split(line, ":")
		if fields[0] != account || len(fields) < 3 {
			continue
		}
		hash, lastChange := fields[1], fields[2]
		return strings.Trim(hash, "!*") == "" || lastChange == "0" && !strings.HasPrefix(hash, "!"), nil
	}
	return false, setupErrorf("%s has no password entry", account)
}

// prepareBootstrapLogin creates the disposable administrator. Until its owner
// chose a password, every start sets a new one that must be changed at the
// first sign-in, and shows it on the local consoles only. It is never written
// to a disk, and nobody can read it back: a later start replaces it.
func (s *Setup) prepareBootstrapLogin() error {
	if _, err := s.LookupUser(BootstrapAdminUser); errors.As(err, new(user.UnknownUserError)) {
		if _, err := s.run([]string{"useradd", "--create-home", "--shell", "/run/current-system/sw/bin/bash", BootstrapAdminUser}, RunOpts{}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := s.run([]string{"usermod", "--append", "--groups", firstrunrule.AdministratorLinuxGroups, BootstrapAdminUser}, RunOpts{}); err != nil {
		return err
	}
	if err := os.Remove(s.Cfg.FirstLoginIssue); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	shadow, err := os.ReadFile(s.Cfg.ShadowPath)
	if err != nil {
		return err
	}
	open, err := firstLoginOpen(string(shadow), BootstrapAdminUser)
	clear(shadow)
	if err != nil {
		return err
	}
	marker := filepath.Join(filepath.Dir(s.Cfg.StatePath), firstLoginMarker)
	if _, err := os.Lstat(marker); err == nil {
		open = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !open {
		return nil
	}
	password, err := firstLoginPassword()
	if err != nil {
		return err
	}
	defer password.Destroy()
	// chpasswd records today as the day of the change. Without the marker, an
	// interruption before chage would look like a password the owner chose.
	if err := opjournal.AtomicWriteJSON(marker, struct{}{}, 0o600); err != nil {
		return err
	}
	login, err := syspath.NewAccount(BootstrapAdminUser)
	if err != nil {
		return err
	}
	payload, err := secret.LoginLine(login, password)
	if err != nil {
		return err
	}
	if _, err := s.run([]string{"chpasswd"}, RunOpts{Input: &payload}); err != nil {
		return err
	}
	if _, err := s.run([]string{"chage", "--lastday", "0", BootstrapAdminUser}, RunOpts{}); err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil {
		return err
	}
	if err := s.showFirstLogin(password); err != nil {
		return err
	}
	// Consoles that already show a login prompt print the text again.
	_, err = s.run([]string{"agetty", "--reload"}, RunOpts{NoCheck: true})
	return err
}

// showFirstLogin publishes the text that agetty prints above the login prompt
// of the local consoles. The file is on a RAM disk and only root can read it.
func (s *Setup) showFirstLogin(password secret.Secret) error {
	directory := filepath.Dir(s.Cfg.FirstLoginIssue)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	printable, err := secret.NewAtom(password, "First-start password", firstLoginLength, firstLoginLength)
	if err != nil {
		return err
	}
	text := secret.Join(
		secret.Lit("First start of this NAS. Sign in here once as "+BootstrapAdminUser+" with the password\n\n    "),
		printable,
		secret.Lit("\n\nand choose a password of your own. This one works for no other sign-in, and\nevery start replaces it until you have done so.\n\n"))
	defer text.Destroy()
	return secret.WriteNewPrivateFile(root, filepath.Base(s.Cfg.FirstLoginIssue), text)
}
