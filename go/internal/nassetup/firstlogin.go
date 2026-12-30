package nassetup

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	// firstLoginLetters keep their place on the usual keyboard layouts and do
	// not look like a digit. agetty would interpret a backslash.
	firstLoginLetters = "bcdefghjknprstuvx"
	firstLoginLength  = 16
	setupCodeLength   = 12
	// firstLoginMarker says that a password was set but maybe not yet expired.
	firstLoginMarker = "first-login-pending"
)

// randomLetters returns length letters with about four random bits each.
func randomLetters(length int) ([]byte, error) {
	letters := make([]byte, 0, length)
	raw := make([]byte, 4*length)
	limit := byte(256 / len(firstLoginLetters) * len(firstLoginLetters))
	for len(letters) < length {
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		for _, value := range raw {
			if value < limit && len(letters) < length {
				letters = append(letters, firstLoginLetters[int(value)%len(firstLoginLetters)])
			}
		}
	}
	clear(raw)
	return letters, nil
}

// prepareSetupCode makes the code that the setup page asks for and shows it above the
// login prompt of the local consoles. Both files are on a RAM disk that only root
// can read, so each start has a code of its own.
func (s *Setup) prepareSetupCode() error {
	code, err := os.ReadFile(s.Cfg.SetupCode)
	if errors.Is(err, fs.ErrNotExist) {
		letters, err := randomLetters(setupCodeLength)
		if err != nil {
			return err
		}
		code = []byte(string(letters[:4]) + "-" + string(letters[4:8]) + "-" + string(letters[8:]))
		if err := statefile.WritePrivate(s.Cfg.SetupCode, code); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Cfg.SetupCodeIssue), 0o700); err != nil {
		return err
	}
	text := "To set up this NAS, open https://" + s.Cfg.PublicHost + "/setup/ in a browser.\nLeave the user name empty. The password is\n\n    " +
		string(code) + "\n\n"
	if err := statefile.WritePrivate(s.Cfg.SetupCodeIssue, []byte(text)); err != nil {
		return err
	}
	// Consoles that already show a login prompt print the text again.
	_, err = s.run([]string{"agetty", "--reload"}, RunOpts{NoCheck: true})
	return err
}

// shadowEntry returns the password hash of an account and the day of its last
// change.
func shadowEntry(shadow, account string) (hash, lastChange string, err error) {
	for line := range strings.SplitSeq(shadow, "\n") {
		fields := strings.Split(line, ":")
		if fields[0] != account || len(fields) < 3 {
			continue
		}
		return fields[1], fields[2], nil
	}
	return "", "", setupErrorf("%s has no password entry", account)
}

// prepareFirstLogin creates the disposable administrator. Until its owner
// chose a password, every start sets a new one that must be changed at the
// first sign-in, and shows it on the local consoles only. It is never written
// to a disk, and nobody can read it back: a later start replaces it.
func (s *Setup) prepareFirstLogin() error {
	if err := s.prepareSetupCode(); err != nil {
		return err
	}
	if _, err := s.LookupUser(SetupAdministrator); errors.As(err, new(user.UnknownUserError)) {
		if _, err := s.run([]string{"useradd", "--create-home", "--shell", "/run/current-system/sw/bin/bash", SetupAdministrator}, RunOpts{}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := s.run([]string{"usermod", "--append", "--groups", firststartrule.AdministratorLinuxGroups, SetupAdministrator}, RunOpts{}); err != nil {
		return err
	}
	if err := os.Remove(s.Cfg.FirstLoginIssue); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	shadow, err := os.ReadFile(s.Cfg.ShadowPath)
	if err != nil {
		return err
	}
	hash, lastChange, err := shadowEntry(string(shadow), SetupAdministrator)
	clear(shadow)
	if err != nil {
		return err
	}
	marker := filepath.Join(filepath.Dir(s.Cfg.StatePath), firstLoginMarker)
	_, markerErr := os.Lstat(marker)
	if markerErr != nil && !errors.Is(markerErr, fs.ErrNotExist) {
		return markerErr
	}
	if !firststartrule.FirstLoginOpen(hash, lastChange, markerErr == nil) {
		return nil
	}
	letters, err := randomLetters(firstLoginLength)
	if err != nil {
		return err
	}
	password := secret.FromBytes(letters)
	defer password.Destroy()
	// chpasswd records today as the day of the change. Without the marker, an
	// interruption before chage would look like a password the owner chose.
	if err := opjournal.AtomicWriteJSON(marker, struct{}{}, 0o600); err != nil {
		return err
	}
	login, err := syspath.NewAccount(SetupAdministrator)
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
	if _, err := s.run([]string{"chage", "--lastday", "0", SetupAdministrator}, RunOpts{}); err != nil {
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
		secret.Lit("First start of this NAS. Sign in here once as "+SetupAdministrator+" with the password\n\n    "),
		printable,
		secret.Lit("\n\nand choose a password of your own. This one works for no other sign-in, and\nevery start replaces it until you have done so.\n\n"))
	defer text.Destroy()
	return secret.WriteNewPrivateFile(root, filepath.Base(s.Cfg.FirstLoginIssue), text)
}
