package nassetup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

const enrollmentFile = "installation-enrollment"
const startedFile = "installation-started"

const missingInstallationEvidence = "Fresh installation enrollment could not be verified. First start is blocked. Recover setup state or the original first-start journal from a backup through the console or SSH."

func readEnrollment(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Size() != 37 {
		return "", setupErrorf("Invalid installation marker at %s", path)
	}
	// #nosec G304 -- path is a fixed marker in a configured setup evidence directory.
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if id, ok := strings.CutSuffix(string(raw), "\n"); !ok || !inputrule.UUID(id, inputrule.LowerHex) {
		return "", setupErrorf("Invalid installation marker at %s", path)
	}
	return string(raw), nil
}

// An empty disk and a disk with erased records are ambiguous. Only a matching
// pair created by the offline installer admits a new production first start.
func (s *Setup) requireFreshEnrollment() error {
	if !s.Cfg.RequireEnrollment {
		return nil
	}
	if _, err := os.Lstat(s.Cfg.AdminStatePath); !errors.Is(err, fs.ErrNotExist) {
		return setupErrorf("%s", missingInstallationEvidence)
	}
	var id string
	for _, dir := range s.Cfg.InstallationEvidence {
		if _, err := os.Lstat(filepath.Join(dir, startedFile)); !errors.Is(err, fs.ErrNotExist) {
			return setupErrorf("%s", missingInstallationEvidence)
		}
		current, err := readEnrollment(filepath.Join(dir, enrollmentFile))
		if err != nil || (id != "" && current != id) {
			return setupErrorf("%s", missingInstallationEvidence)
		}
		id = current
	}
	return nil
}

// Consume enrollment after the journal is durable and before any provisioning
// side effects. An interruption between renames can resume from that journal.
func (s *Setup) consumeEnrollment() error {
	if !s.Cfg.RequireEnrollment {
		return nil
	}
	for _, dir := range s.Cfg.InstallationEvidence {
		source := filepath.Join(dir, enrollmentFile)
		target := filepath.Join(dir, startedFile)
		_, err := readEnrollment(source)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			return setupErrorf("Conflicting installation markers at %s", dir)
		}
		if _, err := s.runRoot([]string{"mv", "-T", "--", source, target}, RunOpts{}); err != nil {
			return err
		}
	}
	for _, dir := range s.Cfg.InstallationEvidence {
		if _, err := os.Lstat(filepath.Join(dir, startedFile)); err == nil {
			if _, err := s.runRoot([]string{"sync", "-f", "--", dir}, RunOpts{}); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
