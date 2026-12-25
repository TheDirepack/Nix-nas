package nassetup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const fixtureInstallationID = "00000000-1111-2222-3333-444444444444\n"

func configureEnrollment(t *testing.T, s *Setup, root string) {
	t.Helper()
	s.Cfg.RequireEnrollment = true
	s.Cfg.InstallationEvidence = [2]string{filepath.Join(root, "etc"), filepath.Join(root, "state")}
	for _, directory := range s.Cfg.InstallationEvidence {
		mustOK(t, os.MkdirAll(directory, 0o755))
	}
}

func TestInstallationAdmissionRequiresPositiveEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		started, admin      bool
		allowed             bool
	}{
		{"all records missing", "", "", false, false, false},
		{"one valid copy", fixtureInstallationID, "", false, false, false},
		{"corrupt copy", fixtureInstallationID, "corrupt", false, false, false},
		{"different installations", fixtureInstallationID, "00000000-1111-2222-3333-555555555555\n", false, false, false},
		{"stale enrollment with start evidence", fixtureInstallationID, fixtureInstallationID, true, false, false},
		{"stale enrollment with administrator evidence", fixtureInstallationID, fixtureInstallationID, false, true, false},
		{"new installation", fixtureInstallationID, fixtureInstallationID, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, root := newTestSetup(t)
			configureEnrollment(t, s, root)
			for index, content := range []string{tc.first, tc.second} {
				if content != "" {
					mustOK(t, os.WriteFile(filepath.Join(s.Cfg.InstallationEvidence[index], enrollmentFile), []byte(content), 0o644))
				}
			}
			if tc.started {
				mustOK(t, os.WriteFile(filepath.Join(s.Cfg.InstallationEvidence[0], startedFile), []byte(fixtureInstallationID), 0o644))
			}
			if tc.admin {
				writeJSON(t, s.Cfg.AdminStatePath, map[string]any{"username": "nasadmin"})
			}
			if err := s.rejectCompletedFirstStart(); (err == nil) != tc.allowed {
				t.Fatalf("admission error = %v, want admitted=%v", err, tc.allowed)
			}
			status, err := s.firstStartStatus(filepath.Join(root, "nonexistent-plan"))
			mustOK(t, err)
			if (status.Status != "manual-recovery-required") != tc.allowed {
				t.Fatalf("published status = %s, want admitted=%v", status.Status, tc.allowed)
			}
		})
	}
}

func TestFirstStartConsumesEnrollmentBeforeProvisioning(t *testing.T) {
	f := newFirstStartFixture(t)
	configureEnrollment(t, f.s, f.root)
	for _, directory := range f.s.Cfg.InstallationEvidence {
		mustOK(t, os.WriteFile(filepath.Join(directory, enrollmentFile), []byte(fixtureInstallationID), 0o644))
	}
	fixture := f.runner.handler
	interrupted := errors.New("interrupted second enrollment rename")
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if argv[0] == "mv" {
			if argv[3] == filepath.Join(f.s.Cfg.InstallationEvidence[1], enrollmentFile) && interrupted != nil {
				return Completed{}, interrupted
			}
			return Completed{}, os.Rename(argv[3], argv[4])
		}
		return fixture(argv, opts, input)
	}
	if _, err := f.s.FirstStart(f.args); !errors.Is(err, interrupted) {
		t.Fatalf("first start = %v, want injected interruption", err)
	}
	if f.runner.findLine("nas-secrets init") != nil {
		t.Fatal("provisioning started with an unconsumed enrollment")
	}
	journal, err := os.ReadFile(f.s.Cfg.JournalPath)
	mustOK(t, err)
	mustOK(t, os.Remove(f.s.Cfg.JournalPath))
	mustErr(t, f.s.rejectCompletedFirstStart(), "Fresh installation enrollment could not be verified")
	mustOK(t, os.WriteFile(f.s.Cfg.JournalPath, journal, 0o600))
	mustOK(t, f.s.rejectCompletedFirstStart()) // The durable unfinished journal permits a retry.
	interrupted = nil
	f.refreshSecrets(t)
	_, err = f.s.FirstStart(f.args)
	mustOK(t, err)
	for _, directory := range f.s.Cfg.InstallationEvidence {
		if _, err := os.Stat(filepath.Join(directory, enrollmentFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fresh enrollment survived at %s", directory)
		}
		if _, err := readEnrollment(filepath.Join(directory, startedFile)); err != nil {
			t.Fatalf("missing durable start at %s: %v", directory, err)
		}
	}
	mustOK(t, os.Remove(f.s.Cfg.StatePath))
	mustOK(t, os.Remove(f.s.Cfg.JournalPath))
	mustErr(t, f.s.rejectCompletedFirstStart(), "Fresh installation enrollment could not be verified")
}
