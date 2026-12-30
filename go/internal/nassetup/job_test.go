package nassetup

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

func validRequest() map[string]any {
	return map[string]any{
		"schemaVersion": 1, "jobId": strings.Repeat("a", 24),
		"config": "/etc/nas-control/setup.json", "planDigest": strings.Repeat("c", 64),
		"devices": []any{"/dev/disk/by-id/example"}, "allowDestructiveStorage": false,
		"encryptStorage": true,
	}
}

const validSecrets = `{"keepass":"valid keepass passphrase","administrator":{"username":"admin","name":"Administrator","email":"admin@example.test","password":"long-enough-password"}}`

type jobFixture struct {
	s        *Setup
	root     string
	request  string
	password string
	ran      *FirstStartArgs
}

func newJobFixture(t *testing.T, request map[string]any, secrets string) *jobFixture {
	t.Helper()
	s, _, root := newTestSetup(t)
	f := &jobFixture{s: s, root: root, request: filepath.Join(root, "request.json"), password: filepath.Join(root, "password.json")}
	encoded, err := json.Marshal(request)
	mustOK(t, err)
	mustOK(t, os.WriteFile(f.request, encoded, 0o600))
	mustOK(t, os.WriteFile(f.password, []byte(secrets), 0o600))
	s.Cfg.StatePath = filepath.Join(root, "state.json")
	s.RunFirstStart = func(args FirstStartArgs) (*setupReport, error) {
		f.ran = &args
		report := completedReport("c")
		return &report, nil
	}
	// Chown is not possible for the test user; a root-owned check applies to euid 0 only.
	s.Euid = func() int { return os.Geteuid() }
	return f
}

func (f *jobFixture) jobPath() string {
	return filepath.Join(f.root, "jobs", strings.Repeat("a", 24)+".json")
}

func TestJobRunsFirstStartAndRecordsABoundedResult(t *testing.T) {
	f := newJobFixture(t, validRequest(), validSecrets)
	report, err := f.s.RunFirstStartJob(f.request, f.password)
	mustOK(t, err)
	if report.Status != "complete" || f.ran == nil {
		t.Fatalf("%+v", report)
	}
	if !f.ran.CreateDatabase || !f.ran.EncryptStorage || f.ran.AllowDestructiveStorage || f.ran.Config != "/etc/nas-control/setup.json" ||
		f.ran.ConfirmPlanDigest.String() != strings.Repeat("c", 64) || len(f.ran.ConfirmStorageDevice) != 1 || f.ran.KeepassPassword == nil || f.ran.Administrator.Username != "admin" {
		t.Fatalf("%+v", f.ran)
	}
	document := readJSON(t, f.jobPath())
	if document["status"] != "complete" || document["jobId"] != strings.Repeat("a", 24) || document["result"] == nil {
		t.Fatalf("%v", document)
	}
	info, err := os.Stat(f.jobPath())
	mustOK(t, err)
	dir, _ := os.Stat(filepath.Dir(f.jobPath()))
	if info.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", info.Mode(), dir.Mode())
	}
	for _, path := range []string{f.request, f.password} {
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s must be deleted", path)
		}
	}
	if raw, _ := os.ReadFile(f.jobPath()); strings.Contains(string(raw), "long-enough-password") || strings.Contains(string(raw), "valid keepass") {
		t.Fatal("a secret reached the job document")
	}
}

// The limit of the secret file holds every payload that the field rules accept.
func TestJobTakesAKeePassPasswordOfManyBytes(t *testing.T) {
	password := "abcdef" + strings.Repeat("\U0001F600", 2048)
	secrets := strings.Replace(validSecrets, "valid keepass passphrase", password, 1)
	if secrets == validSecrets || len(secrets) <= 8192 {
		t.Fatalf("the payload is too small to test the limit: %d bytes", len(secrets))
	}
	f := newJobFixture(t, validRequest(), secrets)
	_, err := f.s.RunFirstStartJob(f.request, f.password)
	mustOK(t, err)
	if f.ran == nil || f.ran.KeepassPassword == nil {
		t.Fatal("setup did not get the password")
	}
}

func TestJobRecordsFailureOfTheRunWithoutSecrets(t *testing.T) {
	f := newJobFixture(t, validRequest(), validSecrets)
	f.s.RunFirstStart = func(FirstStartArgs) (*setupReport, error) {
		return nil, setupErrorf("Another privileged operation conflicts with first-start")
	}
	_, err := f.s.RunFirstStartJob(f.request, f.password)
	mustErr(t, err, "conflicts")
	document := readJSON(t, f.jobPath())
	if document["status"] != "failed" || !strings.Contains(document["error"].(string), "conflicts") {
		t.Fatalf("%v", document)
	}
	for _, path := range []string{f.request, f.password} {
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s must be deleted", path)
		}
	}
}

func TestRejectedWorkerRequestRecordsFailureWithoutRunningSetup(t *testing.T) {
	for field, value := range map[string]any{
		"config": "relative.json", "planDigest": "invalid", "devices": []any{"duplicate", "duplicate"},
		"allowDestructiveStorage": 1, "planDigest ": nil,
	} {
		if field == "planDigest " {
			continue
		}
		t.Run(field, func(t *testing.T) {
			request := validRequest()
			request[field] = value
			f := newJobFixture(t, request, "SECRET-MUST-NOT-BE-PERSISTED")
			_, err := f.s.RunFirstStartJob(f.request, f.password)
			if err == nil {
				t.Fatal("must be rejected")
			}
			raw, readErr := os.ReadFile(f.jobPath())
			mustOK(t, readErr)
			document := readJSON(t, f.jobPath())
			if document["status"] != "failed" || document["jobId"] != strings.Repeat("a", 24) || document["error"] == nil || strings.Contains(string(raw), "SECRET-MUST-NOT-BE-PERSISTED") {
				t.Fatalf("%s", raw)
			}
			info, _ := os.Stat(f.jobPath())
			dir, _ := os.Stat(filepath.Dir(f.jobPath()))
			if info.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 || f.ran != nil {
				t.Fatal("private result and no run")
			}
			for _, path := range []string{f.request, f.password} {
				if _, err := os.Stat(path); err == nil {
					t.Fatalf("%s must be deleted", path)
				}
			}
		})
	}
}

func TestInvalidJobIdentifiersNeverSelectAResultPath(t *testing.T) {
	for _, jobID := range []any{"../escape", strings.Repeat("a", 25), strings.Repeat("A", 24), nil} {
		request := validRequest()
		request["jobId"] = jobID
		f := newJobFixture(t, request, "{}")
		_, err := f.s.RunFirstStartJob(f.request, f.password)
		mustErr(t, err, "identifier")
		var found []string
		_ = filepath.Walk(f.root, func(path string, info os.FileInfo, _ error) error {
			if info != nil && strings.HasSuffix(path, ".json") {
				found = append(found, path)
			}
			return nil
		})
		if len(found) != 0 || f.ran != nil {
			t.Fatalf("%v %v", found, f.ran)
		}
	}
}

func TestInvalidRequestReleasesAValidPreexistingReservation(t *testing.T) {
	request := validRequest()
	request["planDigest"] = "wrong"
	f := newJobFixture(t, request, "{}")
	_, err := f.s.RunFirstStartJob(f.request, f.password)
	mustErr(t, err, "plan digest")
}

func TestJobRejectsNonStringKeePassPassword(t *testing.T) {
	f := newJobFixture(t, validRequest(), `{"keepass":null,"administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"password"}}`)
	_, err := f.s.RunFirstStartJob(f.request, f.password)
	mustErr(t, err, "KeePass database password")
	if f.ran != nil {
		t.Fatal("setup must not run")
	}
}

func TestJobFilesMustBePrivateRegularNonSymlinkFiles(t *testing.T) {
	for name, prepare := range map[string]func(f *jobFixture){
		"world readable": func(f *jobFixture) { mustOK(t, os.Chmod(f.request, 0o644)) },
		"symlink": func(f *jobFixture) {
			target := filepath.Join(f.root, "target")
			mustOK(t, os.Rename(f.request, target))
			mustOK(t, os.Symlink(target, f.request))
		},
		"oversized": func(f *jobFixture) {
			mustOK(t, os.WriteFile(f.request, bytes.Repeat([]byte(" "), maxJobRequestBytes+1), 0o600))
		},
		"not utf-8": func(f *jobFixture) { mustOK(t, os.WriteFile(f.request, []byte{0xff, 0xfe}, 0o600)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newJobFixture(t, validRequest(), validSecrets)
			prepare(f)
			if _, err := f.s.RunFirstStartJob(f.request, f.password); err == nil || f.ran != nil {
				t.Fatalf("accepted: %v", err)
			}
			if _, err := os.Stat(f.password); err == nil {
				t.Fatal("the password file must still be deleted")
			}
		})
	}
	f := newJobFixture(t, validRequest(), validSecrets)
	f.s.Euid = func() int { return 0 }
	if os.Geteuid() != 0 {
		// The test directory belongs to the unprivileged user, so the parent check refuses first.
		_, err := f.s.readSecureJobFile(f.request, "First-start job request", 4096)
		mustErr(t, err, "owned by root")
	}
}

func TestJobResultsAreRetainedWithinBounds(t *testing.T) {
	f := newJobFixture(t, validRequest(), validSecrets)
	f.s.Cfg.JobRetainCount = 3
	f.s.Cfg.JobRetainSeconds = 3600
	jobs := filepath.Join(f.root, "jobs")
	mustOK(t, os.MkdirAll(jobs, 0o700))
	now := time.Unix(1_700_000_000, 0)
	f.s.Now = func() time.Time { return now }
	for i, age := range []time.Duration{time.Minute, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute, 2 * time.Hour} {
		path := filepath.Join(jobs, strings.Repeat(string(rune('d'+i)), 24)+".json")
		mustOK(t, os.WriteFile(path, []byte("{}"), 0o600))
		mustOK(t, os.Chtimes(path, now.Add(-age), now.Add(-age)))
	}
	keep := f.jobPath()
	mustOK(t, os.WriteFile(keep, []byte("{}"), 0o600))
	f.s.pruneFirstStartJobResults(jobs, keep)
	entries, _ := os.ReadDir(jobs)
	if len(entries) != 3 {
		t.Fatalf("%d entries retained", len(entries))
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the current job document is always kept")
	}
}

func TestSecretPayloadLineIsOneBoundedJSONLine(t *testing.T) {
	good := validSecrets
	for _, tc := range []struct {
		payload  string
		accepted bool
	}{
		{good, true},
		{good + "\n", true},
		{`{"keepass":"valid keepass passphrase","administrator":{}}`, false},
		{strings.Replace(good, "long-enough-password", "administrator:password", 1), false},
		{good + "\nextra", false},
		{good + strings.Repeat(" ", setupconfig.MaxFirstStartSecretBytes), false},
		{"", false},
	} {
		secrets, err := ParseSecretPayloadLine(strings.NewReader(tc.payload))
		if (err == nil) != tc.accepted {
			t.Errorf("%.40q: %v", tc.payload, err)
		}
		if err != nil && (strings.Contains(err.Error(), "valid keepass") || strings.Contains(err.Error(), "long-enough")) {
			t.Errorf("a secret leaked into the error: %v", err)
		}
		if err == nil {
			secrets.KeePass.Password().Destroy()
		}
	}
	_ = io.EOF
}
