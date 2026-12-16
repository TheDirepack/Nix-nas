package cockpitapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"
)

func capabilityFiles(t *testing.T, env *testEnv) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(env.app.Cfg.CapabilityDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func issue(t *testing.T, env *testEnv, job string) string {
	t.Helper()
	id, err := NewJobID(job)
	if err != nil {
		t.Fatal(err)
	}
	token, err := env.app.IssueSetupCapability(id)
	if err != nil {
		t.Fatal(err)
	}
	return token.String()
}

func lookupJob(env *testEnv, token string) (string, bool) {
	capability, err := NewCapability(token)
	if err != nil {
		return "", false
	}
	authority, ok := env.app.LookupSetupCapability(capability)
	return authority.Job().String(), ok
}

func lookupCompleted(env *testEnv, token string) bool {
	capability, err := NewCapability(token)
	return err == nil && env.app.LookupCompletedSetupCapability(capability)
}

func capPath(env *testEnv, token string) string {
	capability, _ := NewCapability(token)
	return env.app.capabilityPath(capability)
}

func prepared(t *testing.T, status map[string]any) PreparedStart {
	t.Helper()
	p, err := parsePreparedStart(json.RawMessage(mustJSON(t, status)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCapabilityRoundtripAndFormat(t *testing.T) {
	env := newTestEnv(t)
	job := repeat("a", 24)
	env.writeJob(t, job, "running")
	token := issue(t, env, job)
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(token) {
		t.Fatalf("token %q", token)
	}
	if got, ok := lookupJob(env, token); !ok || got != job {
		t.Fatalf("lookup %q %v", got, ok)
	}
	for _, bad := range []string{repeat("b", 48), "not-a-capability", "", repeat("A", 48)} {
		if _, ok := lookupJob(env, bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
	info, _ := os.Stat(env.app.Cfg.CapabilityDir)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("capability dir mode %v", info.Mode())
	}
	data, _ := os.ReadFile(capabilityFiles(t, env)[0])
	if string(data) == "" || contains(string(data), token) {
		t.Fatalf("the token itself must not be persisted: %s", data)
	}
}

func contains(text, part string) bool {
	return len(part) > 0 && regexp.MustCompile(regexp.QuoteMeta(part)).MatchString(text)
}

func TestCapabilityExpiresAfterInactivityAndAbsoluteLifetime(t *testing.T) {
	env := newTestEnv(t)
	job := repeat("a", 24)
	env.writeJob(t, job, "running")
	env.now = 1000
	token := issue(t, env, job)
	env.now = 1000 + 1700
	if _, ok := lookupJob(env, token); !ok {
		t.Fatal("refresh within the inactivity window failed")
	}
	env.now = 1000 + 3400
	if _, ok := lookupJob(env, token); !ok {
		t.Fatal("second refresh failed")
	}
	env.now = 1000 + 3400 + 1801
	if _, ok := lookupJob(env, token); ok {
		t.Fatal("inactive capability accepted")
	}
	if len(capabilityFiles(t, env)) != 0 {
		t.Fatal("expired record kept")
	}
	env.now = 2000
	fresh := issue(t, env, job)
	env.now = 2000 + 86401
	if _, ok := lookupJob(env, fresh); ok {
		t.Fatal("capability outlived its absolute lifetime")
	}
	if len(capabilityFiles(t, env)) != 0 {
		t.Fatal("expired record kept")
	}
}

func TestCapabilityFollowsJobState(t *testing.T) {
	job := repeat("a", 24)
	for _, test := range []struct {
		name      string
		setup     func(*testing.T, *testEnv)
		authorize bool
	}{
		{"invalid job state revokes", func(t *testing.T, e *testEnv) {
			_ = os.Remove(filepath.Join(e.app.Cfg.JobsDir, job+".json"))
			_ = os.WriteFile(filepath.Join(e.app.Cfg.JobsDir, job+".json"), []byte("{"), 0o600)
		}, false},
		{"cancelled revokes", func(t *testing.T, e *testEnv) { e.writeJob(t, job, "cancelled") }, false},
		{"unknown status revokes", func(t *testing.T, e *testEnv) { e.writeJob(t, job, "mystery") }, false},
		{"failed stays authorized", func(t *testing.T, e *testEnv) { e.writeJob(t, job, "failed") }, true},
		{"complete stays authorized", func(t *testing.T, e *testEnv) { e.writeJob(t, job, "complete") }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.writeJob(t, job, "running")
			token := issue(t, env, job)
			test.setup(t, env)
			env.now += 1
			_, ok := lookupJob(env, token)
			if ok != test.authorize {
				t.Fatalf("authorized %v", ok)
			}
			if remaining := len(capabilityFiles(t, env)); (remaining == 1) != test.authorize {
				t.Fatalf("%d records remain", remaining)
			}
		})
	}
}

func TestLookupCannotRecreateAConcurrentlyRevokedCapability(t *testing.T) {
	env := newTestEnv(t)
	job := repeat("a", 24)
	env.writeJob(t, job, "running")
	token := issue(t, env, job)
	path := capPath(env, token)
	writing, allow := make(chan struct{}), make(chan struct{})
	env.now = 1001
	env.app.writeReplaceFn = func(target, content string) error {
		if target == path {
			close(writing)
			<-allow
		}
		return writePrivateReplace(target, content)
	}
	var lookupOK bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, lookupOK = lookupJob(env, token) }()
	select {
	case <-writing:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup never reached its write")
	}
	revoked := make(chan struct{})
	go func() { defer wg.Done(); env.app.RevokeJobCapabilities(jobID("a")); close(revoked) }()
	select {
	case <-revoked:
		t.Fatal("revocation was not serialized with capability refresh")
	case <-time.After(150 * time.Millisecond):
	}
	close(allow)
	wg.Wait()
	if !lookupOK {
		t.Fatal("lookup should have completed before the revocation")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("revoked capability was recreated: %v", err)
	}
}

func TestActiveJobRecordRoundtripAndInvalidClearing(t *testing.T) {
	env := newTestEnv(t)
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("phantom active job")
	}
	job := repeat("a", 24)
	if err := env.app.recordActiveSetupJob(jobID("a")); err != nil {
		t.Fatal(err)
	}
	if got, ok := env.app.readActiveSetupJob(); !ok || got.String() != job {
		t.Fatal("record not read back")
	}
	if err := os.WriteFile(env.app.Cfg.SetupActiveJob, []byte(`{"jobId":"bogus"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("bogus record accepted")
	}
	if _, err := os.Stat(env.app.Cfg.SetupActiveJob); !os.IsNotExist(err) {
		t.Fatal("invalid record not cleared")
	}
	if err := env.app.recordActiveSetupJob(jobID("b")); err != nil {
		t.Fatal(err)
	}
	env.app.clearActiveSetupJob()
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("record survived clear")
	}
	if err := os.WriteFile(env.app.Cfg.SetupActiveJob, []byte(`[1]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("non-object accepted")
	}
}

func TestRevocationScopes(t *testing.T) {
	env := newTestEnv(t)
	a, b := repeat("a", 24), repeat("b", 24)
	env.writeJob(t, a, "running")
	env.writeJob(t, b, "running")
	first, second, other := issue(t, env, a), issue(t, env, a), issue(t, env, b)
	if got, _ := lookupJob(env, second); got != a {
		t.Fatal(got)
	}
	if n := env.app.RevokeJobCapabilities(jobID("a")); n != 2 {
		t.Fatalf("revoked %d", n)
	}
	for _, token := range []string{first, second} {
		if _, ok := lookupJob(env, token); ok {
			t.Fatal("revoked capability accepted")
		}
	}
	if got, ok := lookupJob(env, other); !ok || got != b {
		t.Fatal("unrelated job lost its capability")
	}
	env.app.RevokeAllSetupCapabilities()
	if _, ok := lookupJob(env, other); ok {
		t.Fatal("capability survived revoke-all")
	}
}

func completedState(env *testEnv, t *testing.T, digest string) map[string]any {
	t.Helper()
	state := map[string]any{"schemaVersion": 2, "status": "complete", "planDigest": digest, "completedAt": 1234}
	if err := os.WriteFile(env.app.Cfg.SetupState, []byte(mustJSON(t, state)), 0o600); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestCompletedAssociationIsPlanBoundAndExpires(t *testing.T) {
	env := newTestEnv(t)
	completed := completedState(env, t, repeat("c", 64))
	env.now = 1000
	capability, err := env.app.IssueCompletedSetupCapability(prepared(t, completed))
	if err != nil {
		t.Fatal(err)
	}
	token := capability.String()
	env.now = 1000 + 1700
	if !lookupCompleted(env, token) {
		t.Fatal("completed capability rejected inside its window")
	}
	if _, ok := lookupJob(env, token); ok {
		t.Fatal("a completed capability authorized a job")
	}
	env.now = 1000 + 1700 + 1801
	if lookupCompleted(env, token) {
		t.Fatal("completed capability outlived inactivity")
	}
	env.now = 2000
	capability, _ = env.app.IssueCompletedSetupCapability(prepared(t, completed))
	token = capability.String()
	completedState(env, t, repeat("d", 64))
	env.now = 2001
	if lookupCompleted(env, token) {
		t.Fatal("capability survived a changed plan")
	}
	if len(capabilityFiles(t, env)) != 0 {
		t.Fatal("stale record kept")
	}
}

func TestIssueCompletedCapabilityRequiresMatchingDurableState(t *testing.T) {
	env := newTestEnv(t)
	completed := map[string]any{"status": "complete", "planDigest": repeat("c", 64), "completedAt": 1234}
	if _, err := env.app.IssueCompletedSetupCapability(prepared(t, completed)); err == nil {
		t.Fatal("issued without durable state")
	}
	completedState(env, t, repeat("c", 64))
	for name, status := range map[string]map[string]any{
		"running":      {"status": "running", "planDigest": repeat("c", 64), "completedAt": 1234},
		"wrong digest": {"status": "complete", "planDigest": repeat("d", 64), "completedAt": 1234},
		"wrong time":   {"status": "complete", "planDigest": repeat("c", 64), "completedAt": 99},
	} {
		if _, err := env.app.IssueCompletedSetupCapability(prepared(t, status)); err == nil {
			t.Fatalf("%s: issued", name)
		}
	}
	if _, err := env.app.IssueCompletedSetupCapability(prepared(t, completed)); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`{"status":"complete","planDigest":"short","completedAt":1}`, `{"status":"complete","planDigest":"` + repeat("c", 64) + `","completedAt":true}`, `{"status":"complete","planDigest":"` + repeat("c", 64) + `","completedAt":1.5}`, `{"status":"complete","planDigest":"` + repeat("c", 64) + `"}`, `[]`, `{"status":"failed"}`} {
		if err := os.WriteFile(env.app.Cfg.SetupState, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := env.app.completedIdentity(); ok {
			t.Fatalf("%s accepted as a completed identity", text)
		}
	}
}

func TestConcurrentPrivateReplacementsUseDistinctPrivateTemporaryFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sub", "active-job.json")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- writePrivateReplace(target, []string{"first", "second"}[i%2])
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(target)
	info, _ := os.Stat(target)
	entries, _ := os.ReadDir(filepath.Dir(target))
	if string(data) != "first" && string(data) != "second" || info.Mode().Perm() != 0o600 || len(entries) != 1 {
		t.Fatalf("content %q mode %v entries %v", data, info.Mode(), entries)
	}
	if dirInfo, _ := os.Stat(filepath.Dir(target)); dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v", dirInfo.Mode())
	}
}

func TestFailedReplacementPreservesDestinationAndRemovesTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "active-job.json")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(target, "previous")
	if err := os.WriteFile(marker, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateReplace(target, "new"); err == nil {
		t.Fatal("replacing a directory succeeded")
	}
	if data, _ := os.ReadFile(marker); string(data) != "previous" {
		t.Fatal("destination changed")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v", entries)
	}
}
