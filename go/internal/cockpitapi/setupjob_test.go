package cockpitapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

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

func prepared(t *testing.T, status map[string]any) PreparedStart {
	t.Helper()
	p, err := parsePreparedStart(json.RawMessage(mustJSON(t, status)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
