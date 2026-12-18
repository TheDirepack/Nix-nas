package opjournal

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
)

type obj = map[string]any

// boundedJournalText is the widest string the sanitizer may persist: the text
// limit plus the truncation marker.
const boundedJournalText = naslog.MaxTextLength + len("[truncated]")

func readJSON(t *testing.T, path string) obj {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v obj
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantJournalError(t *testing.T, err error, substr string) {
	t.Helper()
	var je *JournalError
	if !errors.As(err, &je) || !strings.Contains(err.Error(), substr) {
		t.Fatalf("want JournalError containing %q, got %v", substr, err)
	}
}

func fixedClock(t *testing.T, value int64) {
	t.Helper()
	original := nowUnix
	nowUnix = func() int64 { return value }
	t.Cleanup(func() { nowUnix = original })
}

func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(dir, ".*"))
	return matches
}

func TestAtomicWriteSetsModeAndReplacesCompleteJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "journal.json")
	for i, mode := range []os.FileMode{0o640, 0o600} {
		if err := AtomicWriteJSON(path, obj{"value": i + 1}, mode); err != nil {
			t.Fatal(err)
		}
		if got := readJSON(t, path); got["value"] != float64(i+1) {
			t.Fatalf("%v", got)
		}
		if info, _ := os.Stat(path); info.Mode().Perm() != mode {
			t.Fatalf("mode %v want %v", info.Mode().Perm(), mode)
		}
	}
	if left := leftovers(t, filepath.Dir(path)); len(left) != 0 {
		t.Fatalf("temporary files: %v", left)
	}
}

func TestAtomicWriteOutputIsDeterministicIndentedJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j.json")
	if err := AtomicWriteJSON(path, obj{"b": 1, "a": obj{"é": []any{}}}, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	want := "{\n  \"a\": {\n    \"é\": []\n  },\n  \"b\": 1\n}\n"
	if string(raw) != want {
		t.Fatalf("%q", raw)
	}
}

func TestAtomicWriteRemovesTemporaryFileAfterReplaceFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.json")
	if err := os.MkdirAll(filepath.Join(path, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteJSON(path, obj{"value": 1}, 0o600); err == nil {
		t.Fatal("rename over a directory succeeded")
	}
	if left := leftovers(t, dir); len(left) != 0 {
		t.Fatalf("temporary files: %v", left)
	}
	if err := AtomicWriteJSON(filepath.Join(dir, "bad.json"), obj{"n": json.Number("x")}, 0o600); err == nil {
		t.Fatal("unencodable value accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "bad.json")); err == nil {
		t.Fatal("file created for unencodable value")
	}
}

func TestLoadJSONDistinguishesMissingInvalidAndNonObject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	if got, err := LoadJSON(path); got != nil || err != nil {
		t.Fatalf("missing: %v %v", got, err)
	}
	for content, substr := range map[string]string{
		"not-json": "Invalid operation journal", "[]": "not a JSON object", "\xff\xfe": "Invalid operation journal",
		"{} trailing": "Invalid operation journal",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadJSON(path)
		wantJournalError(t, err, substr)
	}
	if err := os.Mkdir(filepath.Join(filepath.Dir(path), "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := LoadJSON(filepath.Join(filepath.Dir(path), "dir"))
	wantJournalError(t, err, "Invalid operation journal")
}

func TestOpenResumeAndTerminalStateSemantics(t *testing.T) {
	fixedClock(t, 10)
	path := filepath.Join(t.TempDir(), "journal.json")
	first, err := Open(path, "setup", "same", obj{"one": 1, "token": "hide"})
	if err != nil || first.Value["status"] != "pending" {
		t.Fatalf("%v %v", first, err)
	}
	if md := first.Value["metadata"].(obj); md["one"] != 1 || md["token"] != "[redacted]" {
		t.Fatalf("metadata %v", md)
	}
	if first.Value["startedAt"] != int64(10) || first.Value["schemaVersion"] != 1 {
		t.Fatalf("%v", first.Value)
	}
	first.Value["status"] = "failed"
	if err := first.Save(); err != nil {
		t.Fatal(err)
	}
	resumed, err := Open(path, "setup", "same", nil)
	if err != nil || resumed.Value["status"] != "resuming" {
		t.Fatalf("%v %v", resumed, err)
	}
	resumed.Value["status"] = "complete"
	if err := resumed.Save(); err != nil {
		t.Fatal(err)
	}
	replacement, err := Open(path, "setup", "new", nil)
	if err != nil || replacement.Value["status"] != "pending" || replacement.Value["fingerprint"] != "new" {
		t.Fatalf("%v %v", replacement, err)
	}
	if got := readJSON(t, path); got["status"] != "pending" || got["metadata"].(obj) == nil {
		t.Fatalf("persisted %v", got)
	}
}

func TestOpenRejectsWrongWorkflowFingerprintAndManualRecovery(t *testing.T) {
	cases := []struct {
		value  obj
		expect string
	}{
		{obj{"schemaVersion": 2, "workflow": "setup", "fingerprint": "a", "status": "failed"}, "reconciliation"},
		{obj{"schemaVersion": 1, "workflow": "other", "fingerprint": "a", "status": "failed"}, "reconciliation"},
		{obj{"schemaVersion": 1, "workflow": "setup", "fingerprint": "other", "status": "failed"}, "different setup"},
		{obj{"schemaVersion": 1, "workflow": "setup", "fingerprint": "a", "status": "manual-recovery-required"}, "explicit recovery"},
		{obj{"workflow": "setup", "fingerprint": "a"}, "reconciliation"},
		{obj{"schemaVersion": 7, "workflow": "setup", "fingerprint": "a", "status": "complete"}, "unsupported journal schemaVersion 7"},
		{obj{"schemaVersion": "x", "status": "cancelled"}, "unsupported journal schemaVersion 'x'"},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "journal.json")
		writeJSON(t, path, tc.value)
		_, err := Open(path, "setup", "a", nil)
		wantJournalError(t, err, tc.expect)
		if fmt.Sprint(readJSON(t, path)["schemaVersion"]) != fmt.Sprint(tc.value["schemaVersion"]) {
			t.Errorf("journal modified for %v", tc.value)
		}
	}
}

func TestManualRecoveryAcknowledgementIsStrictAndDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	_, err := AcknowledgeManualRecovery(path, "setup", "fixed")
	wantJournalError(t, err, "No operation journal")
	writeJSON(t, path, obj{"schemaVersion": 1, "workflow": "other", "status": "manual-recovery-required"})
	_, err = AcknowledgeManualRecovery(path, "setup", "fixed")
	wantJournalError(t, err, "does not belong")
	writeJSON(t, path, obj{"schemaVersion": 1, "workflow": "setup", "status": "failed"})
	_, err = AcknowledgeManualRecovery(path, "setup", "fixed")
	wantJournalError(t, err, "not awaiting")
	writeJSON(t, path, obj{"schemaVersion": 1, "workflow": "setup", "status": "manual-recovery-required"})
	result, err := AcknowledgeManualRecovery(path, "setup", "verified storage")
	if err != nil || result.Value["status"] != "reconciled" || result.Value["recoveryNote"] != "verified storage" {
		t.Fatalf("%v %v", result, err)
	}
	if got := readJSON(t, path); got["status"] != "reconciled" || got["recoveryNote"] != "verified storage" {
		t.Fatalf("not persisted: %v", got)
	}
}

func TestVerifiedStepRecoveryRequiresExactTransactionAndFailedStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	_, err := CompleteVerifiedRecoveryStep(path, "setup", "same", "storage", nil, "")
	wantJournalError(t, err, "No operation journal")
	writeJSON(t, path, obj{
		"schemaVersion": 1, "workflow": "setup", "fingerprint": "same", "status": "manual-recovery-required",
		"currentStep": "storage", "steps": obj{"storage": obj{"status": "failed", "error": "mount check failed"}},
	})
	_, err = CompleteVerifiedRecoveryStep(path, "other", "same", "storage", obj{}, "")
	wantJournalError(t, err, "Another operation requires reconciliation")
	_, err = CompleteVerifiedRecoveryStep(path, "setup", "different", "storage", obj{"pool": "tank"}, "")
	wantJournalError(t, err, "different setup")
	_, err = CompleteVerifiedRecoveryStep(path, "setup", "same", "identity", obj{"ok": true}, "")
	wantJournalError(t, err, "not awaiting verified recovery of identity")
	recovered, err := CompleteVerifiedRecoveryStep(path, "setup", "same", "storage", obj{"pool": "tank"}, "current")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Value["status"] != "reconciled" || recovered.Value["currentStep"] != nil ||
		!recovered.StepComplete("storage") || recovered.Value["fingerprint"] != "current" {
		t.Fatalf("%v", recovered.Value)
	}
	if !reflect.DeepEqual(recovered.Result("storage"), obj{"pool": "tank"}) {
		t.Fatalf("result %v", recovered.Result("storage"))
	}
	if _, has := recovered.Value["steps"].(obj)["storage"].(obj)["error"]; has {
		t.Fatal("stale error kept")
	}
	again, err := LoadJSON(path)
	if err != nil || again["verifiedRecoveryAt"] == nil {
		t.Fatalf("not persisted: %v %v", again, err)
	}
	kept, err := Open(path, "setup", "current", nil)
	if err != nil || kept.Value["status"] != "resuming" {
		t.Fatalf("%v %v", kept, err)
	}
}

func TestStepAndWorkflowLifecycleClearsStaleErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	journal, err := Open(path, "setup", "a", nil)
	if err != nil {
		t.Fatal(err)
	}
	journal.Value["steps"].(obj)["storage"] = obj{"error": "old"}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(journal.StartStep("storage"))
	if journal.Value["status"] != "running" || journal.Value["currentStep"] != "storage" {
		t.Fatalf("%v", journal.Value)
	}
	if _, has := journal.Value["steps"].(obj)["storage"].(obj)["error"]; has {
		t.Fatal("error survived start")
	}
	must(journal.FailStep("storage", "unsafe", true))
	if journal.Value["status"] != "manual-recovery-required" || journal.StepComplete("storage") {
		t.Fatalf("%v", journal.Value)
	}
	must(journal.StartStep("storage"))
	must(journal.CompleteStep("storage", obj{"pool": "tank", "password": "hide"}))
	if !journal.StepComplete("storage") || journal.Value["currentStep"] != nil {
		t.Fatalf("%v", journal.Value)
	}
	if !reflect.DeepEqual(journal.Result("storage"), obj{"pool": "tank", "password": "[redacted]"}) {
		t.Fatalf("result %v", journal.Result("storage"))
	}
	if journal.Result("missing") != nil || journal.StepComplete("missing") {
		t.Fatal("missing step")
	}
	must(journal.Fail("later", false))
	if journal.Value["status"] != "failed" || journal.Value["error"] != "later" {
		t.Fatalf("%v", journal.Value)
	}
	journal.Value["passwordVerifier"] = "verifier"
	must(journal.Complete(obj{"ok": true}))
	if journal.Value["status"] != "complete" || !reflect.DeepEqual(journal.Value["result"], obj{"ok": true}) {
		t.Fatalf("%v", journal.Value)
	}
	if _, has := readJSON(t, path)["passwordVerifier"]; has {
		t.Fatal("password verifier persisted after completion")
	}
}

func TestStepMutatorsRejectMalformedStepContainers(t *testing.T) {
	journal := &OperationJournal{Path: filepath.Join(t.TempDir(), "j.json"), Value: obj{"steps": []any{}}}
	wantJournalError(t, journal.StartStep("x"), "steps is not an object")
	journal.Value["steps"] = obj{"x": "bad"}
	wantJournalError(t, journal.CompleteStep("x", nil), "step x is not an object")
	if journal.StepComplete("x") || journal.Result("x") != nil {
		t.Fatal("malformed record reported complete")
	}
}

func TestJournalValuesRoundTripNumbersWithoutLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	writeJSON(t, path, obj{"schemaVersion": 1, "workflow": "w", "fingerprint": "f", "status": "failed", "big": json.Number("12345678901234567890")})
	journal, err := Open(path, "w", "f", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "12345678901234567890") || journal.Value["big"] == nil {
		t.Fatalf("%s", raw)
	}
}

func TestJournalRedactsAndBoundsValuesBeforeDisk(t *testing.T) {
	const sentinel = "SENTINEL-DO-NOT-PERSIST"
	path := filepath.Join(t.TempDir(), "operation.json")
	journal, err := Open(path, "secret-test", "abc123", obj{
		"providerApiKey": sentinel,
		"clientSecret":   sentinel,
		"Authorization":  sentinel,
		"nested":         obj{"refresh-token": sentinel, "safe": "visible"},
		"output":         strings.Repeat("x", 10000),
		"measurement":    math.Inf(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.StartStep("stage"); err != nil {
		t.Fatal(err)
	}
	if err := journal.CompleteStep("stage", obj{
		"provider":    "cloud",
		"credentials": obj{"apiKey": sentinel, "accessToken": sentinel},
		"nan":         math.NaN(),
		"huge":        strings.Repeat("y", 10000),
	}); err != nil {
		t.Fatal(err)
	}
	if err := journal.Complete(obj{"result": "ok", "sessionToken": sentinel}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), sentinel) {
		t.Fatalf("secret persisted: %s", raw)
	}
	persisted := readJSON(t, path)
	metadata := persisted["metadata"].(obj)
	if metadata["providerApiKey"] != "[redacted]" || metadata["nested"].(obj)["safe"] != "visible" {
		t.Fatalf("metadata %v", metadata)
	}
	if out := metadata["output"].(string); !strings.HasSuffix(out, "[truncated]") || utf8.RuneCountInString(out) > boundedJournalText {
		t.Fatalf("unbounded metadata output (%d runes)", utf8.RuneCountInString(out))
	}
	if metadata["measurement"] != "inf" {
		t.Fatalf("non-finite measurement = %v", metadata["measurement"])
	}
	result := persisted["steps"].(obj)["stage"].(obj)["result"].(obj)
	huge := result["huge"].(string)
	if result["credentials"] != "[redacted]" || result["nan"] != "nan" ||
		!strings.HasSuffix(huge, "[truncated]") || utf8.RuneCountInString(huge) > boundedJournalText {
		t.Fatalf("unbounded or unredacted step result (%d runes): %v", utf8.RuneCountInString(huge), result)
	}
	if persisted["result"].(obj)["sessionToken"] != "[redacted]" {
		t.Fatalf("final result %v", persisted["result"])
	}
}

func TestAtomicWriteRejectsNonFiniteJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operation.json")
	if err := AtomicWriteJSON(path, obj{"bad": math.NaN()}, 0o600); err == nil {
		t.Fatal("NaN written")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("journal exists after rejected write: %v", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".operation.json.*"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left: %v", leftovers)
	}
}
