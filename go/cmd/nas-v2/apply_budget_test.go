package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func documentBudget(t *testing.T, document string) unitplan.Budget {
	t.Helper()
	var budget unitplan.Budget
	raw := projectionOutput(t, 0, `{"document":`+document+`,"previous":{}}`, "apply-budget", "--document-stdin")
	if err := json.Unmarshal([]byte(raw), &budget); err != nil {
		t.Fatal(raw, err)
	}
	return budget
}

func TestApplyBudgetPublicationPreservesCompletePacketOnFailure(t *testing.T) {
	root := t.TempDir()
	desired, state, target := filepath.Join(root, "services.yaml"), filepath.Join(root, "state.json"), filepath.Join(root, "budget.json")
	if err := os.WriteFile(desired, []byte(`{"schemaVersion":3,"services":{"demo":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"apply-budget", "--desired", desired, "--state", state, "--output", target}
	if out := projectionOutput(t, 0, "", args...); out != "" {
		t.Fatalf("published budget wrote to stdout: %q", out)
	}
	old, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(`{"activationTimeoutSeconds":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	projectionOutput(t, 1, "", args...)
	if now, err := os.ReadFile(target); err != nil || string(now) != string(old) {
		t.Fatalf("budget packet changed after a failed publication: %q %v", now, err)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(root, ".budget.json.*")); len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}

func TestApplyBudgetCountsDiamondDependenciesOnceAndRejectsMalformedServices(t *testing.T) {
	const diamond = `{"services":{"a":{"readiness":{"timeoutSeconds":100}},"b":{"dependencies":[{"service":"a"}]},` +
		`"c":{"dependencies":[{"service":"a"}]},"d":{"dependencies":[{"service":"b","condition":"started"},{"service":"c","condition":"started"}%s]}}}`
	expected := documentBudget(t, fmt.Sprintf(diamond, ""))
	if again := documentBudget(t, fmt.Sprintf(diamond, `,{"service":"a"}`)); again != expected {
		t.Fatalf("a repeated transitive dependency changed the budget: %+v != %+v", again, expected)
	}
	if expected.CommandSeconds != 940 || expected.TransactionSeconds != 5250 {
		t.Fatalf("diamond budget %+v lost the dependency-derived cost", expected)
	}
	baseline := documentBudget(t, `{"services":{"a":{"readiness":{"timeoutSeconds":100}},"b":{},"c":{},"d":{}}}`)
	if baseline.CommandSeconds != 290 || baseline.TransactionSeconds != 2140 {
		t.Fatalf("dependency-free baseline %+v changed", baseline)
	}
	if expected.CommandSeconds <= baseline.CommandSeconds || expected.TransactionSeconds <= baseline.TransactionSeconds {
		t.Fatalf("dependencies charged nothing: %+v versus %+v", expected, baseline)
	}
	projectionOutput(t, 1, `{"document":{"services":[]},"previous":{}}`, "apply-budget", "--document-stdin")
}

func TestApplyBudgetOrderedGatesAndSequentialOwnersFit(t *testing.T) {
	const chain = `{"services":{"a":{"readiness":{"timeoutSeconds":100}},` +
		`"b":{"readiness":{"timeoutSeconds":100},"dependencies":[{"service":"a","condition":"ready"}]},` +
		`"c":{"dependencies":[{"service":"b"%s}]}}}`
	limits := documentBudget(t, fmt.Sprintf(chain, `,"condition":"ready"`))
	if limits.CommandSeconds != 980 || limits.TransactionSeconds != 4320 {
		t.Fatalf("chain budget %+v lost the dependency-derived cost", limits)
	}
	baseline := documentBudget(t, `{"services":{"a":{"readiness":{"timeoutSeconds":100}},"b":{"readiness":{"timeoutSeconds":100}},"c":{}}}`)
	if baseline.CommandSeconds != 400 || baseline.TransactionSeconds != 2000 {
		t.Fatalf("dependency-free baseline %+v changed", baseline)
	}
	if limits.CommandSeconds <= baseline.CommandSeconds || limits.TransactionSeconds <= baseline.TransactionSeconds {
		t.Fatalf("dependencies charged nothing: %+v versus %+v", limits, baseline)
	}
	if implicit := documentBudget(t, fmt.Sprintf(chain, "")); implicit != limits {
		t.Fatalf("an omitted dependency condition changed the budget: %+v != %+v", implicit, limits)
	}
}

func TestApplyBudgetPreviousGenerationSharesTheBudget(t *testing.T) {
	root := t.TempDir()
	desired, state := filepath.Join(root, "services.yaml"), filepath.Join(root, "state.json")
	const document = `{"schemaVersion":3,"services":{"demo":{}}}`
	if err := os.WriteFile(desired, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() unitplan.Budget {
		var budget unitplan.Budget
		raw := projectionOutput(t, 0, "", "apply-budget", "--desired", desired, "--state", state)
		if err := json.Unmarshal([]byte(raw), &budget); err != nil {
			t.Fatal(raw, err)
		}
		return budget
	}
	initial := read()
	if initial.TransactionSeconds <= 300 {
		t.Fatalf("initial budget %+v is not finite and non-trivial", initial)
	}
	if err := os.WriteFile(state, []byte(`{"ownedUnits":["old.service"],"activationTimeoutSeconds":900}`), 0o600); err != nil {
		t.Fatal(err)
	}
	current := read()
	if current.TransactionSeconds <= initial.TransactionSeconds+900 || current.CommandSeconds != 900 ||
		current.DesiredSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(document))) {
		t.Fatalf("previous generation not charged: initial %+v current %+v", initial, current)
	}
	for _, broken := range []string{"services: {demo: : }\n", `{"schemaVersion":3,"services":{"demo":[]}}`} {
		if err := os.WriteFile(desired, []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		if budget := read(); budget.TransactionSeconds != appmodel.GuardLimitSeconds || budget.CommandSeconds != 900 ||
			budget.DesiredSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(broken))) {
			t.Fatalf("%s: no guard for a refused document: %+v", broken, budget)
		}
	}
	if err := os.WriteFile(state, []byte(`{"activationTimeoutSeconds":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if message := projectionOutput(t, 1, "", "apply-budget", "--desired", desired, "--state", state); !strings.Contains(message, "previous activation budget") {
		t.Fatalf("diagnostic %q", message)
	}
}

func TestChangedAuthorityIsRejectedBeforeCompilation(t *testing.T) {
	revision := strings.Repeat("a", 64)
	packet := filepath.Join(t.TempDir(), "budget.json")
	if err := checkBudgetRevision(revision, ""); err != nil {
		t.Fatalf("no packet must disable the check: %v", err)
	}
	for _, digest := range []string{strings.Repeat("0", 64), ""} {
		body, _ := json.Marshal(map[string]string{"desiredSha256": digest})
		if err := os.WriteFile(packet, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkBudgetRevision(revision, packet); err == nil || !strings.Contains(err.Error(), "changed after apply budgeting") {
			t.Fatalf("stale digest %q accepted: %v", digest, err)
		}
	}
	body, _ := json.Marshal(map[string]string{"desiredSha256": revision})
	if err := os.WriteFile(packet, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkBudgetRevision(revision, packet); err != nil {
		t.Fatalf("matching digest rejected: %v", err)
	}
	if err := checkBudgetRevision(revision, filepath.Join(filepath.Dir(packet), "missing.json")); err == nil {
		t.Fatal("a missing budget packet must fail closed")
	}
}

// TestApplyRejectsAChangedAuthorityBeforeCompiling walks the apply path with a
// budget packet that no longer matches the authority. The authority is replaced
// with a document that cannot compile, so a revision error — and not a
// compilation error — proves the ordering. The matching-packet control proves
// the replacement really does fail to compile, which keeps the ordering
// assertion discriminating.
func TestApplyRejectsAChangedAuthorityBeforeCompiling(t *testing.T) {
	root, desired, schema, effective := applyCLIFixture(t)
	platform := filepath.Join(root, "platform.json")
	if err := os.WriteFile(platform, []byte(`{"schemaVersion":1,"capabilities":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	applyArgs := []string{"apply", "--spec", desired, "--schema", schema, "--platform", platform, "--output", effective}
	const compilable = "schemaVersion: 3\nservices: {}\n"
	const uncompilable = "schemaVersion: 3\nservices:\n  b:\n    dependencies:\n    - service: ghost\n      condition: ready\n"
	state, packet := filepath.Join(root, "state.json"), filepath.Join(root, "budget.json")
	publish := func(t *testing.T, document string) {
		t.Helper()
		if err := os.WriteFile(desired, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if status := run(t.Context(), "nas-v2", []string{"apply-budget", "--desired", desired, "--state", state, "--output", packet}, nil, &stdout, &stderr); status != 0 {
			t.Fatalf("apply-budget returned %d: %s", status, &stderr)
		}
	}
	apply := func(t *testing.T) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if status := run(t.Context(), "nas-v2", applyArgs, nil, &stdout, &stderr); status != 1 {
			t.Fatalf("apply returned %d, want 1: stdout %q stderr %q", status, &stdout, &stderr)
		}
		if stdout.Len() != 0 {
			t.Fatalf("a failed apply wrote to stdout: %q", &stdout)
		}
		if _, err := os.Stat(effective); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a failed apply published a projection: %v", err)
		}
		return stderr.String()
	}
	publish(t, compilable)
	if err := os.WriteFile(desired, []byte(uncompilable), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_V2_APPLY_BUDGET", packet)
	if message := apply(t); !strings.Contains(message, "changed after apply budgeting") {
		t.Fatalf("stale authority reached compilation: %q", message)
	}
	publish(t, uncompilable)
	if message := apply(t); strings.Contains(message, "changed after apply budgeting") {
		t.Fatalf("matching packet did not reach compilation: %q", message)
	}
	if err := os.WriteFile(desired, []byte(compilable), 0o600); err != nil {
		t.Fatal(err)
	}
	publish(t, compilable)
	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), "nas-v2", applyArgs, nil, &stdout, &stderr); status != 0 {
		t.Fatalf("a matching packet refused a compilable authority: %d %s", status, &stderr)
	}
	if _, err := os.Stat(effective); err != nil {
		t.Fatal(err)
	}
}
