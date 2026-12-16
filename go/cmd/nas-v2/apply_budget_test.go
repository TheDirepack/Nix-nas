package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func documentBudget(t *testing.T, document string) applyBudget {
	t.Helper()
	var budget applyBudget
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
	projectionOutput(t, 1, `{"document":{"services":[]},"previous":{}}`, "apply-budget", "--document-stdin")
}

func TestApplyBudgetOrderedGatesAndSequentialOwnersFit(t *testing.T) {
	const chain = `{"services":{"a":{"readiness":{"timeoutSeconds":100}},` +
		`"b":{"readiness":{"timeoutSeconds":100},"dependencies":[{"service":"a","condition":"ready"}]},` +
		`"c":{"dependencies":[{"service":"b"%s}]}}}`
	limits := documentBudget(t, fmt.Sprintf(chain, `,"condition":"ready"`))
	if limits.CommandSeconds <= 200 || limits.TransactionSeconds <= 400 {
		t.Fatalf("budget %+v does not cover two sequential readiness gates", limits)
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
	read := func() applyBudget {
		var budget applyBudget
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
	if err := os.WriteFile(state, []byte(`{"activationTimeoutSeconds":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if message := projectionOutput(t, 1, "", "apply-budget", "--desired", desired, "--state", state); !strings.Contains(message, "previous activation budget") {
		t.Fatalf("diagnostic %q", message)
	}
}

func TestChangedAuthorityIsRejectedBeforeCompilation(t *testing.T) {
	raw := []byte(`{"schemaVersion":3,"services":{}}`)
	packet := filepath.Join(t.TempDir(), "budget.json")
	if err := checkBudgetRevision(raw, ""); err != nil {
		t.Fatalf("no packet must disable the check: %v", err)
	}
	for _, digest := range []string{strings.Repeat("0", 64), ""} {
		body, _ := json.Marshal(map[string]string{"desiredSha256": digest})
		if err := os.WriteFile(packet, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkBudgetRevision(raw, packet); err == nil || !strings.Contains(err.Error(), "changed after apply budgeting") {
			t.Fatalf("stale digest %q accepted: %v", digest, err)
		}
	}
	body, _ := json.Marshal(map[string]string{"desiredSha256": desiredRevision(raw)})
	if err := os.WriteFile(packet, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkBudgetRevision(raw, packet); err != nil {
		t.Fatalf("matching digest rejected: %v", err)
	}
	if err := checkBudgetRevision(raw, filepath.Join(filepath.Dir(packet), "missing.json")); err == nil {
		t.Fatal("a missing budget packet must fail closed")
	}
}
