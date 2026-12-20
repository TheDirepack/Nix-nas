package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlueprintConvergenceTracksSelectedGeneration(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "convergence.json")
	current := filepath.Join(root, "current")
	first, next := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, name := range []string{first, next} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(first, current); err != nil {
		t.Fatal(err)
	}
	if got := blueprintConvergenceStatus(state, current)["outcome"]; got != "unobserved" {
		t.Fatalf("initial outcome = %v", got)
	}
	for _, observation := range []blueprintConvergence{
		{Generation: first, Attempt: 1, Outcome: "retrying"},
		{Generation: first, Attempt: 2, Outcome: "applying"},
		{Generation: first, Attempt: 2, Outcome: "converged"},
	} {
		phase := ""
		if observation.Outcome == "retrying" {
			phase = "import"
		}
		if err := recordBlueprintConvergence(state, observation, phase, 17); err != nil {
			t.Fatal(err)
		}
	}
	report := blueprintConvergenceStatus(state, current)
	got, ok := report["observation"].(*blueprintConvergence)
	if !ok || report["outcome"] != "converged" || got.LastError != "import (exit 17)" || got.UpdatedAt == "" {
		t.Fatalf("convergence report = %+v", report)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(next, current); err != nil {
		t.Fatal(err)
	}
	if report := blueprintConvergenceStatus(state, current); report["current"] != false || report["outcome"] != "generation-not-observed" {
		t.Fatalf("stale convergence was reported as current: %+v", report)
	}
	if err := recordBlueprintConvergence(state, blueprintConvergence{Generation: next, Attempt: 3, Outcome: "exhausted"}, "import", 23); err != nil {
		t.Fatal(err)
	}
	if report := blueprintConvergenceStatus(state, current); report["current"] != true || report["outcome"] != "exhausted" {
		t.Fatalf("retry exhaustion missing from current status: %+v", report)
	}
}
