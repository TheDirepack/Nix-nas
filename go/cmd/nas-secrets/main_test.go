package main

import (
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/nassecrets"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"slices"
	"testing"
)

func TestCoordinationForwardsTerminationOnlyForBrowserActivation(t *testing.T) {
	for _, name := range []string{"activate-stdin", "activate-stdin-report", "activate", "activate-setup-stdin"} {
		got := coordinatorArgs("/runner", "/nas-secrets", name)
		want := []string{"/runner", "--action", "nas-secrets:" + name, "--class", "secrets", "--class", "runtime"}
		if name == "activate-stdin" || name == "activate-stdin-report" {
			want = append(want, "--forward-termination")
		}
		want = append(want, "--", "/nas-secrets", name)
		if !slices.Equal(want, got) {
			t.Fatalf("%s: got %q want %q", name, got, want)
		}
	}
}

func TestCoordinatorComesOnlyFromPinnedSettings(t *testing.T) {
	t.Setenv("NAS_OPERATION_RUNNER", "/bin/true")
	t.Setenv("NAS_OPERATION_COORDINATION_TOKEN", "0123456789abcdef0123456789abcdef")
	settings := &config.Settings{OperationRunner: syspath.MustAbs("/nonexistent/nas-operation-run")}
	if code, done := enterCoordinator(settings, "activate"); !done || code != nassecrets.ExitFailure {
		t.Fatalf("an environment coordinator replaced the pinned one: %v %v", code, done)
	}
}
