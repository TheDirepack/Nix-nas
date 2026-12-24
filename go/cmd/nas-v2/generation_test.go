package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// A sync that fails after the rename leaves a complete selection. The apply
// must keep it, say so, and leave the last applied generation to the next one.
func TestApplyKeepsASelectionThatIsNotSyncedAndStartsFromTheLastApplied(t *testing.T) {
	root, desired, schema, effective := applyCLIFixture(t)
	if err := os.WriteFile(desired, []byte("schemaVersion: 3\nservices: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	platform := filepath.Join(root, "platform.json")
	if err := os.WriteFile(platform, []byte(`{"schemaVersion":1,"capabilities":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	options := apply.Installed()
	options.Spec, options.Schema, options.Platform, options.Output.Effective = desired, schema, platform, effective
	runtime := filepath.Dir(effective)
	current, applied := filepath.Join(runtime, "current"), filepath.Join(runtime, generation.AppliedLink)
	apply := func() (string, string) {
		t.Helper()
		var stderr bytes.Buffer
		if err := options.Run(t.Context(), &stderr); err != nil {
			t.Fatal(err)
		}
		selected, err := generation.Selected(current, true)
		if err != nil {
			t.Fatal(err)
		}
		return selected, stderr.String()
	}
	first, _ := apply()
	if err := statefile.ReplaceLink(applied, first, nascommon.FsyncDirectory); err != nil {
		t.Fatal(err)
	}

	options.SyncDirectory = func(path string) error {
		if path == runtime {
			return errors.New("injected sync failure")
		}
		return nil
	}
	second, report := apply()
	if second == first || !strings.Contains(report, "is in place, but") || !strings.Contains(report, "injected sync failure") {
		t.Fatalf("selected %s after %s: %s", second, first, report)
	}

	// The second apply was never confirmed, as after a crash of the unit.
	options.SyncDirectory = nascommon.FsyncDirectory
	if err := os.WriteFile(desired, []byte("schemaVersion: 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if err := options.Run(t.Context(), &stderr); err == nil {
		t.Fatal("applied an invalid desired state")
	}
	if selected, err := generation.Selected(current, true); err != nil || selected != first ||
		!strings.Contains(stderr.String(), "selected the last applied generation") {
		t.Fatalf("selected %s, want %s: %v: %s", selected, first, err, &stderr)
	}
}
