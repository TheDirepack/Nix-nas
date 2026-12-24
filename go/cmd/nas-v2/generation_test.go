package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func TestGenerationNameSlots(t *testing.T) {
	for _, revision := range []string{strings.Repeat("a", 40), strings.Repeat("b", 64)} {
		for slot := 1; slot <= maxGenerationSlot; slot++ {
			name := generationName(revision, slot)
			gotRevision, gotSlot, ok := parseGenerationName(name)
			if !ok || gotRevision != revision || gotSlot != slot {
				t.Errorf("generation name %q did not round trip", name)
			}
		}
		for _, suffix := range []string{"-0", "-1", "-01", "-1x", "-10000", "-", "-02", "--2", "-+2"} {
			if _, _, ok := parseGenerationName(revision + suffix); ok {
				t.Errorf("accepted invalid generation slot %q", suffix)
			}
		}
	}
	if _, _, ok := parseGenerationName("not-a-generation"); ok {
		t.Error("accepted invalid generation revision")
	}
}

func TestGenerationFailedSealSyncPreservesSelection(t *testing.T) {
	runtime := t.TempDir()
	root := filepath.Join(runtime, "generations")
	current := filepath.Join(runtime, "current")
	selected, err := reserveGeneration(root, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(selected, current); err != nil {
		t.Fatal(err)
	}
	revision := strings.Repeat("b", 40)
	candidate, err := reserveGeneration(root, revision)
	if err != nil {
		t.Fatal(err)
	}
	write := filepath.Join(candidate, "projection")
	if err := os.WriteFile(write, []byte("version 2"), 0o600); err != nil {
		t.Fatal(err)
	}
	publication := generationPublication{
		Generation: candidate, Root: root, Current: current,
		ExpectedRevision: revision, DesiredRevision: revision,
	}
	failed := errors.New("injected directory sync failure")
	_, err = publication.publish(func(path string) error {
		if path != root {
			t.Errorf("first sync path = %q", path)
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("publication did not return sync error: %v", err)
	}
	info, err := os.Stat(write)
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("candidate was not sealed: %v, %v", info, err)
	}
	if err := discardGeneration(candidate, current); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(candidate); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("discard did not remove the sealed candidate: %v", err)
	}
	if got, err := os.Readlink(current); err != nil || got != selected {
		t.Fatalf("selected generation = %q, %v", got, err)
	}
}

func TestGenerationSealRejectsSharedOrLinkedFile(t *testing.T) {
	parent := t.TempDir()
	external := filepath.Join(parent, "outside")
	if err := os.WriteFile(external, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]func(string, string) error{"symlink": os.Symlink, "hardlink": os.Link} {
		t.Run(name, func(t *testing.T) {
			tree := t.TempDir()
			if err := link(external, filepath.Join(tree, "projection")); err != nil {
				t.Fatal(err)
			}
			if err := sealGeneration(tree, -1); err == nil {
				t.Fatal("seal accepted a link to an external projection")
			}
			if info, err := os.Stat(external); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("external mode changed: %v, %v", info, err)
			}
		})
	}
}

func TestGenerationSelectionBoundaries(t *testing.T) {
	for _, stage := range []string{"authority changed", "selection renamed"} {
		t.Run(stage, func(t *testing.T) {
			runtime := t.TempDir()
			root, current := filepath.Join(runtime, "generations"), filepath.Join(runtime, "current")
			old, err := reserveGeneration(root, strings.Repeat("a", 40))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(old, current); err != nil {
				t.Fatal(err)
			}
			revision := strings.Repeat("b", 40)
			candidate, err := reserveGeneration(root, revision)
			if err != nil {
				t.Fatal(err)
			}
			publication := generationPublication{Generation: candidate, Root: root, Current: current,
				ExpectedRevision: revision, DesiredRevision: revision}
			failure := errors.New("injected publication failure")
			_, err = publication.publishChecked(func(path string) error {
				if path == runtime && stage == "selection renamed" {
					return failure
				}
				return nil
			}, func() error {
				if stage == "authority changed" {
					return failure
				}
				return nil
			})
			if !errors.Is(err, failure) {
				t.Fatalf("publish error = %v", err)
			}
			wantCurrent := old
			if stage == "selection renamed" {
				wantCurrent = candidate
				if !outcome.IsCommitted(err) {
					t.Fatalf("error does not distinguish a visible selection: %v", err)
				}
				if err := discardGeneration(candidate, current); err == nil {
					t.Fatal("discard accepted the newly selected generation")
				}
			}
			if got, err := selectedGeneration(current, true); err != nil || got != wantCurrent {
				t.Fatalf("current = %q, %v; want %q", got, err, wantCurrent)
			}
		})
	}
}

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
	options := defaultManagedApply()
	options.spec, options.schema, options.platform, options.output.effective = desired, schema, platform, effective
	runtime := filepath.Dir(effective)
	current, applied := filepath.Join(runtime, "current"), filepath.Join(runtime, appliedLinkName)
	apply := func() (string, string) {
		t.Helper()
		var stderr bytes.Buffer
		if err := options.run(t.Context(), &stderr); err != nil {
			t.Fatal(err)
		}
		selected, err := selectedGeneration(current, true)
		if err != nil {
			t.Fatal(err)
		}
		return selected, stderr.String()
	}
	first, _ := apply()
	if err := statefile.ReplaceLink(applied, first, nascommon.FsyncDirectory); err != nil {
		t.Fatal(err)
	}

	options.syncDirectory = func(path string) error {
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
	options.syncDirectory = nascommon.FsyncDirectory
	if err := os.WriteFile(desired, []byte("schemaVersion: 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if err := options.run(t.Context(), &stderr); err == nil {
		t.Fatal("applied an invalid desired state")
	}
	if selected, err := selectedGeneration(current, true); err != nil || selected != first ||
		!strings.Contains(stderr.String(), "selected the last applied generation") {
		t.Fatalf("selected %s, want %s: %v: %s", selected, first, err, &stderr)
	}
}
