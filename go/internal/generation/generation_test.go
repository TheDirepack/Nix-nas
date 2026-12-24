package generation

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func TestGenerationNameSlots(t *testing.T) {
	for _, revision := range []string{strings.Repeat("a", 40), strings.Repeat("b", 64)} {
		for slot := 1; slot <= maxGenerationSlot; slot++ {
			name := name(revision, slot)
			gotRevision, gotSlot, ok := ParseName(name)
			if !ok || gotRevision != revision || gotSlot != slot {
				t.Errorf("generation name %q did not round trip", name)
			}
		}
		for _, suffix := range []string{"-0", "-1", "-01", "-1x", "-10000", "-", "-02", "--2", "-+2"} {
			if _, _, ok := ParseName(revision + suffix); ok {
				t.Errorf("accepted invalid generation slot %q", suffix)
			}
		}
	}
	if _, _, ok := ParseName("not-a-generation"); ok {
		t.Error("accepted invalid generation revision")
	}
}

func TestGenerationFailedSealSyncPreservesSelection(t *testing.T) {
	runtime := t.TempDir()
	root := filepath.Join(runtime, "generations")
	current := filepath.Join(runtime, "current")
	selected, err := Reserve(root, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(selected, current); err != nil {
		t.Fatal(err)
	}
	revision := strings.Repeat("b", 40)
	candidate, err := Reserve(root, revision)
	if err != nil {
		t.Fatal(err)
	}
	write := filepath.Join(candidate, "projection")
	if err := os.WriteFile(write, []byte("version 2"), 0o600); err != nil {
		t.Fatal(err)
	}
	publication := Publication{
		Generation: candidate, Root: root, Current: current,
		ExpectedRevision: revision, DesiredRevision: revision,
	}
	failed := errors.New("injected directory sync failure")
	_, err = publication.Publish(func(path string) error {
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
	if err := Discard(candidate, current); err != nil {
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
			if err := Seal(tree, -1); err == nil {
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
			old, err := Reserve(root, strings.Repeat("a", 40))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(old, current); err != nil {
				t.Fatal(err)
			}
			revision := strings.Repeat("b", 40)
			candidate, err := Reserve(root, revision)
			if err != nil {
				t.Fatal(err)
			}
			publication := Publication{Generation: candidate, Root: root, Current: current,
				ExpectedRevision: revision, DesiredRevision: revision}
			failure := errors.New("injected publication failure")
			_, err = publication.PublishChecked(func(path string) error {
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
				if err := Discard(candidate, current); err == nil {
					t.Fatal("discard accepted the newly selected generation")
				}
			}
			if got, err := Selected(current, true); err != nil || got != wantCurrent {
				t.Fatalf("current = %q, %v; want %q", got, err, wantCurrent)
			}
		})
	}
}

func TestPruneKeepsTheGenerationOfLiveUnits(t *testing.T) {
	root := t.TempDir()
	generations := filepath.Join(root, "generations")
	for _, letter := range []string{"a", "b", "c", "d"} {
		if err := os.MkdirAll(filepath.Join(generations, strings.Repeat(letter, 40)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(root, "current")
	if err := os.Symlink(filepath.Join(generations, strings.Repeat("d", 40)), current); err != nil {
		t.Fatal(err)
	}
	live := strings.Repeat("a", 40)
	state := &unitplan.State{QuadletLinks: map[string]string{"x.container": filepath.Join(generations, live, "systemd/quadlet/x.container")}}
	removed, err := Prune(generations, current, 1, state.GenerationsInUse(generations))
	if err != nil || len(removed) != 2 || slices.Contains(removed, filepath.Join(generations, live)) {
		t.Fatalf("removed %q (%v)", removed, err)
	}
}
