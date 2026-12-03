package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
