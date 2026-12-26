package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
)

// Every preset must work as it is, and beside every other preset. The real
// Quadlet, systemd and Caddy validators check it wherever they are installed.
func TestPresetsApplyTogether(t *testing.T) {
	presets := v2TestFixturePath(t, "NAS_V2_TEST_PRESETS", "presets")
	documents, err := filepath.Glob(filepath.Join(presets, "*", "service.yaml"))
	if err != nil || len(documents) == 0 {
		t.Fatalf("no preset in %s: %v", presets, err)
	}
	options, effective := projectedAppliance(t, func(desired, root string) error {
		if err := os.Mkdir(desired, 0o700); err != nil {
			return err
		}
		for _, document := range documents {
			source := filepath.Dir(document)
			app := filepath.Base(source)
			raw, err := os.ReadFile(document)
			err = errors.Join(err, os.WriteFile(filepath.Join(desired, app+".yaml"), raw, 0o600),
				os.CopyFS(filepath.Join(root, "apps", app), os.DirFS(source)))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if _, err := apply.Files(t.Context(), options, effective); err != nil {
		t.Fatal(err)
	}
	services := effective["services"].(map[string]any)
	for _, document := range documents {
		app := filepath.Base(filepath.Dir(document))
		if err := presetFaults(filepath.Dir(document), services[app]); err != nil {
			t.Errorf("%s: %v", app, err)
		}
	}
}

var pinnedImage = regexp.MustCompile(`image: "?[a-z0-9.-]+\.[a-z]+/[^@ ]+:[^@ ]+@sha256:[0-9a-f]{64}`)

// presetFaults checks what an ordinary application may leave out: the NAS can
// update a preset, and everybody gets the images that its author tried.
func presetFaults(directory string, service any) error {
	fields, _ := service.(map[string]any)
	if fields == nil {
		return errors.New("the preset must have an application with the name of its directory")
	}
	var faults []error
	if fields["readiness"] == nil {
		faults = append(faults, errors.New("without a readiness check it cannot be updated"))
	}
	for _, name := range []string{"service.yaml", "compose.yaml"} {
		raw, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			if name == "service.yaml" || !errors.Is(err, os.ErrNotExist) {
				faults = append(faults, err)
			}
			continue
		}
		for line := range strings.Lines(string(raw)) {
			if strings.Contains(line, "image: ") && !pinnedImage.MatchString(line) {
				faults = append(faults, fmt.Errorf("%s: name the registry, the version and the digest: %s", name, strings.TrimSpace(line)))
			}
		}
	}
	return errors.Join(faults...)
}
