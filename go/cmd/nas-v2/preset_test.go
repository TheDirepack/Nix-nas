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
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/preset"
)

// Every preset must work as it is, and beside every other preset. The real
// Quadlet, systemd and Caddy validators check it wherever they are installed.
// The repository of the presets runs this test on its own directory.
func TestPresetsApplyTogether(t *testing.T) {
	directory := v2TestFixturePath(t, "NAS_V2_TEST_PRESETS", "tests/fixtures/presets")
	paths, err := filepath.Glob(filepath.Join(directory, "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no preset in %s: %v", directory, err)
	}
	var presets []preset.Preset
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := preset.Parse(raw)
		if err != nil || parsed.ID+".yaml" != filepath.Base(path) {
			t.Fatalf("%s has the application %q: %v", path, parsed.ID, err)
		}
		presets = append(presets, parsed)
	}
	options, effective := projectedAppliance(t, func(desired, root string) error {
		err := os.Mkdir(desired, 0o700)
		for _, preset := range presets {
			source := filepath.Join(root, "apps", preset.ID)
			err = errors.Join(err, os.MkdirAll(source, 0o700),
				os.WriteFile(filepath.Join(desired, preset.ID+".yaml"), []byte(preset.Files["service.yaml"]), 0o600))
			if compose := preset.Files["compose.yaml"]; compose != "" {
				err = errors.Join(err, os.WriteFile(filepath.Join(source, "compose.yaml"), []byte(compose), 0o600))
			}
		}
		return err
	})
	if _, err := apply.Files(t.Context(), options, effective); err != nil {
		t.Fatal(err)
	}
	installer := preset.Installer{Root: "/tank", Dataset: "tank/nas", PublicHost: "nas.local", Run: emptyAppliance}
	services := effective["services"].(map[string]any)
	for _, preset := range presets {
		if _, err := installer.Review(preset); err != nil {
			t.Errorf("a NAS refuses %s: %v", preset.ID, err)
		}
		if err := presetFaults(preset, services[preset.ID]); err != nil {
			t.Errorf("%s: %v", preset.ID, err)
		}
	}
}

// emptyAppliance answers the installer with the real compiler and no applications.
func emptyAppliance(input string, argv ...string) (nascommon.CommandResult, error) {
	var stdout, stderr strings.Builder
	switch strings.Join(argv[:2], " ") {
	case "nas-v2 compile-snapshot":
		status := runOffline(argv[1], argv[2:], strings.NewReader(input), &stdout, &stderr)
		return nascommon.CommandResult{ReturnCode: status, Stdout: stdout.String(), Stderr: stderr.String()}, nil
	case "nas-managed-services-control document":
		return nascommon.CommandResult{Stdout: `{"revision": "", "split": true, "files": []}`}, nil
	case "nas-managed-services-control review-document":
		return nascommon.CommandResult{Stdout: `{"review": []}`}, nil
	}
	return nascommon.CommandResult{}, fmt.Errorf("a review does not run %s", argv)
}

var pinnedImage = regexp.MustCompile(`image: "?[a-z0-9.-]+\.[a-z]+/[^@ ]+:[^@ ]+@sha256:[0-9a-f]{64}`)

// presetFaults checks what an ordinary application may leave out: the NAS can
// update a preset, and everybody gets the images that its author tried.
func presetFaults(preset preset.Preset, service any) error {
	fields, _ := service.(map[string]any)
	if fields == nil {
		return errors.New("the preset must have an application with its own name")
	}
	var faults []error
	if fields["readiness"] == nil {
		faults = append(faults, errors.New("without a readiness check it cannot be updated"))
	}
	for _, name := range []string{"service.yaml", "compose.yaml"} {
		for line := range strings.Lines(preset.Files[name]) {
			if strings.Contains(line, "image: ") && !pinnedImage.MatchString(line) {
				faults = append(faults, fmt.Errorf("%s: name the registry, the version and the digest: %s", name, strings.TrimSpace(line)))
			}
		}
	}
	return errors.Join(faults...)
}
