package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type systemdValidationTools struct {
	analyzer, quadlet, libvirt string
}

func projectionUnit(name string) bool {
	switch filepath.Ext(name) {
	case ".service", ".timer", ".target", ".socket", ".path":
		return true
	default:
		return false
	}
}

func projectionQuadlet(name string) bool {
	switch filepath.Ext(name) {
	case ".container", ".volume", ".network", ".pod", ".kube", ".image", ".build":
		return true
	default:
		return false
	}
}

func stageValidatorFiles(dir *os.Root, files map[string][]byte) error {
	for _, path := range slices.Sorted(maps.Keys(files)) {
		name := filepath.Base(path)
		file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("generated unit conflicts with Quadlet output or another staged file: %s", name)
		}
		if err != nil {
			return err
		}
		_, err = file.Write(files[path])
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
	return nil
}

func validateQuadletSources(ctx context.Context, binary string, sources map[string][]byte, output string) (err error) {
	// @ share err
	if len(sources) == 0 {
		return nil
	}
	if binary == "" {
		return errors.New("Quadlet projection requires a Podman system generator binary")
	}
	dir, err := os.MkdirTemp("", "nas-v2-quadlet-verify-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if err := stageValidatorFiles(root, sources); err != nil {
		return err
	}
	args := []string{"--dryrun"}
	if output != "" {
		args = []string{output, output, output}
	}
	return runPinnedValidator(ctx, binary, "Podman Quadlet generator rejected projection", dir, []string{"QUADLET_UNIT_DIRS=" + dir}, args...)
}

func verifyStagedUnits(ctx context.Context, tools systemdValidationTools, units, quadlets map[string][]byte) (err error) {
	// @ share err
	if len(units) == 0 && len(quadlets) == 0 {
		return nil
	}
	dir, err := os.MkdirTemp("", "nas-v2-systemd-verify-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	// Verify readiness and activation against the units emitted by the real generator.
	if err := validateQuadletSources(ctx, tools.quadlet, quadlets, dir); err != nil {
		return err
	}
	if err := stageValidatorFiles(root, units); err != nil {
		return err
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	args := []string{"verify"}
	for _, entry := range entries {
		if !projectionUnit(entry.Name()) {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("generated unit is not a regular file: %s", entry.Name())
		}
		args = append( /*@ perm(1/2), @*/ args, filepath.Join(dir, entry.Name()))
	}
	if len(args) == 1 {
		return errors.New("Podman Quadlet generator returned no units")
	}
	return runPinnedValidator(ctx, tools.analyzer, "systemd-analyze rejected generated units", dir, nil, args...)
}

func verifySystemdProjection(ctx context.Context, tools systemdValidationTools, files map[string][]byte, quadletOnly bool) error {
	units, quadlets := map[string][]byte{}, map[string][]byte{}
	var domains []string
	for path, content := range files {
		switch {
		case projectionUnit(path):
			units[path] = content
		case projectionQuadlet(path):
			quadlets[path] = content
		case filepath.Base(filepath.Dir(path)) == "vm" && filepath.Ext(path) == ".xml":
			domains = append( /*@ perm(1/2), @*/ domains, path)
		}
	}
	if quadletOnly {
		return validateQuadletSources(ctx, tools.quadlet, quadlets, "")
	}
	if err := verifyStagedUnits(ctx, tools, units, quadlets); err != nil {
		return err
	}
	slices.Sort(domains)
	for _, path := range domains {
		if tools.libvirt == "" {
			return errors.New("VM projection requires a virt-xml-validate binary")
		}
		if err := validateNativeArtifact(ctx, tools.libvirt, "vm-validate", "", nil, files[path]); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func runSystemdValidation(ctx context.Context, args []string, input io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-validate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var tools /*@@@*/ systemdValidationTools
	flags.StringVar(&tools.analyzer, "analyzer", "", "pinned systemd-analyze executable")
	flags.StringVar(&tools.quadlet, "quadlet", "", "pinned Quadlet generator executable")
	flags.StringVar(&tools.libvirt, "libvirt", "", "pinned virt-xml-validate executable")
	quadletOnly := flags.Bool("quadlet-only", false, "validate Quadlet definitions with the generator in dry-run mode")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	if err == nil && len(raw) > maxEffectiveBytes {
		err = errors.New("generated systemd validation input exceeds its size limit")
	}
	var files /*@@@*/ map[string][]byte
	if err == nil {
		err = json.Unmarshal(raw, &files)
	}
	if err == nil && files == nil {
		err = errors.New("generated systemd validation input must be a file map")
	}
	if err == nil {
		for path := range files {
			if strings.ContainsAny(path, "\x00\n\r") {
				err = errors.New("generated systemd validation path contains a forbidden control character")
				break
			}
		}
	}
	if err == nil {
		err = verifySystemdProjection(ctx, tools, files, *quadletOnly)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
