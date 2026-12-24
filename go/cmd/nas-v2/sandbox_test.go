package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func withTmpfs(path, size string) appmodel.Sandbox {
	var sandbox appmodel.Sandbox
	sandbox.Tmpfs = append(sandbox.Tmpfs, struct {
		Path      string
		SizeBytes json.Number
	}{Path: path, SizeBytes: json.Number(size)})
	return sandbox
}

func TestSandboxRejectsMountOptionInjectionAndHostRoots(t *testing.T) {
	for name, sandbox := range map[string]appmodel.Sandbox{
		"tmpfs option injection": withTmpfs("/var/tmp:exec,suid,dev,mode=4777", ""),
		"tmpfs relative":         withTmpfs("var/tmp", ""),
		"tmpfs root":             withTmpfs("/", ""),
		"tmpfs control plane":    withTmpfs("/run/nas-control", ""),
		"writable root":          {WritablePaths: []string{"/"}},
		"writable control plane": {WritablePaths: []string{"/var/lib/nas-control/apps"}},
		"writable colon":         {WritablePaths: []string{"/srv/app:ro"}},
		"writable traversal":     {WritablePaths: []string{"/srv/../etc"}},
	} {
		if _, err := sandboxDirectives(sandbox); err == nil {
			t.Errorf("%s: systemd sandbox accepted an unsafe path", name)
		}
		if _, err := sessionSandboxArgs(sandbox, true); err == nil {
			t.Errorf("%s: OCI sandbox accepted an unsafe path", name)
		}
		if _, err := quadletSandboxLines(sandbox, true); err == nil {
			t.Errorf("%s: Quadlet sandbox accepted an unsafe path", name)
		}
	}
}

func TestSandboxRendersSafeTmpfsAndWritablePaths(t *testing.T) {
	sandbox := withTmpfs("/var/tmp", "67108864")
	sandbox.WritablePaths = []string{"/srv/app/data"}
	lines, err := sandboxDirectives(sandbox)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`TemporaryFileSystem="/var/tmp:size=67108864"`, `ReadWritePaths="/srv/app/data"`} {
		if !slices.Contains(lines, expected) {
			t.Errorf("missing %q in %v", expected, lines)
		}
	}
	args, err := sessionSandboxArgs(withTmpfs("/var/tmp", "67108864"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--tmpfs") || !slices.Contains(args, "/var/tmp:size=67108864") {
		t.Fatalf("OCI tmpfs was not rendered: %v", args)
	}
	quadlet, err := quadletSandboxLines(withTmpfs("/var/tmp", "67108864"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(quadlet, func(line string) bool {
		return strings.HasPrefix(line, "Tmpfs=") && strings.Contains(line, "/var/tmp:size=67108864")
	}) {
		t.Fatalf("Quadlet tmpfs was not rendered: %v", quadlet)
	}
}
