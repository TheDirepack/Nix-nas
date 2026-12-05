package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMulticallRejectsUnknownCommandsAndApplets(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{"/bin/nas-v2", []string{"--help"}, 0},
		{"/bin/nas-v2", []string{"apply-worker"}, 2},
		{"/bin/nas-v2", []string{"exec-runner", "--help"}, 2},
		{"/bin/nas-v2", []string{"readiness", "--help"}, 2},
		{"/bin/nas-v2-apply-worker", nil, 2},
		{"/bin/nas-v2-apply-worker", []string{"readiness", "--help"}, 2},
		{"/bin/unknown", nil, 2},
	} {
		var stdout, stderr bytes.Buffer
		got := run(context.Background(), test.name, test.args, strings.NewReader(`{"bundle":{}}`), &stdout, &stderr)
		if got != test.want {
			t.Errorf("%s %v returned %d, want %d: %s", test.name, test.args, got, test.want, stderr.String())
		}
		if len(test.args) == 1 && test.args[0] == "--help" && !strings.HasPrefix(stdout.String(), "usage: nas-v2 ") {
			t.Errorf("unexpected help: %q", stdout.String())
		}
	}
}

func TestCLIUsesDesiredAuthorityPrecedence(t *testing.T) {
	for _, tc := range []struct {
		desired, legacy, want string
	}{
		{"/authoritative/services.yaml", "/legacy/services.yaml", "/authoritative/services.yaml"},
		{"", "/legacy/services.yaml", "/legacy/services.yaml"},
		{"", "", "/var/lib/nas-control/services.yaml"},
	} {
		t.Setenv("NAS_V2_DESIRED", tc.desired)
		t.Setenv("NAS_V2_SPEC", tc.legacy)
		if got := initialOfflineOptions().spec; got != tc.want {
			t.Errorf("offline authority = %q, want %q", got, tc.want)
		}
	}
}

func TestCLIRejectsConflictingPlatformFlags(t *testing.T) {
	for _, command := range []string{"validate", "effective", "plan"} {
		t.Run(command, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			status := run(t.Context(), "nas-v2", []string{command, "--platform", "/missing.json", "--no-platform"}, nil, &stdout, &stderr)
			if status != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "mutually exclusive") {
				t.Fatalf("status = %d, output = %q, diagnostics = %q", status, &stdout, &stderr)
			}
		})
	}
}

func v2TestFixturePath(t *testing.T, variable, relative string) string {
	t.Helper()
	if path := os.Getenv(variable); path != "" {
		return path
	}
	path, err := filepath.Abs(filepath.Join("../../..", relative))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func v2TestExecutable(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompilerChecksPlatformInventoryShape(t *testing.T) {
	root := t.TempDir()
	schema := v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json")
	for _, tc := range []struct {
		name, inventory string
		want            int
	}{
		{"capability inventory", `{"schemaVersion":1,"capabilities":{"kvm":true},"devices":[{"path":"/dev/dri/card0"}]}`, 0},
		{"invalid version", `{"schemaVersion":2,"capabilities":{}}`, 2},
		{"missing capabilities", `{"schemaVersion":1}`, 2},
		{"invalid accelerator inventory", `{"schemaVersion":1,"capabilities":{},"accelerators":[]}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platform := filepath.Join(root, "platform.json")
			if err := os.WriteFile(platform, []byte(tc.inventory), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"compile-snapshot", "--schema", schema, "--platform", platform}
			var stdout, stderr bytes.Buffer
			input := strings.NewReader("schemaVersion: 3\nservices: {}\n")
			if status := run(t.Context(), "nas-v2", args, input, &stdout, &stderr); status != tc.want {
				t.Fatalf("compile returned %d, want %d: %s", status, tc.want, &stderr)
			}
		})
	}
}
