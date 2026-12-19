package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestMulticallRejectsUnknownCommandsAndApplets(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{"/bin/nas-v2", []string{"--help"}, 0},
		{"/bin/nas-v2", []string{"apply-worker"}, 2},
		{"/bin/nas-v2", []string{"exec-runner", "--help"}, 0},
		{"/bin/nas-v2", []string{"readiness", "--help"}, 0},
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
		if got := defaultManagedApply().spec; got != tc.want {
			t.Errorf("reconcile authority = %q, want %q", got, tc.want)
		}
	}
}

func TestCLIRejectsConflictingPlatformFlags(t *testing.T) {
	for _, command := range []string{"validate", "effective", "plan", "apply"} {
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

func applyCLIFixture(t *testing.T) (root, desired, schema, effective string) {
	t.Helper()
	root = t.TempDir()
	policy := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	truePath := v2TestExecutable(t, "true")
	runtime := filepath.Join(root, "runtime")
	if err := os.Mkdir(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	desired = filepath.Join(root, "services.yaml")
	schema = v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json")
	effective = filepath.Join(runtime, "selected-effective.json")
	for key, value := range map[string]string{
		"NAS_V2_DESIRED":                 filepath.Join(root, "inherited-services.yaml"),
		"NAS_V2_SCHEMA":                  filepath.Join(root, "inherited-schema.json"),
		"NAS_V2_PLATFORM":                "",
		"NAS_V2_APP_ROOT":                filepath.Join(root, "apps"),
		"NAS_V2_EFFECTIVE":               filepath.Join(runtime, "inherited-effective.json"),
		"NAS_V2_PLAN":                    filepath.Join(runtime, "plan.json"),
		"NAS_V2_CADDY":                   filepath.Join(runtime, "caddy-managed.conf"),
		"NAS_V2_PORTAL":                  filepath.Join(runtime, "portal.json"),
		"NAS_V2_SYSTEMD":                 filepath.Join(runtime, "systemd"),
		"NAS_V2_BACKUP_INVENTORY":        filepath.Join(runtime, "backup-resources.json"),
		"NAS_V2_RESTIC_PATHS":            filepath.Join(runtime, "restic-v2-paths"),
		"NAS_V2_FIREWALLD":               filepath.Join(runtime, "firewalld"),
		"NAS_V2_FIREWALLD_ENABLED":       "0",
		"NAS_V2_HISTORY_REPOSITORY":      "",
		"NAS_V2_GENERATION_READER_GROUP": "",
		"NAS_V2_APPLY_BUDGET":            "",
		"NAS_V2_CADDY_BIN":               truePath,
		"NAS_V2_IDENTITY_HEADERS":        filepath.Join(policy, "identity-headers.json"),
		"NAS_V2_PROBE_POLICY":            filepath.Join(policy, "proxy-probes.caddy"),
		"NAS_V2_SYSTEMD_ANALYZE_BIN":     truePath,
		"NAS_V2_SYSTEMCTL_BIN":           truePath,
	} {
		t.Setenv(key, value)
	}
	return root, desired, schema, effective
}

func TestApplyCLIUsesExplicitAuthorityAndProjectionOptions(t *testing.T) {
	root, desired, schema, effective := applyCLIFixture(t)
	if err := os.WriteFile(desired, []byte("schemaVersion: 3\nservices: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	platform := filepath.Join(root, "platform.json")
	if err := os.WriteFile(platform, []byte(`{"schemaVersion":1,"capabilities":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inherited := filepath.Join(root, "inherited-platform.json")
	if err := os.WriteFile(inherited, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_V2_PLATFORM", inherited)

	t.Run("apply refuses a missing platform inventory", func(t *testing.T) {
		for _, args := range [][]string{
			{"apply", "--spec", desired, "--schema", schema, "--no-platform", "--output", effective},
			{"apply", "--spec", desired, "--schema", schema, "--output", effective + ".other"},
		} {
			t.Setenv("NAS_V2_PLATFORM", filepath.Join(root, "absent-platform.json"))
			var stdout, stderr bytes.Buffer
			if status := run(t.Context(), "nas-v2", args, nil, &stdout, &stderr); status != 2 || !strings.Contains(stderr.String(), "requires a platform capability inventory") {
				t.Fatalf("%v: status %d, stdout %q, stderr %q", args, status, &stdout, &stderr)
			}
		}
		if _, err := os.Stat(effective); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a refused apply wrote a projection: %v", err)
		}
		t.Setenv("NAS_V2_PLATFORM", inherited)
	})

	t.Run("no inherited platform", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		args := []string{"apply", "--spec", desired, "--schema", schema, "--platform", platform, "--output", effective}
		if status := run(t.Context(), "nas-v2", args, nil, &stdout, &stderr); status != 0 {
			t.Fatalf("apply returned %d: %s", status, &stderr)
		}
		var result struct {
			OK      bool
			Command string
			Spec    string
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || !result.OK || result.Command != "apply" || result.Spec != desired {
			t.Fatalf("unexpected apply result %s: %v", &stdout, err)
		}
		if _, err := os.Stat(effective); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(os.Getenv("NAS_V2_EFFECTIVE")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("inherited output was used: %v", err)
		}
		if got := os.Getenv("NAS_V2_PLATFORM"); got != inherited {
			t.Fatalf("apply altered platform environment: %q", got)
		}
	})

	t.Run("history and explicit platform", func(t *testing.T) {
		git, err := exec.LookPath("git")
		if err != nil {
			t.Skip("Git is required for history publication")
		}
		t.Setenv("NAS_V2_GIT_BIN", filepath.Join(root, "inherited-git"))
		history := filepath.Join(root, "history.git")
		var stdout, stderr bytes.Buffer
		args := []string{"apply", "--spec", desired, "--schema", schema, "--platform", platform,
			"--output", effective, "--history-repository", history, "--git-bin", git}
		if status := run(t.Context(), "nas-v2", args, nil, &stdout, &stderr); status != 0 {
			t.Fatalf("apply returned %d: %s", status, &stderr)
		}
		if _, err := os.Stat(filepath.Join(history, "HEAD")); err != nil {
			t.Fatal(err)
		}
		current := filepath.Join(filepath.Dir(effective), "current")
		generation, err := filepath.EvalSymlinks(current)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			err := filepath.WalkDir(generation, func(path string, entry fs.DirEntry, err error) error {
				if err == nil && entry.IsDir() {
					return os.Chmod(path, 0o700)
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	})
}

func TestFailedApplyCLIProducesNoSuccessOrProjection(t *testing.T) {
	for _, tc := range []struct {
		name, document, platform string
	}{
		{"invalid YAML", "schemaVersion: 3\nservices: [\n", ""},
		{"invalid schema", "schemaVersion: 3\nservices: []\n", ""},
		{"missing platform", "schemaVersion: 3\nservices: {}\n", "missing-platform.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, desired, schema, effective := applyCLIFixture(t)
			if err := os.WriteFile(desired, []byte(tc.document), 0o600); err != nil {
				t.Fatal(err)
			}
			inventory := "platform.json"
			if tc.platform != "" {
				inventory = tc.platform
			} else if err := os.WriteFile(filepath.Join(root, inventory), []byte(`{"schemaVersion":1,"capabilities":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"apply", "--spec", desired, "--schema", schema, "--output", effective, "--platform", filepath.Join(root, inventory)}
			var stdout, stderr bytes.Buffer
			status := run(t.Context(), "nas-v2", args, nil, &stdout, &stderr)
			if status != 1 || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "V2 reconcile failed: ") {
				t.Fatalf("status = %d, output = %q, diagnostics = %q", status, &stdout, &stderr)
			}
			if tc.platform != "" && !strings.Contains(stderr.String(), "unable to read platform capability inventory") {
				t.Fatalf("missing platform diagnostic: %s", &stderr)
			}
			if _, err := os.Stat(effective); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("apply wrote a projection: %v", err)
			}
		})
	}
}

func TestCompilerChecksPlatformInventoryShape(t *testing.T) {
	root, _, schema, _ := applyCLIFixture(t)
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

func TestApplyCLIUsesConfiguredFirewalldAndPlatformParent(t *testing.T) {
	root, desired, schema, effective := applyCLIFixture(t)
	if err := os.WriteFile(desired, []byte("schemaVersion: 3\nservices: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	firewall := filepath.Join(root, "missing-parent", "firewall")
	t.Setenv("NAS_V2_FIREWALLD", firewall)
	t.Setenv("NAS_V2_LAN_ZONE", "fixture-lan")
	t.Setenv("NAS_V2_VLAN_PARENT", "eno2")
	for _, enabled := range []string{"0", "1"} {
		t.Run(enabled, func(t *testing.T) {
			t.Setenv("NAS_V2_FIREWALLD_ENABLED", enabled)
			options := defaultManagedApply()
			if options.vlanParent != "eno2" || options.lanZone != "fixture-lan" || options.output.firewalld != firewall {
				t.Fatalf("configuration merged unexpected host settings: %+v", options)
			}
			var stdout, stderr bytes.Buffer
			platform := filepath.Join(root, "platform.json")
			if err := os.WriteFile(platform, []byte(`{"schemaVersion":1,"capabilities":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"apply", "--spec", desired, "--schema", schema, "--output", effective, "--platform", platform}
			if status := run(t.Context(), "nas-v2", args, nil, &stdout, &stderr); status != 0 {
				t.Fatalf("apply returned %d: %s", status, &stderr)
			}
			raw, err := os.ReadFile(filepath.Join(firewall, "manifest.json"))
			if enabled == "0" && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("disabled firewall published a manifest: %s, %v", raw, err)
			}
			if enabled == "1" && err != nil {
				t.Fatalf("enabled firewall did not publish into a newly created directory: %v", err)
			}
		})
	}
}

func TestApplyCLIRejectsLegacyPositionalAuthority(t *testing.T) {
	var stdout, stderr bytes.Buffer
	status := run(t.Context(), "nas-v2", []string{"apply", "/unselected/services.yaml"}, nil, &stdout, &stderr)
	if status != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "takes only options") {
		t.Fatalf("unexpected treatment of positional authority: %d, %s, %s", status, &stdout, &stderr)
	}
}

func TestWaitForPollHonorsIntervalAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		waitForPoll(t.Context(), 500*time.Millisecond)
		if elapsed := time.Since(start); elapsed != 500*time.Millisecond {
			t.Fatalf("interval elapsed %v", elapsed)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		start = time.Now()
		waitForPoll(ctx, time.Minute)
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("cancellation elapsed %v", elapsed)
		}
	})
}
