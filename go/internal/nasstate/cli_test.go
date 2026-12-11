package nasstate

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func cliEnv(f *fixture) Getenv {
	values := map[string]string{
		"NAS_STATE_ROLLBACK_ROOT": f.cfg.RollbackRoot, "NAS_STATE_RESTORE_JOURNAL": f.cfg.RestoreJournal,
		"NAS_STATE_RUNTIME_ROOT": f.cfg.RuntimeRoot, "NAS_STATE_ALLOW_UNPRIVILEGED": "1", "NAS_STATE_SIGNING_KEY": f.cfg.SigningKeyPath,
		"NAS_STATE_EXPORT_QUIESCE": "0", "NAS_STATE_REGISTRY_JSON": *f.m.cfg.RegistryJSON,
	}
	return func(key string) (string, bool) { value, ok := values[key]; return value, ok }
}

func runCLI(env Getenv, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, env, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCommandLineExportValidateDiffAndAuthorities(t *testing.T) {
	useOperationRoot(t)
	t.Setenv("NAS_OPERATION_COORDINATION_TOKEN", "")
	f := newFixture(t, "")
	f.standard("public", "secret")
	env := cliEnv(f)
	bundle := f.path("cli.tar.gz")

	code, out, errText := runCLI(env, "export", bundle, "--include-sensitive")
	if code != 0 {
		t.Fatalf("export: %d %s", code, errText)
	}
	var exported struct {
		Complete  bool   `json:"complete"`
		Signature string `json:"signature"`
	}
	mustNotFail(t, json.Unmarshal([]byte(out), &exported))
	if !exported.Complete || len(exported.Signature) != 64 {
		t.Fatalf("export output = %s", out)
	}
	if code, _, errText = runCLI(env, "validate", bundle); code != 0 {
		t.Fatalf("validate: %d %s", code, errText)
	}
	if code, out, _ = runCLI(env, "diff", bundle); code != 0 || !strings.Contains(out, "overall: match") {
		t.Fatalf("diff: %d %s", code, out)
	}
	f.write("public.txt", "changed", 0o640)
	if code, out, _ = runCLI(env, "diff", bundle, "--json"); code != 1 {
		t.Fatalf("drift exit = %d", code)
	}
	var report DiffReport
	mustNotFail(t, json.Unmarshal([]byte(out), &report))
	if !report.Drift || len(report.Authorities) != 3 {
		t.Fatalf("report = %+v", report)
	}
	code, out, _ = runCLI(env, "authorities")
	var listed struct {
		RegistryDigest string            `json:"registryDigest"`
		Authorities    []json.RawMessage `json:"authorities"`
	}
	mustNotFail(t, json.Unmarshal([]byte(out), &listed))
	if code != 0 || len(listed.RegistryDigest) != 64 || len(listed.Authorities) != 3 {
		t.Fatalf("authorities: %d %s", code, out)
	}
	if code, _, _ = runCLI(env, "rollbacks"); code != 0 {
		t.Fatalf("rollbacks exit = %d", code)
	}
}

func TestCommandLineDiffExitsTwoWhenIndeterminate(t *testing.T) {
	useOperationRoot(t)
	t.Setenv("NAS_OPERATION_COORDINATION_TOKEN", "")
	f := newFixture(t, "")
	f.standard("public", "secret")
	env := cliEnv(f)
	bundle := f.path("partial.tar.gz")
	if code, _, errText := runCLI(env, "export", bundle); code != 0 {
		t.Fatalf("export: %d %s", code, errText)
	}
	if code, out, _ := runCLI(env, "diff", bundle); code != 2 || !strings.Contains(out, "overall: indeterminate") {
		t.Fatalf("diff: %d %s", code, out)
	}
}

func TestCommandLineRestoreRequiresApply(t *testing.T) {
	f := newFixture(t, "")
	f.standard("public", "secret")
	code, _, errText := runCLI(cliEnv(f), "restore", "x.tar.gz", "--confirm-host", "h")
	if code != 1 || !strings.Contains(errText, "Restore requires --apply") {
		t.Fatalf("code=%d stderr=%q", code, errText)
	}
}

func TestCommandLineUsageErrors(t *testing.T) {
	f := newFixture(t, "")
	f.standard("public", "secret")
	env := cliEnv(f)
	for name, args := range map[string][]string{
		"no command":         {},
		"unknown command":    {"definitely-not-a-command"},
		"hostile option":     {"--fuzz-;$(touch /tmp/nas-cli-pwned);../../../etc/shadow"},
		"missing positional": {"validate"},
		"missing host":       {"restore", "bundle", "--apply"},
		"unknown flag":       {"export", "out", "--nope"},
		"extra positional":   {"validate", "a", "b"},
		"value missing":      {"restore", "bundle", "--confirm-host"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errText := runCLI(env, args...)
			if code != 2 || out != "" || !strings.Contains(errText, "usage: nas-state") || strings.Contains(errText, "panic") {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errText)
			}
		})
	}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"export", "--help"}, {"restore", "-h"}} {
		if code, out, _ := runCLI(env, args...); code != 0 || !strings.Contains(out, "usage: nas-state") {
			t.Errorf("%v: %d %q", args, code, out)
		}
	}
}

func TestCommandLineReportsStateErrorsWithoutStackTraces(t *testing.T) {
	f := newFixture(t, "")
	f.standard("public", "secret")
	env := cliEnv(f)
	code, _, errText := runCLI(env, "validate", f.path("missing.tar.gz"))
	if code != 1 || !strings.HasPrefix(errText, "nas-state: ") {
		t.Fatalf("code=%d stderr=%q", code, errText)
	}
	bad := func(key string) (string, bool) {
		if key == "NAS_STATE_MAX_ARCHIVE_BYTES" {
			return "many", true
		}
		return env(key)
	}
	if code, _, errText = runCLI(bad, "authorities"); code != 1 || !strings.Contains(errText, "NAS_STATE_MAX_ARCHIVE_BYTES") {
		t.Fatalf("code=%d stderr=%q", code, errText)
	}
}
