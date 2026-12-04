package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentityLockRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	path := filepath.Join(root, "identity.lock")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if lock, err := acquireLock(path); err == nil {
		_ = lock.Close()
		t.Fatal("identity lock followed a symlink")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("symlink target was created or could not be checked: %v", err)
	}
}

func TestRunRejectsInvalidCommandArguments(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		err  string
	}{
		{"missing command", nil, "required: command"},
		{"unknown command", []string{"unsafe"}, "invalid choice"},
		{"unexpected argument", []string{"status", "extra"}, "unrecognized arguments"},
		{"missing account plan", []string{"apply-accounts"}, "required: source"},
		{"boolean argument", []string{"apply-accounts", "--confirm-password-reapply=false", "-"}, "ignored explicit argument"},
		{"duplicate bool flag", []string{"apply-accounts", "--confirm-password-reapply", "--confirm-password-reapply", "-"}, "duplicate argument"},
		{"duplicate value flag", []string{"cancel-failed-accounts", "--fingerprint=one", "--fingerprint", "two"}, "duplicate argument"},
		{"missing flag value", []string{"cancel-failed-accounts", "--fingerprint", "--revision", "1"}, "expected one argument"},
		{"missing recovery acknowledgement", []string{"cancel-failed-accounts", "--fingerprint=a", "--revision=1"}, "required: --note"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tc.args, nil, &stdout, &stderr); code != 2 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), tc.err) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
			}
		})
	}
}

func TestParseAccountCommandOptions(t *testing.T) {
	apply, err := parseArgs([]string{"apply-accounts", "--confirm-password-reapply", "-"})
	if err != nil || apply.positional != "-" || !apply.flags["--confirm-password-reapply"] {
		t.Fatalf("apply args = %+v (%v)", apply, err)
	}
	cancel, err := parseArgs([]string{
		"cancel-failed-accounts", "--fingerprint=expected", "--revision", "3", "--note", "reviewed partial changes",
	})
	if err != nil || cancel.values["--fingerprint"] != "expected" || cancel.values["--revision"] != "3" ||
		cancel.values["--note"] != "reviewed partial changes" {
		t.Fatalf("cancel args = %+v (%v)", cancel, err)
	}
	export, err := parseArgs([]string{"export-account", "--", "member"})
	if err != nil || export.positional != "member" {
		t.Fatalf("export args = %+v (%v)", export, err)
	}
}

func TestCommandHelpRunsBeforeRuntimeConfiguration(t *testing.T) {
	t.Setenv("NAS_AUTHENTIK_URL", "invalid")
	for _, args := range [][]string{{"--help"}, {"export-account", "--help"}, {"cancel-failed-accounts", "--help"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, nil, &stdout, &stderr); code != 0 || stderr.Len() != 0 ||
			!strings.HasPrefix(stdout.String(), "usage: nas-identity-sync ") {
			t.Errorf("%v returned %d, stdout %q, stderr %q", args, code, &stdout, &stderr)
		}
	}
}
