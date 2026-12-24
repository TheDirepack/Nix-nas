package main

import (
	"bytes"
	"strings"
	"testing"
)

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
		{"unknown option", []string{"apply-accounts", "--force", "-"}, "unrecognized arguments"},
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
	apply, err := parseArgs([]string{"apply-accounts", "-"})
	if err != nil || apply.positional != "-" || !commandIsMutating(apply.command) {
		t.Fatalf("apply args = %+v (%v)", apply, err)
	}
	export, err := parseArgs([]string{"export-account", "--", "member"})
	if err != nil || export.positional != "member" {
		t.Fatalf("export args = %+v (%v)", export, err)
	}
}

func TestCommandHelpRunsBeforeRuntimeConfiguration(t *testing.T) {
	t.Setenv("NAS_AUTHENTIK_URL", "invalid")
	for _, args := range [][]string{{"--help"}, {"export-account", "--help"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, nil, &stdout, &stderr); code != 0 || stderr.Len() != 0 ||
			!strings.HasPrefix(stdout.String(), "usage: nas-identity-sync ") {
			t.Errorf("%v returned %d, stdout %q, stderr %q", args, code, &stdout, &stderr)
		}
	}
}
