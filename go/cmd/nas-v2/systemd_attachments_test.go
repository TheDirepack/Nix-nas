package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func attachmentInput(serviceCredential string) systemdAttachmentInput {
	var input systemdAttachmentInput
	input.Credentials = map[string]struct {
		Path     string
		Required *bool
	}{
		"env":   {Path: "/run/nas-secrets/demo/app.env"},
		"token": {Path: "/run/nas-secrets/demo/token", Required: boolPointer(true)},
		"percent": {
			Path: "/run/nas-secrets/demo%20token",
		},
	}
	input.Service.Credentials = []struct{ Credential, Use, MountPath string }{
		{Credential: serviceCredential, Use: "environment-file"},
	}
	return input
}

func boolPointer(value bool) *bool { return &value }

// LoadCredential= and EnvironmentFile= are not unquoted by systemd; emitting
// unit-file quotes makes the credential ID literal and makes EnvironmentFile
// ignore a path that is not absolute.
func TestCredentialDirectivesAreEmittedUnquoted(t *testing.T) {
	optional := false
	env := attachmentInput("env")
	env.Credentials["env"] = struct {
		Path     string
		Required *bool
	}{Path: "/run/nas-secrets/demo/app.env", Required: &optional}
	lines, err := env.directives()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(lines, "EnvironmentFile=-/run/nas-secrets/demo/app.env") {
		t.Fatalf("optional environment file was not emitted literally: %v", lines)
	}

	native := attachmentInput("token")
	native.Service.Credentials = []struct{ Credential, Use, MountPath string }{
		{Credential: "token", Use: "native-reference"},
	}
	lines, err = native.directives()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(lines, "LoadCredential=token:/run/nas-secrets/demo/token") {
		t.Fatalf("native credential was not emitted literally: %v", lines)
	}
}

// The rendered directives must survive a real systemd parse. A quoted
// EnvironmentFile is silently ignored as a non-absolute path, so verification
// rejects that warning rather than relying on the exit code (analyze reports
// warnings with status 0).
func TestGeneratedCredentialDirectivesPassSystemdAnalyze(t *testing.T) {
	analyzer, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is unavailable")
	}
	optional := false
	input := systemdAttachmentInput{
		Credentials: map[string]struct {
			Path     string
			Required *bool
		}{
			"env":   {Path: "/run/nas-secrets/demo/app.env", Required: &optional},
			"token": {Path: "/run/nas-secrets/demo/token", Required: boolPointer(true)},
		},
	}
	input.Service.Credentials = []struct{ Credential, Use, MountPath string }{
		{Credential: "env", Use: "environment-file"},
		{Credential: "token", Use: "native-reference"},
	}
	lines, err := input.directives()
	if err != nil {
		t.Fatal(err)
	}
	unit := "[Unit]\nDescription=attachment regression\n[Service]\nType=exec\nExecStart=/bin/true\n" +
		strings.Join(lines, "\n") + "\n"
	path := filepath.Join(t.TempDir(), "attachment.service")
	if err := os.WriteFile(path, []byte(unit), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(analyzer, "verify", path).CombinedOutput()
	if err != nil {
		t.Fatalf("systemd-analyze verify failed: %v\n%s", err, output)
	}
	if strings.Contains(string(output), "path is not absolute") {
		t.Fatalf("systemd ignored a generated EnvironmentFile:\n%s", output)
	}
}

func TestCredentialDirectivesEscapeSpecifiersAndRejectWhitespace(t *testing.T) {
	input := systemdAttachmentInput{
		Credentials: map[string]struct {
			Path     string
			Required *bool
		}{"token": {Path: "/run/nas-secrets/demo%2Ftoken", Required: boolPointer(true)}},
	}
	input.Service.Credentials = []struct{ Credential, Use, MountPath string }{
		{Credential: "token", Use: "native-reference"},
	}
	lines, err := input.directives()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(lines, "LoadCredential=token:/run/nas-secrets/demo%%2Ftoken") {
		t.Fatalf("specifier escaping was not preserved: %v", lines)
	}

	input.Credentials["token"] = struct {
		Path     string
		Required *bool
	}{Path: "/run/nas secrets/token", Required: boolPointer(true)}
	if _, err := input.directives(); err == nil || !strings.Contains(err.Error(), "whitespace") {
		t.Fatalf("a whitespace-bearing literal path must be rejected, got %v", err)
	}
}

func TestAttachmentDescriptorLimit(t *testing.T) {
	const limit = 16 << 20
	packet := "{}" + strings.Repeat(" ", limit-2)
	projectionOutput(t, 0, packet, "systemd-attachments")
	for _, suffix := range []string{" ", "{}"} {
		if diag := projectionOutput(t, 1, packet+suffix, "systemd-attachments"); !strings.Contains(diag, "exceeds 16 MiB") {
			t.Fatal(diag)
		}
	}
}
