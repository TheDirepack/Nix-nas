package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	goodTopic    = "nas_private_topic"
	goodPassword = "abcdefghijklmnopqrstuvwx"
)

func TestMain(m *testing.M) {
	trustedOwner = os.Getuid()
	os.Exit(m.Run())
}

func write(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunWritesExactPrivateConfig(t *testing.T) {
	dir := t.TempDir()
	topic := write(t, dir, "topic", goodTopic, 0o400)
	pw := write(t, dir, "pw", goodPassword, 0o400)
	out := filepath.Join(dir, "runtime", "config.yml")
	if err := run(topic, pw, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ntfy": {"auth": {"basic": {"password": "abcdefghijklmnopqrstuvwx", "username": "admin"}}, "notification": {"topic": "nas_private_topic"}}}` + "\n"
	if string(got) != want {
		t.Fatalf("output %q, want %q", got, want)
	}
	var payload map[string]map[string]map[string]any
	if err := json.Unmarshal(got, &payload); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(out)
	if st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	ds, _ := os.Stat(filepath.Dir(out))
	if ds.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", ds.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(out))
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
}

func TestRunReplacesExistingOutput(t *testing.T) {
	dir := t.TempDir()
	topic := write(t, dir, "topic", goodTopic, 0o400)
	pw := write(t, dir, "pw", goodPassword, 0o600)
	out := write(t, dir, "config.yml", "old", 0o400)
	if err := run(topic, pw, out); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	want := `{"ntfy": {"auth": {"basic": {"password": "` + goodPassword +
		`", "username": "admin"}}, "notification": {"topic": "` + goodTopic + "\"}}}\n"
	if string(got) != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestRunRejections(t *testing.T) {
	long := strings.Repeat("a", 4097)
	cases := []struct {
		name      string
		setup     func(dir string) (topic, pw string)
		wantInErr string
	}{
		{"missing", func(dir string) (string, string) {
			return filepath.Join(dir, "nope"), write(t, dir, "pw", goodPassword, 0o400)
		}, "unable to open ntfy topic"},
		{"symlink", func(dir string) (string, string) {
			target := write(t, dir, "target", goodTopic, 0o400)
			link := filepath.Join(dir, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link, write(t, dir, "pw", goodPassword, 0o400)
		}, "without following symlinks"},
		{"group-writable directory", func(dir string) (string, string) {
			shared := filepath.Join(dir, "shared")
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o770); err != nil {
				t.Fatal(err)
			}
			return write(t, shared, "topic", goodTopic, 0o400), write(t, dir, "pw", goodPassword, 0o400)
		}, "writable by an account other than root"},
		{"relative", func(dir string) (string, string) {
			return "topic", write(t, dir, "pw", goodPassword, 0o400)
		}, "unable to open ntfy topic"},
		{"non-regular", func(dir string) (string, string) {
			return dir, write(t, dir, "pw", goodPassword, 0o400)
		}, "regular file"},
		{"group readable", func(dir string) (string, string) {
			return write(t, dir, "topic", goodTopic, 0o440), write(t, dir, "pw", goodPassword, 0o400)
		}, "group or other"},
		{"other readable password", func(dir string) (string, string) {
			return write(t, dir, "topic", goodTopic, 0o400), write(t, dir, "pw", goodPassword, 0o404)
		}, "ntfy password must not be accessible"},
		{"short topic", func(dir string) (string, string) {
			return write(t, dir, "topic", "short", 0o400), write(t, dir, "pw", goodPassword, 0o400)
		}, "topic has an invalid format"},
		{"topic alphabet", func(dir string) (string, string) {
			return write(t, dir, "topic", "bad topic!", 0o400), write(t, dir, "pw", goodPassword, 0o400)
		}, "topic has an invalid format"},
		{"topic trailing newline", func(dir string) (string, string) {
			return write(t, dir, "topic", goodTopic+"\n", 0o400), write(t, dir, "pw", goodPassword, 0o400)
		}, "topic has an invalid format"},
		{"short password", func(dir string) (string, string) {
			return write(t, dir, "topic", goodTopic, 0o400), write(t, dir, "pw", "short", 0o400)
		}, "password has an invalid format"},
		{"password alphabet", func(dir string) (string, string) {
			return write(t, dir, "topic", goodTopic, 0o400), write(t, dir, "pw", `abcdefghijklmnopqrst"x`, 0o400)
		}, "password has an invalid format"},
		{"oversize password", func(dir string) (string, string) {
			return write(t, dir, "topic", goodTopic, 0o400), write(t, dir, "pw", long, 0o400)
		}, "password has an invalid format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			topic, pw := tc.setup(dir)
			out := filepath.Join(dir, "runtime", "config.yml")
			err := run(topic, pw, out)
			if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("err %v, want containing %q", err, tc.wantInErr)
			}
			if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
				t.Fatal("output written despite rejection")
			}
		})
	}
}

func TestRejectArguments(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		code    int
		stdout  bool
		message string
	}{
		{"help", []string{"-h"}, 0, true, "usage: nas-alertmanager-ntfy-config"},
		{"long help", []string{"--help"}, 0, true, "usage: nas-alertmanager-ntfy-config"},
		{"fuzz path", []string{"--fuzz-../escape"}, 2, false, "takes no arguments"},
		{"empty argument", []string{""}, 2, false, "takes no arguments"},
		{"help with operand", []string{"-h", "extra"}, 2, false, "takes no arguments"},
		{"fixed path override", []string{"/tmp/topic", "/tmp/pw"}, 2, false, "takes no arguments"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := rejectArguments(tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Fatalf("exit %d, want %d", code, tc.code)
			}
			if tc.stdout {
				if !strings.Contains(stdout.String(), tc.message) || stderr.Len() != 0 {
					t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
				}
				return
			}
			if !strings.Contains(stderr.String(), usageLine) || !strings.Contains(stderr.String(), tc.message) || stdout.Len() != 0 {
				t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
			}
		})
	}
}
