package setupconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

func sec(s string) secret.Secret { return secret.FromBytes([]byte(s)) }

func TestSecretLineNormalizationAcceptsLineEndings(t *testing.T) {
	for _, raw := range []string{"secret", "secret\n", "secret\r", "secret\r\n", "pässwörd\n"} {
		got, err := NormalizeSecretLine([]byte(raw), "secret")
		if err != nil || !got.Equal(sec(strings.TrimRight(raw, "\r\n"))) {
			t.Errorf("%q: err=%v", raw, err)
		}
	}
	long := strings.Repeat("x", 4096)
	for _, raw := range []string{long, long + "\n", long + "\r\n"} {
		if _, err := NormalizeSecretLine([]byte(raw), "secret"); err != nil {
			t.Errorf("4096-character line rejected: %v", err)
		}
	}
}

func TestSecretLineNormalizationRejectsMalformedInput(t *testing.T) {
	cases := []string{
		"", "\n", "\r\n", "a\nb", "a\r\nb", "a\x00b", strings.Repeat("x", 4099),
		strings.Repeat("x", 4097), "\n\n", "a\n\n", "tab\there", "a\x1fb", "a\x7fb", "\xff",
		"nas_admin\r\nX-Injected: yes", "nas_admin\x1fnas_users", strings.Repeat("é", 4099),
	}
	for _, raw := range cases {
		_, err := NormalizeSecretLine([]byte(raw), "secret")
		if err == nil {
			t.Errorf("%q accepted", raw)
			continue
		}
		if _, ok := err.(*SetupError); !ok || strings.Contains(err.Error(), raw) && len(raw) > 3 {
			t.Errorf("%q: bad error %v", raw, err)
		}
	}
}

func TestReadSecretStdinUsesBoundedInput(t *testing.T) {
	got, err := ReadSecretStdin(strings.NewReader("secret\n"), "secret")
	if err != nil || !got.Equal(sec("secret")) {
		t.Fatalf("err=%v", err)
	}
	for _, input := range []string{"", "a\nb\n", strings.Repeat("x", 5000), "\xff\n"} {
		if _, err := ReadSecretStdin(strings.NewReader(input), "secret"); err == nil {
			t.Errorf("%.12q accepted", input)
		}
	}
}

func TestReadPasswordFileEnforcesRegularPrivateUTF8File(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "password")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPasswordFile(path, "alice")
	if err != nil || !got.Equal(sec("secret")) {
		t.Fatalf("err=%v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = ReadPasswordFile(path, "alice")
	wantError(t, err, "group/other")
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	_, err = ReadPasswordFile(path, "alice")
	wantError(t, err, "group/other")

	directory := filepath.Join(root, "directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = ReadPasswordFile(directory, "alice")
	wantError(t, err, "not a regular file")

	shared := filepath.Join(root, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	sharedFile := filepath.Join(shared, "password")
	if err := os.WriteFile(sharedFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadPasswordFile(sharedFile, "alice")
	wantError(t, err, "directory of alice password file")
}

func TestReadPasswordFileRejectsSymlinkMissingAndInvalidUTF8(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, err := ReadPasswordFile(link, "alice")
	wantError(t, err, "without following symlinks")
	_, err = ReadPasswordFile(filepath.Join(root, "missing"), "alice")
	wantError(t, err, "Unable to open")
	invalid := filepath.Join(root, "invalid")
	if err := os.WriteFile(invalid, []byte("\xff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadPasswordFile(invalid, "alice")
	wantError(t, err, "not valid UTF-8")
	multi := filepath.Join(root, "multi")
	if err := os.WriteFile(multi, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadPasswordFile(multi, "alice")
	wantError(t, err, "exactly one non-empty line")
}

func TestKeePassPasswordStrengthFloor(t *testing.T) {
	if _, err := ValidateKeePassPasswordStrength(sec("correct horse battery staple"), nil); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ password, message string }{
		{"short-pass", "at least 16"},
		{"aaaaabbbbbaaaaabbbbb", "different characters"},
		{"", "cannot be empty"},
	}
	for _, c := range cases {
		_, err := ValidateKeePassPasswordStrength(sec(c.password), nil)
		wantError(t, err, c.message)
	}
	admin := sec("same password for both")
	_, err := ValidateKeePassPasswordStrength(sec("Same Password For Both"), &admin)
	wantError(t, err, "differ from the administrator")
}

func FuzzNormalizeSecretLine(f *testing.F) {
	for _, seed := range []string{"literal", "a\nb", "a\x00b", "a\r\n", "", strings.Repeat("x", 4099), "é\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := NormalizeSecretLine([]byte(raw), "fuzz secret")
		if err != nil {
			if _, ok := err.(*SetupError); !ok {
				t.Fatalf("unexpected error type %T", err)
			}
			return
		}
		want := raw
		switch {
		case strings.HasSuffix(want, "\r\n"):
			want = want[:len(want)-2]
		case strings.HasSuffix(want, "\n"), strings.HasSuffix(want, "\r"):
			want = want[:len(want)-1]
		}
		if !utf8.ValidString(want) || want == "" || utf8.RuneCountInString(want) > 4096 || !got.Equal(sec(want)) {
			t.Fatalf("accepted %q", raw)
		}
		for _, r := range want {
			if r < 32 || r == 127 {
				t.Fatalf("accepted control character in %q", raw)
			}
		}
	})
}
