package secret

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const canary = "hunter2-canary-value"

func TestSecretNeverFormats(t *testing.T) {
	s := FromBytes([]byte(canary))
	holder := struct {
		Name string
		Pw   Secret
		Ptr  *Secret
	}{"x", s, &s}
	var outputs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		outputs = append(outputs, fmt.Sprintf(verb, s), fmt.Sprintf(verb, holder), fmt.Sprintf(verb, &s))
	}
	js, err := json.Marshal(holder)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(js), fmt.Sprint(s), fmt.Sprintln(s), s.String(), s.GoString())
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "pw", s, "holder", holder)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "pw", s)
	outputs = append(outputs, logged.String())
	for _, out := range outputs {
		if strings.Contains(out, canary) || strings.Contains(out, hex.EncodeToString([]byte(canary))) {
			t.Fatalf("secret leaked through formatting: %q", out)
		}
	}
	for _, typed := range []any{mustHex(t), mustAtom(t), KeePassPassword{s: s}, StrongKeePassPassword{p: KeePassPassword{s: s}}, Payload{s: s}} {
		encoded, err := json.Marshal(map[string]any{"secret": typed})
		if err != nil || strings.Contains(string(encoded), canary) || strings.Contains(string(encoded), "abcdef") {
			t.Fatal("typed secret wrapper leaked through JSON")
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if out := fmt.Sprintf(verb, typed); strings.Contains(out, canary) || strings.Contains(out, "abcdef") {
				t.Fatalf("validated wrapper leaked through %s: %q", verb, out)
			}
		}
	}
}

func mustHex(t *testing.T) HexKey {
	k, err := NewHexKey(FromBytes([]byte("abcdef0123456789")), 16, "k")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustAtom(t *testing.T) Atom {
	a, err := NewAtom(FromBytes([]byte(canary)), "a", 8, 64)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestUnmarshalIntoSecretIsRefused(t *testing.T) {
	var target struct{ Pw Secret }
	if err := json.Unmarshal([]byte(`{"Pw":"x"}`), &target); err == nil {
		t.Fatal("decoding into a Secret must fail")
	}
}

func TestSecretSerializationAllowlist(t *testing.T) {
	s := FromBytes([]byte(canary))
	defer s.Destroy()
	payload, err := s.MarshalText()
	if err != nil || string(payload) != Redacted {
		t.Fatal("text serialization must return the redacted marker")
	}
	if value, err := s.MarshalBinary(); value != nil || err == nil {
		t.Fatal("binary serialization must fail closed")
	}
	if value, err := s.GobEncode(); value != nil || err == nil {
		t.Fatal("gob serialization must fail closed")
	}
	if err := s.UnmarshalBinary([]byte("replacement")); err == nil {
		t.Fatal("binary deserialization must be refused")
	}
	if err := s.GobDecode([]byte("replacement")); err == nil {
		t.Fatal("gob deserialization must be refused")
	}
	if string(s.bytes()) != canary {
		t.Fatal("a refused decoder modified the secret")
	}
}

func TestSecretPipePayloadFraming(t *testing.T) {
	first, err := NewOpaque(FromBytes([]byte("first")), "first secret")
	if err != nil {
		t.Fatal(err)
	}
	second := mustAtom(t)
	if _, err := NewOpaque(Secret{}, "empty secret"); err == nil {
		t.Fatal("accepted an empty opaque value")
	}
	for _, test := range []struct {
		payload Payload
		want    string
	}{
		{Exact(first), "first"},
		{Lines(first, second), "first\n" + canary + "\n"},
	} {
		writer, reader, err := NewStdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := test.payload.Feed(writer); err != nil {
			reader.Close()
			t.Fatal(err)
		}
		got, err := io.ReadAll(reader)
		reader.Close()
		test.payload.Destroy()
		if err != nil || string(got) != test.want || !test.payload.secret().Empty() {
			t.Fatal("unexpected child input or payload lifetime")
		}
	}
	writer, reader, err := NewStdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(reader); err != nil || len(data) != 0 {
		t.Fatal("closing the write end must deliver EOF without data")
	}
}

func TestPasswordInputDiagnosticsAndByteBoundaries(t *testing.T) {
	for _, code := range []error{
		LineMissing, LineTooLong, LineEmpty, LineMalformed, LineError(255),
		TooShort, TooFewDistinct, SameAsAdministrator, StrengthError(255),
	} {
		if detail := code.Error(); detail == "" || strings.Contains(detail, canary) {
			t.Error("expected a safe, nonempty error message")
		}
	}
	for _, value := range []string{"", strings.Repeat("é", MaxLineRunes+1), "x\ny", "x\x00y", "\xff"} {
		if _, err := NewKeePassPassword(FromBytes([]byte(value))); err == nil {
			t.Error("accepted input outside the KeePass password grammar")
		}
	}
	for _, test := range []struct {
		value   string
		control bool
	}{
		{"safe é", false}, {"x\x00y", true}, {"x\x7fy", true}, {"", false},
	} {
		if FromBytes([]byte(test.value)).HasControl() != test.control {
			t.Error("incorrect control-byte classification")
		}
	}
}

func TestTrimAndDestroyPreserveSecretOwnership(t *testing.T) {
	original := FromBytes([]byte("line\ninside\n\n"))
	trimmed := TrimTrailingNewlines(original)
	if !original.Empty() || string(trimmed.bytes()) != "line\ninside" {
		t.Fatal("trimming must wipe the original and preserve internal newlines")
	}
	second := mustHex(t)
	DestroyAll(trimmed, nil, second, trimmed)
	if !trimmed.Empty() || !second.secret().Empty() {
		t.Fatal("batch destruction must wipe every secret, including aliases")
	}
}

func TestDestroyZeroisesEveryCopy(t *testing.T) {
	raw := []byte(canary)
	s := FromBytes(raw)
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("FromBytes must zeroise its input")
	}
	backing := s.b.data
	alias := s
	s.Destroy()
	if !alias.Empty() || !bytes.Equal(backing, make([]byte, len(backing))) {
		t.Fatal("Destroy must zeroise the shared buffer")
	}
	s.Destroy()
}

func TestAtomValidation(t *testing.T) {
	for _, ok := range []string{strings.Repeat("a", 20), strings.Repeat("0123456789abcdef", 4), "sk-live_ABC.def-123+/=:@~"} {
		if _, err := NewAtom(FromBytes([]byte(ok)), "t", 8, 4096); err != nil {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"short", "safe\nEVIL=1", "safe\rEVIL=1", "safe\tvalue", "safe value with spaces",
		"'quoted-secret'", `"quoted-secret"`, "$(touch /tmp/x)", "`id`xxxxxxxx", "semi;colon", "pipe|value",
		`back\slash`, "control\x1fvalue", strings.Repeat("x", 4097), ""} {
		if _, err := NewAtom(FromBytes([]byte(bad)), "t", 8, 4096); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHexValidation(t *testing.T) {
	if _, err := NewHexKey(FromBytes([]byte(strings.Repeat("a", 64))), 64, "k"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("g", 64), strings.Repeat("a", 32) + "\n" + strings.Repeat("b", 31)} {
		_, err := NewHexKey(FromBytes([]byte(bad)), 64, "key")
		var fe *FormatError
		if !errors.As(err, &fe) || strings.Contains(err.Error(), bad) {
			t.Errorf("hex %q: %v", bad, err)
		}
	}
}

func TestNtfyTopicAndTokens(t *testing.T) {
	for _, ok := range []string{"deadbeefcafebabe", "private_topic-123"} {
		if _, err := NewNtfyTopic(FromBytes([]byte(ok))); err != nil {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"topic\"\nuser = \"attacker:password\"", "topic/../../admin", "topic?x=1", "topic with space", strings.Repeat("x", 129), "short"} {
		if _, err := NewNtfyTopic(FromBytes([]byte(bad))); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := NewAPIToken(FromBytes([]byte("abcdefghij0123456789._~-")), "t"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"too-short", strings.Repeat("a", 19), strings.Repeat("a", 30) + "+", strings.Repeat("a", 30) + "\n"} {
		if _, err := NewAPIToken(FromBytes([]byte(bad)), "t"); err == nil {
			t.Errorf("accepted token %q", bad)
		}
	}
}

func TestReadLineBounds(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(strings.Repeat("p", 4096) + "\nnext\n"))
	s, err := ReadLine(r, MaxLineRunes)
	if err != nil || s.Len() != 4096 {
		t.Fatalf("4096-character line: %v", err)
	}
	if next, err := ReadLine(r, MaxLineRunes); err != nil || !next.Equal(FromBytes([]byte("next"))) {
		t.Fatal("reader must stop at the newline")
	}
	for input, want := range map[string]error{
		strings.Repeat("p", 5000) + "\n":         LineTooLong,
		"no newline":                             LineMissing,
		"\n":                                     LineEmpty,
		"a\x00b\n":                               LineMalformed,
		"\xff\xfe\n":                             LineMalformed,
		strings.Repeat("é", 4096) + "\n":         nil,
		strings.Repeat("é", 4097) + "\n":         LineTooLong,
		strings.Repeat("\x80", 4*MaxLineRunes+1): LineTooLong,
	} {
		_, err := ReadLine(bufio.NewReader(strings.NewReader(input)), MaxLineRunes)
		if !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("%.20q: got %v want %v", input, err, want)
		}
	}
}

func pw(t *testing.T, s string) KeePassPassword {
	p, err := NewKeePassPassword(FromBytes([]byte(s)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStrengthFloor(t *testing.T) {
	if _, err := NewStrongKeePassPassword(pw(t, "correct horse battery staple"), nil); err != nil {
		t.Fatal(err)
	}
	for weak, want := range map[string]StrengthError{"short-pass": TooShort, "aaaaabbbbbaaaaabbbbb": TooFewDistinct} {
		if _, err := NewStrongKeePassPassword(pw(t, weak), nil); !errors.Is(err, want) {
			t.Errorf("%q: %v", weak, err)
		}
	}
	admin := FromBytes([]byte("same password for both"))
	if _, err := NewStrongKeePassPassword(pw(t, "Same Password For Both"), &admin); !errors.Is(err, SameAsAdministrator) {
		t.Fatalf("case-insensitive administrator match: %v", err)
	}
	// Length counts characters, not bytes.
	if _, err := NewStrongKeePassPassword(pw(t, "ééééééééabcdefg"), nil); !errors.Is(err, TooShort) {
		t.Fatalf("15 characters must be too short: %v", err)
	}
}

func TestVerifierBindsEveryField(t *testing.T) {
	secretOf := func(s string) Secret { return FromBytes([]byte(s)) }
	accounts := []AccountPassword{{"nasadmin", secretOf("administrator-password")}, {"älice", secretOf("p\"w\\é😀\x7f")}}
	kp := pw(t, "keepass database passphrase ✓")
	salt, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	got, err := verifierDigest(kp.s, accounts, salt)
	if err != nil {
		t.Fatal(err)
	}
	// Recomputed here from the documented format.
	h := sha256.New()
	for _, field := range []string{VerifierAlgorithm, "keepass database passphrase ✓", "nasadmin", "administrator-password", "älice", "p\"w\\é😀\x7f"} {
		fmt.Fprintf(h, "%d:%s", len(field), field)
	}
	key, err := scrypt.Key(h.Sum(nil), salt, 1<<17, 8, 1, 32)
	if err != nil || got != hex.EncodeToString(key) {
		t.Fatalf("digest %s, want %x (%v)", got, key, err)
	}
	v, err := NewVerifier(kp, accounts)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := v.Matches(kp, accounts); !ok {
		t.Fatal("fresh verifier must match")
	}
	if ok, _ := v.Matches(pw(t, "another passphrase!!"), accounts); ok {
		t.Fatal("different KeePass password must not match")
	}
	for name, other := range map[string][]AccountPassword{
		"missing account": accounts[:1],
		"reordered":       {accounts[1], accounts[0]},
		"shifted bytes":   {{"nasadmina", secretOf("dministrator-password")}, accounts[1]},
	} {
		if ok, _ := v.Matches(kp, other); ok {
			t.Fatalf("%s must not match", name)
		}
	}
	for _, broken := range []Verifier{{}, {Algorithm: "sha256", Salt: v.Salt, Digest: v.Digest}, {Algorithm: v.Algorithm, Salt: "zz", Digest: v.Digest}} {
		if ok, _ := broken.Matches(kp, accounts); ok {
			t.Fatalf("malformed verifier matched: %+v", broken)
		}
	}
}

func TestGrowWipesTheBufferItReplaces(t *testing.T) {
	old := []byte("secret")
	old = old[:len(old):len(old)]
	grown := grow(old, 3)
	if string(grown) != "secret" || cap(grown)-len(grown) < 3 || !bytes.Equal(old, make([]byte, 6)) {
		t.Fatalf("grown %q (cap %d), old %q", grown, cap(grown), old)
	}
	if same := grow(grown, 3); &same[0] != &grown[0] {
		t.Fatal("a buffer with room must not move")
	}
}

func TestLoginLineCannotCarryASecondRecord(t *testing.T) {
	user := syspath.MustAccount("nasadmin")
	line, err := LoginLine(user, FromBytes([]byte("pass:wörd")))
	if err != nil || !line.s.Equal(FromBytes([]byte("nasadmin:pass:wörd\n"))) {
		t.Fatalf("login line: %v", err)
	}
	for _, bad := range []string{"x\nroot:x", "x\r", "x\x00", "x\x7f", "\xff"} {
		if _, err := LoginLine(user, FromBytes([]byte(bad))); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

func TestWriteNewPrivateFileRefusesExistingAndEscapes(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := WriteNewPrivateFile(root, "f", mustAtom(t)); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "f"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if err := WriteNewPrivateFile(root, "f", mustAtom(t)); err == nil {
		t.Fatal("existing file must be refused")
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "../escape", "/abs"} {
		if err := WriteNewPrivateFile(root, name, mustAtom(t)); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

func TestJoinOnlyAcceptsValidatedParts(t *testing.T) {
	out := Join(Lit("K="), mustAtom(t), Lit("\n"))
	if !out.Equal(FromBytes([]byte("K=" + canary + "\n"))) {
		t.Fatal("join rendered incorrectly")
	}
}

func TestInstallPrivateFileRefusesSymlinksAndAtomicallyReplacesDestination(t *testing.T) {
	source, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := source.WriteFile("token", []byte(canary), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := source.Symlink("token", "link"); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if err := InstallPrivateFile(source, "link", target, "token", uid, gid, false); err == nil {
		t.Fatal("accepted a symlink source")
	}
	if err := InstallPrivateFile(nil, "", target, "token", uid, gid, false); err != nil {
		t.Fatal(err)
	}
	if err := InstallPrivateFile(source, "token", target, "token", uid, gid, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("non-replacing install: %v", err)
	}
	if err := InstallPrivateFile(source, "token", target, "token", uid, gid, true); err != nil {
		t.Fatal(err)
	}
	info, err := target.Stat("token")
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("installed file: %v, %v", info, err)
	}
	if data, err := target.ReadFile("token"); err != nil || string(data) != canary {
		t.Fatal("installed token differs from source")
	}
}

func TestInstallPrivateReaderRemovesStagingOnReadError(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	err = installPrivateReader(iotest.ErrReader(io.ErrUnexpectedEOF), root, "token", os.Geteuid(), os.Getegid(), false)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("install error: %v", err)
	}
	if _, err := root.Stat("token"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incomplete private file was not cleaned up: %v", err)
	}
}

func TestPrivateCleanupReportsRemovalFailureAlongsidePrimaryError(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Mkdir("staging", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("staging/entry", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	primary := errors.New("primary failure")
	result := primary
	removePrivateInto(root, "staging", &result)
	if !errors.Is(result, primary) || !errors.Is(result, unix.ENOTEMPTY) {
		t.Fatalf("want both the primary and cleanup errors, got %v", result)
	}
	result = primary
	removePrivateInto(root, "already-clean", &result)
	if result != primary {
		t.Fatalf("an absent staging entry changed the primary error: %v", result)
	}
}

func TestReadStagedKeyRejectsSymlinkAndUnsafeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStagedKey(link); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("open symlink: %v", err)
	}
	if _, err := ReadStagedKey(path); err == nil || !strings.Contains(err.Error(), "mode 0400") {
		t.Fatalf("open key with unsafe permissions: %v", err)
	}
}

func TestPublishRecoveryKeyReplacesFileAndPreservesFailedDestination(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	value := strings.Repeat("A0", 32)
	key, err := ReadHexKey(strings.NewReader(value))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Secret().Destroy()
	if err := PublishRecoveryKey(root, "../recovery", key, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("publisher accepted an output outside its directory")
	}
	if err := root.WriteFile("recovery", []byte("old key"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir("directory", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PublishRecoveryKey(root, "directory", key, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("publisher replaced a directory")
	}
	if st, err := root.Stat("directory"); err != nil || !st.IsDir() {
		t.Fatalf("directory lost after failed publish: %v", err)
	}
	if err := PublishRecoveryKey(root, "recovery", key, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatal(err)
	}
	raw, err := root.ReadFile("recovery")
	if err != nil || string(raw) != value {
		t.Fatalf("incorrect recovery key: %v", err)
	}
	if st, err := root.Stat("recovery"); err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("incorrect recovery key permissions: %v", err)
	}
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if names, err := dir.Readdirnames(-1); err != nil || len(names) != 2 {
		t.Fatalf("publisher left staging files: %v (%v)", names, err)
	}
}

func TestBcryptAcceptsPasswordsLongerThanItsInput(t *testing.T) {
	for _, n := range []int{20, 72, 73, 4096} {
		password := strings.Repeat("a1", n)[:n]
		atom, err := NewAtom(FromBytes([]byte(password)), "password", 20, 4096)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := Bcrypt(atom)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if err := bcrypt.CompareHashAndPassword(hash.s.bytes(), []byte(password)); err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

func TestAFailureAfterTheReplacementSaysThatItIsInPlace(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every directory")
	}
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Files can be replaced in this directory, but it cannot be opened to sync it.
	if err := os.Chmod(directory, 0o300); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(directory, 0o700) }() // #nosec G302 -- a directory
	if err := installPrivateReader(strings.NewReader("new"), root, "token", os.Geteuid(), os.Getegid(), true); !outcome.IsCommitted(err) {
		t.Fatalf("install without a sync = %v", err)
	}
	if raw, err := root.ReadFile("token"); err != nil || string(raw) != "new" {
		t.Fatalf("the token is %q, %v", raw, err)
	}
	if err := installPrivateReader(strings.NewReader("new"), root, "missing/token", os.Geteuid(), os.Getegid(), false); err == nil || outcome.IsCommitted(err) {
		t.Fatalf("a failed install = %v", err)
	}

	failure := errors.New("the disk is gone")
	for _, published := range []bool{false, true} {
		result := failure
		settlePublished("recovery", &published, &result)
		if outcome.IsCommitted(result) != published || !errors.Is(result, failure) {
			t.Errorf("published %v: %v", published, result)
		}
	}
	published, result := true, error(nil)
	if settlePublished("recovery", &published, &result); result != nil {
		t.Errorf("a success became %v", result)
	}
}
