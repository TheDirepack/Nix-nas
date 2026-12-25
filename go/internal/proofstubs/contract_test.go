// Package proofstubs compares the stubs in go/verification, which every Gobra
// proof takes on trust, with the functions that they describe.
package proofstubs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"
)

// wellFormed is ValidSeq of the utf8 stub: Unicode Table 3-7.
func wellFormed(s []byte) bool {
	in := func(j int, low, high byte) bool { return j < len(s) && low <= s[j] && s[j] <= high }
	for i := 0; i < len(s); {
		low, high, size := byte(0x80), byte(0xBF), 0
		switch c := s[i]; {
		case c < 0x80:
			i++
			continue
		case 0xC2 <= c && c <= 0xDF:
			size = 2
		case 0xE0 <= c && c <= 0xEF:
			size = 3
		case 0xF0 <= c && c <= 0xF4:
			size = 4
		default:
			return false
		}
		switch s[i] {
		case 0xE0:
			low = 0xA0
		case 0xED:
			high = 0x9F
		case 0xF0:
			low = 0x90
		case 0xF4:
			high = 0x8F
		}
		if !in(i+1, low, high) || size > 2 && !in(i+2, 0x80, 0xBF) || size > 3 && !in(i+3, 0x80, 0xBF) {
			return false
		}
		i += size
	}
	return true
}

// TestUTF8 tries every byte on both sides of each bound of the table.
func TestUTF8(t *testing.T) {
	edges := []byte{0, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF}
	var walk func(prefix []byte)
	walk = func(p []byte) {
		if want := wellFormed(p); utf8.Valid(p) != want || utf8.ValidString(string(p)) != want {
			t.Fatalf("% x: Valid is not %v", p, want)
		}
		if n := utf8.RuneCount(p); n < 0 || n > len(p) {
			t.Fatalf("% x: RuneCount %d", p, n)
		}
		_, size := utf8.DecodeRune(p)
		_, sizeInString := utf8.DecodeRuneInString(string(p))
		if size != sizeInString || (size == 0) != (len(p) == 0) || size > min(4, len(p)) {
			t.Fatalf("% x: size %d", p, size)
		}
		for k := 1; k < size; k++ {
			if p[k] < 0x80 || p[k] >= 0xC0 {
				t.Fatalf("% x: byte %d of the rune is no continuation byte", p, k)
			}
		}
		if len(p) < 5 {
			for _, c := range edges {
				walk(append(p[:len(p):len(p)], c))
			}
		}
	}
	walk(nil)
	for r := rune(-1); r <= utf8.MaxRune+1; r++ {
		if n := len(utf8.AppendRune(nil, r)); n < 1 || n > utf8.UTFMax {
			t.Fatalf("%x: %d bytes", r, n)
		}
		if utf16.IsSurrogate(r) != (0xd800 <= r && r < 0xe000) {
			t.Fatalf("%x: IsSurrogate", r)
		}
	}
}

func words(alphabet string, limit int) []string {
	res := []string{""}
	for from, length := 0, 0; length < limit; length++ {
		end := len(res)
		for _, prefix := range res[from:end] {
			for i := range len(alphabet) {
				res = append(res, prefix+alphabet[i:i+1])
			}
		}
		from = end
	}
	return res
}

func TestStrings(t *testing.T) {
	short := words("a/\n", 2)
	for _, s := range words("a/.\n\r\x00", 5) {
		for _, set := range []string{"/\x00\n\r", "\r\n", "\x00\n\r"} {
			found := false
			for i := range len(s) {
				found = found || strings.IndexByte(set, s[i]) >= 0
			}
			if strings.ContainsAny(s, set) != found {
				t.Fatalf("ContainsAny(%q, %q)", s, set)
			}
		}
		for _, sep := range short {
			rest := strings.TrimPrefix(s, sep)
			if has := len(s) >= len(sep) && s[:len(sep)] == sep; strings.HasPrefix(s, sep) != has || has && len(rest) != len(s)-len(sep) || !has && rest != s {
				t.Fatalf("prefix %q of %q", sep, s)
			}
			if has := len(s) >= len(sep) && s[len(s)-len(sep):] == sep; strings.HasSuffix(s, sep) != has {
				t.Fatalf("suffix %q of %q", sep, s)
			}
			if sep == "" {
				continue
			}
			// These facts determine SplitSpec.
			items := strings.Split(s, sep)
			if strings.Join(items, sep) != s || len(items) == 0 || len(strings.SplitN(s, sep, 2)) < 1 {
				t.Fatalf("Split(%q, %q)", s, sep)
			}
			for _, item := range items {
				if strings.Contains(item, sep) {
					t.Fatalf("Split(%q, %q) left a separator", s, sep)
				}
			}
		}
		if !bytes.EqualFold([]byte(s), []byte(s)) || len(bytes.TrimSpace([]byte(s))) > len(s) || len(bytes.Trim([]byte(s), "a/")) > len(s) {
			t.Fatalf("bytes of %q", s)
		}
	}
}

func TestPaths(t *testing.T) {
	names := words("a/.", 5)
	for _, name := range names {
		rooted := strings.HasPrefix(name, "/")
		for _, res := range []string{path.Clean(name), path.Dir(name), path.Base(name)} {
			if res == "" {
				t.Fatalf("%q: empty result", name)
			}
		}
		if rooted && (path.Clean(name)[0] != '/' || path.Dir(name)[0] != '/' || path.Join(name, "../..")[0] != '/') {
			t.Fatalf("%q lost its root", name)
		}
		if name != "" && path.Join(name, "") == "" {
			t.Fatalf("Join(%q) is empty", name)
		}
		if (filepath.IsLocal(name) || fs.ValidPath(name)) && (name == "" || rooted) {
			t.Fatalf("%q is local", name)
		}
	}
}

func TestSlicesAndMaps(t *testing.T) {
	for _, word := range words("abc", 5) {
		items := strings.Split(word, "")
		found := false
		for _, item := range items {
			found = found || item == "a"
		}
		at := slices.Index(items, "a")
		if slices.Contains(items, "a") != found || (at >= 0) != found || at < -1 || at >= 0 && items[at] != "a" {
			t.Fatalf("%q: Contains or Index", items)
		}
		if !slices.Equal(slices.Clone(items), items) || len(slices.Compact(slices.Clone(items))) > len(items) {
			t.Fatalf("%q: Clone or Compact", items)
		}
		order := make([]int, len(items))
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(items[a], items[b]) })
		for _, i := range order {
			if i < 0 || i >= len(items) {
				t.Fatalf("%q: SortStableFunc left the bounds", items)
			}
		}
	}
	if maps.Equal(map[string]string{"a": ""}, map[string]string{}) {
		t.Fatal("maps of different length are equal")
	}
}

func TestNumbers(t *testing.T) {
	for bits := 1; bits <= 64; bits++ {
		highest := ^uint64(0) >> (64 - bits)
		if n, err := strconv.ParseUint(strconv.FormatUint(highest, 10), 10, bits); err != nil || n != highest {
			t.Fatalf("%d bits: %d, %v", bits, n, err)
		}
		if bits < 64 {
			if _, err := strconv.ParseUint(strconv.FormatUint(highest+1, 10), 10, bits); err == nil {
				t.Fatalf("%d bits: accepted 2^%d", bits, bits)
			}
		}
	}
	for _, mode := range []fs.FileMode{0, 0o7777, fs.ModeDir | 0o700, ^fs.FileMode(0)} {
		if mode.Perm() != mode&0o777 {
			t.Fatalf("Perm(%o)", mode)
		}
	}
}

func TestSecrets(t *testing.T) {
	values := words("ab\x00", 3)
	for _, a := range values {
		for _, b := range values {
			x, y := []byte(a), []byte(b)
			equal := subtle.ConstantTimeCompare(x, y)
			if hmac.Equal(x, y) != (a == b) || bytes.Equal(x, y) != (a == b) || (equal == 1) != (a == b) || equal != 0 && equal != 1 {
				t.Fatalf("comparison of %q and %q", a, b)
			}
			// Written of the hash stub: a digest depends on the joined writes.
			parts, joined := sha256.New(), sha256.Sum256([]byte(a+b))
			_, _ = parts.Write(x)
			_, _ = parts.Write(y)
			if !bytes.Equal(parts.Sum(nil), joined[:]) {
				t.Fatalf("digest of %q and %q", a, b)
			}
		}
		text := hex.EncodeToString([]byte(a))
		dst := make([]byte, hex.EncodedLen(len(a)))
		hex.Encode(dst, []byte(a))
		back, err := hex.DecodeString(text)
		if len(dst) != 2*len(a) || string(dst) != text || strings.Trim(text, "0123456789abcdef") != "" || err != nil || string(back) != a {
			t.Fatalf("hex of %q: %q, %q, %v", a, text, back, err)
		}
	}
	buffer := make([]byte, 64)
	if n, err := rand.Read(buffer); n != len(buffer) || err != nil {
		t.Fatalf("rand.Read: %d, %v", n, err)
	}
	if text := rand.Text(); text == "" || strings.Contains(text, "/") {
		t.Fatalf("rand.Text: %q", text)
	}
	if n := len(argon2.IDKey(buffer, buffer, 1, 8, 1, 33)); n != 33 {
		t.Fatalf("argon2: %d bytes", n)
	}
	if key, err := scrypt.Key(buffer, buffer, 2, 1, 1, 33); len(key) != 33 || err != nil {
		t.Fatalf("scrypt: %d bytes, %v", len(key), err)
	}
}

func TestReadersAndErrors(t *testing.T) {
	buffer := make([]byte, 4)
	for size := range 6 {
		n, err := io.ReadFull(strings.NewReader("abcdef"[:size]), buffer)
		if n != min(size, len(buffer)) || (err == nil) != (n == len(buffer)) {
			t.Fatalf("ReadFull of %d bytes: %d, %v", size, n, err)
		}
	}
	failure := errors.New("failure")
	for _, list := range [][]error{nil, {nil}, {nil, nil}, {failure, nil}, {nil, failure}} {
		empty := !slices.ContainsFunc(list, func(err error) bool { return err != nil })
		if (errors.Join(list...) == nil) != empty {
			t.Fatalf("Join(%v)", list)
		}
	}
	for _, re := range []*regexp.Regexp{regexp.MustCompile(`(a)(b)?`), regexp.MustCompile(`x*`)} {
		for _, s := range words("abx", 4) {
			if groups := re.FindStringSubmatch(s); groups != nil && len(groups) != 1+re.NumSubexp() {
				t.Fatalf("%s: %q", re, groups)
			}
			for _, at := range re.FindAllIndex([]byte(s), -1) {
				if len(at) != 2 || at[0] < 0 || at[0] > at[1] || at[1] > len(s) {
					t.Fatalf("%s: %v in %q", re, at, s)
				}
			}
		}
	}
}

func TestProcesses(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	timed, stop := context.WithTimeout(ctx, time.Hour)
	defer stop()
	cancel(nil)
	if timed.Err() == nil || context.Cause(ctx) == nil {
		t.Fatal("cancellation without a cause did not end the context")
	}
	for _, cmd := range []*exec.Cmd{exec.Command("/none", "a", ""), exec.CommandContext(ctx, "/none", "a", "")} {
		if !slices.Equal(cmd.Args, []string{"/none", "a", ""}) || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil || cmd.SysProcAttr != nil {
			t.Fatalf("new command: %+v", cmd)
		}
	}
	var exit *exec.ExitError
	if err := exec.Command("/bin/sh", "-c", "kill -KILL $$").Run(); !errors.As(err, &exit) || exit.ExitCode() != -1 {
		t.Fatalf("killed child: %v", err)
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGKILL || syscall.SIGKILL != 9 {
		t.Fatalf("wait status: %v", exit.Sys())
	}
	if day := time.Date(2028, time.December, 31, 0, 0, 0, 0, time.UTC).YearDay(); day != 366 {
		t.Fatalf("last day of a leap year: %d", day)
	}
}
