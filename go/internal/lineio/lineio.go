// +gobra

// Package lineio reads secret lines from stdin without userspace buffering,
// so no copy of a secret survives in a bufio buffer and child processes
// never inherit unread payload bytes.
package lineio

import (
	"errors"
	"io"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

// Stdin reads one byte per system call.
type Stdin struct {
	f   *os.File
	one [1]byte
}

const maxEmptyReads = 100

/*@
pred (s *Stdin) Mem() {
	acc(&s.f) && acc(&s.one) && s.one[0] == 0
}
@*/

// NewStdin wraps f, normally os.Stdin.
//
// @ ensures res != nil && res.Mem()
// @ decreases
func NewStdin(f *os.File) (res *Stdin) {
	res = &Stdin{f: f}
	// @ fold res.Mem()
	return res
}

// ReadByte implements io.ByteReader.
//
// @ preserves s.Mem()
// @ decreases _
func (s *Stdin) ReadByte() (c byte, err error) {
	// @ unfold s.Mem()
	// @ invariant acc(&s.f) && acc(&s.one) && s.one[0] == 0
	// @ invariant 0 <= attempts && attempts <= maxEmptyReads
	// @ decreases maxEmptyReads - attempts
	for attempts := 0; attempts < maxEmptyReads; attempts++ {
		n, err := s.f.Read(s.one[:])
		c := s.one[0]
		s.one[0] = 0
		if n == 1 {
			// @ fold s.Mem()
			return c, nil
		}
		if err != nil {
			// @ fold s.Mem()
			return 0, err
		}
	}
	// @ fold s.Mem()
	return 0, io.ErrNoProgress
}

// Line reads one bounded secret line.
//
// @ requires s.Mem() && acc(hardening.DumpsDisabled(), _)
// @ ensures s.Mem() && res.Mem()
// @ ensures err != nil ==> res.View() == seq[byte]{}
// @ ensures err == nil ==> 0 < len(res.View()) && len(res.View()) <= secret.MaxLineRunes*utf8.UTFMax
// @ ensures err == nil ==> forall i int :: { res.View()[i] } 0 <= i && i < len(res.View()) ==> res.View()[i] != 0 && res.View()[i] != '\n'
// @ decreases
func (s *Stdin) Line() (res secret.Secret, err error) {
	return secret.ReadLine(s, secret.MaxLineRunes)
}

// ErrExtraInput means bytes followed the expected lines.
const ErrExtraInput inputError = "unexpected extra input"

// ExpectEOF rejects any further byte on stdin.
//
// @ preserves s.Mem()
// @ decreases _
func (s *Stdin) ExpectEOF() error {
	_, err := s.ReadByte()
	return requireEOF(err, io.EOF)
}

// @ ensures (res == nil) == errors.Is(err, eof)
// @ ensures !errors.Is(err, eof) && err != nil ==> res === err
// @ decreases
func requireEOF(err, eof error) (res error) {
	if errors.Is(err, eof) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrExtraInput
}

// IsTerminal reports whether stdin is a terminal.
//
// @ preserves acc(s.Mem(), 1/2)
// @ decreases
func (s *Stdin) IsTerminal() bool {
	// @ unfold acc(s.Mem(), 1/2)
	_, err := unix.IoctlGetTermios(int(s.f.Fd()), unix.TCGETS) // #nosec -- fd fits int
	// @ fold acc(s.Mem(), 1/2)
	return err == nil
}

// Prompt writes prompt to stderr and reads a line with echo disabled when
// stdin is a terminal. The trailing newline goes to stderr so stdout stays
// clean for commands whose output is a secret.
//
// @ requires s.Mem() && acc(hardening.DumpsDisabled(), _)
// @ ensures s.Mem() && res.Mem()
// @ ensures err != nil ==> res.View() == seq[byte]{}
// @ decreases
func (s *Stdin) Prompt(prompt string) (res secret.Secret, err error) {
	// @ unfold acc(s.Mem(), 1/2)
	fd := int(s.f.Fd()) // #nosec -- fd fits int
	// @ fold acc(s.Mem(), 1/2)
	saved, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	restore := err == nil
	switch {
	case err == nil:
		quiet /*@@@*/ := *saved
		quiet.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
			// @ fold secret.Secret{}.Mem()
			return secret.Secret{}, err
		}
	case !errors.Is(err, unix.ENOTTY):
		// @ fold secret.Secret{}.Mem()
		return secret.Secret{}, err
	}
	_, _ = io.WriteString(os.Stderr, prompt)
	line, err := s.Line()
	_, _ = io.WriteString(os.Stderr, "\n")
	if restore {
		if restoreErr := unix.IoctlSetTermios(fd, unix.TCSETS, saved); restoreErr != nil {
			line.Destroy()
			return line, errors.Join(err, restoreErr)
		}
	}
	return line, err
}

// ErrPlainLine rejects a non-secret line with control characters, invalid
// UTF-8 or no terminating newline.
const ErrPlainLine inputError = "malformed input line"

type inputError string

/*@
pred (e inputError) ErrorMem() { true }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e inputError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e inputError) Duplicate() {
	fold e.ErrorMem()
}

inputError implements error
@*/

// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e inputError) Error() string { return string(e) }

// MaxPlainLine bounds a non-secret line; a sysfs device path can exceed 255.
const MaxPlainLine = 1024

// PlainLine reads one bounded non-secret line such as a username.
//
// @ preserves s.Mem()
// @ ensures err == nil ==> 1 <= len(res) && len(res) <= MaxPlainLine
// @ ensures err == nil ==> forall i int :: { res[i] } 0 <= i && i < len(res) ==> res[i] >= 0x20 && res[i] != 0x7f
// @ ensures err == nil ==> utf8.ValidString(res)
// @ decreases
func (s *Stdin) PlainLine() (res string, err error) {
	var out []byte
	// @ invariant s.Mem()
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ invariant len(out) == reads
	// @ invariant forall j int :: { out[j] } 0 <= j && j < len(out) ==> out[j] >= 0x20 && out[j] != 0x7f
	// @ invariant 0 <= reads && reads <= MaxPlainLine+1
	// @ decreases MaxPlainLine + 1 - reads
	for reads := 0; reads <= MaxPlainLine; reads++ {
		c, err := s.ReadByte()
		if err != nil {
			return "", ErrPlainLine
		}
		if c == '\n' {
			line := string(out)
			if len(out) == 0 || !utf8.ValidString(line) {
				return "", ErrPlainLine
			}
			// @ assert len(line) == len(out)
			return line, nil
		}
		if c < 0x20 || c == 0x7f {
			return "", ErrPlainLine
		}
		out = append( /*@ perm(1/2), @*/ out, c)
	}
	return "", ErrPlainLine
}
