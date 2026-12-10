package lineio

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func inputPipe(t *testing.T, input string) *os.File {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	if _, err := io.WriteString(writer, input); err != nil {
		_ = writer.Close()
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return reader
}

func TestPlainLineBoundsAndEOF(t *testing.T) {
	for _, input := range []string{"\n", "unterminated", "bad\tline\n", "bad\x7fline\n", "bad\xffline\n", strings.Repeat("x", MaxPlainLine+1) + "\n"} {
		s := NewStdin(inputPipe(t, input))
		if _, err := s.PlainLine(); !errors.Is(err, ErrPlainLine) {
			t.Errorf("PlainLine(%q) error = %v", input, err)
		}
	}
	line := strings.Repeat("x", MaxPlainLine)
	s := NewStdin(inputPipe(t, line+"\nnext\n"))
	if got, err := s.PlainLine(); err != nil || got != line {
		t.Fatalf("bounded line = %q (%v)", got, err)
	}
	if err := s.ExpectEOF(); !errors.Is(err, ErrExtraInput) {
		t.Fatalf("trailing input error = %v", err)
	}
	if got, err := s.PlainLine(); err != nil || got != "ext" {
		t.Fatalf("unexpected read-ahead: %q (%v)", got, err)
	}
	if err := s.ExpectEOF(); err != nil {
		t.Fatal(err)
	}
}

func TestPromptHandlesNonterminalAndClosedInput(t *testing.T) {
	file := inputPipe(t, "test line\n")
	s := NewStdin(file)
	if s.IsTerminal() {
		t.Fatal("pipe reported as a terminal")
	}
	value, err := s.Prompt("test prompt")
	if err != nil || value.Len() != len("test line") {
		t.Fatalf("prompt returned length %d (%v)", value.Len(), err)
	}
	value.Destroy()
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.ExpectEOF(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed descriptor error = %v", err)
	}
	if _, err := s.Prompt("unreachable"); !errors.Is(err, unix.EBADF) {
		t.Fatalf("closed descriptor prompt error = %v", err)
	}
}

func TestPromptRestoresTerminalSettings(t *testing.T) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("test terminal unavailable: %v", err)
	}
	master := os.NewFile(uintptr(fd), "test terminal")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slaveFD, err := unix.Open(fmt.Sprintf("/dev/pts/%d", number), unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("test terminal slave unavailable: %v", err)
	}
	slave := os.NewFile(uintptr(slaveFD), "test terminal slave")
	defer slave.Close()
	before, err := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStdin(slave)
	if !s.IsTerminal() {
		t.Fatal("pty did not report a terminal")
	}
	for _, input := range []string{"test input\n", "\n"} {
		if _, err := io.WriteString(master, input); err != nil {
			t.Fatal(err)
		}
		value, err := s.Prompt("test terminal prompt")
		if (err != nil) != (input == "\n") {
			t.Fatalf("prompt error = %v for %q", err, input)
		}
		value.Destroy()
		after, err := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
		if err != nil || *after != *before {
			t.Fatalf("prompt changed terminal settings: %+v (%v)", after, err)
		}
	}
}
