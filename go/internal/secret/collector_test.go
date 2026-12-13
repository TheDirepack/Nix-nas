package secret

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestCollector(t *testing.T) {
	c := NewCollector()
	if n, err := c.ReadFrom(iotest.OneByteReader(strings.NewReader("hunter2"))); n != 7 || err != nil {
		t.Fatalf("read %d, %v", n, err)
	}
	s := c.Secret()
	defer s.Destroy()
	if got := string(s.bytes()); got != "hunter2" {
		t.Fatalf("collected %q", got)
	}
	if _, err := c.ReadFrom(strings.NewReader("more")); err != nil {
		t.Fatal(err)
	}
	c.Wipe()
	if !bytes.Equal(c.data, make([]byte, CollectorLimit)) || c.n != 0 {
		t.Fatal("output survived Wipe")
	}
	if _, err := c.Write([]byte("copy")); err == nil {
		t.Fatal("accepted a write")
	}
	if _, err := c.ReadFrom(iotest.ErrReader(io.ErrClosedPipe)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read error: %v", err)
	}
	if n, err := c.ReadFrom(strings.NewReader(strings.Repeat("x", CollectorLimit+1))); err == nil || n != CollectorLimit {
		t.Fatalf("oversized output: %d, %v", n, err)
	}
}
