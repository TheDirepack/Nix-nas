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
	second := c.Secret()
	defer second.Destroy()
	if got := string(second.bytes()); got != "more" {
		t.Fatalf("second collection was not independent: %q", got)
	}
	if again := c.Secret(); !again.Empty() {
		again.Destroy()
		t.Fatal("extraction left data in the collector")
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

func TestCollectorLimitDoesNotDependOnEOFChunking(t *testing.T) {
	for _, wrap := range []func(io.Reader) io.Reader{
		func(r io.Reader) io.Reader { return r },
		iotest.DataErrReader,
		iotest.HalfReader,
	} {
		for _, size := range []int{CollectorLimit - 1, CollectorLimit, CollectorLimit + 1} {
			c := NewCollector()
			n, err := c.ReadFrom(wrap(strings.NewReader(strings.Repeat("x", size))))
			if (err != nil) != (size > CollectorLimit) || n != int64(min(size, CollectorLimit)) {
				t.Errorf("size %d: collected %d bytes, error %v", size, n, err)
			}
			c.Wipe()
		}
	}
}

func TestCollectorReportsReadErrorAfterFullBuffer(t *testing.T) {
	c := NewCollector()
	defer c.Wipe()
	reader := io.MultiReader(strings.NewReader(strings.Repeat("x", CollectorLimit)), iotest.ErrReader(io.ErrClosedPipe))
	if n, err := c.ReadFrom(reader); n != CollectorLimit || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read %d, %v", n, err)
	}
}
