package hardening

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestInheritedListenerNeedsTheSocketOfSystemd(t *testing.T) {
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_PID", "1")
	if _, err := InheritedListener(); err == nil {
		t.Error("the listener of another process was good")
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "2")
	if _, err := InheritedListener(); err == nil {
		t.Error("two listeners were good")
	}
}

func TestListenerOfServesTheGivenSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socket")
	opened, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	file, err := opened.(*net.UnixListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// listenerOf closes what it gets, as the descriptor of systemd is its own.
	descriptor, err := syscall.Dup(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := listenerOf(uintptr(descriptor))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if listener.Addr().String() != path {
		t.Errorf("it listens at %q", listener.Addr())
	}
}
