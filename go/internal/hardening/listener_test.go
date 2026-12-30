package hardening

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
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

func TestLimitListenerRejectsExcessConnectionsAndReusesSlots(t *testing.T) {
	socket, err := net.Listen("unix", filepath.Join(t.TempDir(), "socket"))
	if err != nil {
		t.Fatal(err)
	}
	listener := LimitListener(socket, 1, nil)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("unix", socket.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	dial()
	receive := func() net.Conn {
		t.Helper()
		select {
		case conn := <-accepted:
			return conn
		case <-time.After(time.Second):
			t.Fatal("listener did not admit a connection")
			return nil
		}
	}
	active := receive()
	excess := dial()
	if err := excess.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := excess.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("over-limit connection was not closed: %v", err)
	}
	_ = active.Close()
	_ = active.Close()
	dial()
	_ = receive().Close()
	_ = listener.Close()
	<-stopped
}
