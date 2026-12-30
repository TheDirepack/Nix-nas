package hardening

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
	socket, err := net.Listen("tcp", "127.0.0.1:0")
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
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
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

func TestLimitedConnectionForwardsIOAndDeadlines(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn := &limitedConn{conn: left, release: func() {}}
	defer conn.Close()
	if conn.LocalAddr() != left.LocalAddr() || conn.RemoteAddr() != left.RemoteAddr() {
		t.Fatal("connection addresses changed")
	}
	deadline := time.Now().Add(time.Second)
	if err := errors.Join(conn.SetDeadline(deadline), conn.SetReadDeadline(deadline), conn.SetWriteDeadline(deadline), right.SetDeadline(deadline)); err != nil {
		t.Fatal(err)
	}
	echo := make(chan error, 1)
	go func() {
		data := make([]byte, 4)
		_, err := io.ReadFull(right, data)
		if err == nil {
			_, err = right.Write(data)
		}
		echo <- err
	}()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err := io.ReadFull(conn, data); err != nil || string(data) != "ping" {
		t.Fatalf("received %q: %v", data, err)
	}
	if err := <-echo; err != nil {
		t.Fatal(err)
	}
}

func TestDisableDumps(t *testing.T) {
	const child = "NAS_TEST_DISABLE_DUMPS_CHILD"
	if os.Getenv(child) == "1" {
		if err := DisableDumps(); err != nil {
			t.Fatal(err)
		}
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil || limit.Cur != 0 || limit.Max != 0 {
			t.Fatalf("core limits %+v: %v", limit, err)
		}
		if value, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || value != 0 {
			t.Fatalf("dumpable = %d: %v", value, err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDisableDumps$")
	cmd.Env = append(os.Environ(), child+"=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child failed: %v\n%s", err, output)
	}
}
