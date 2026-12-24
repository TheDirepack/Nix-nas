package peercred

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUIDIsTheUserOfThePeer(t *testing.T) {
	dir, err := os.MkdirTemp("", "nas")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	served, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if uid, ok := UID(served); !ok || int(uid) != os.Getuid() {
		t.Fatalf("UID = %d, %v", uid, ok)
	}
	_ = served.Close()
	if _, ok := UID(served); ok {
		t.Fatal("a closed connection has a peer")
	}
	if _, ok := UID(nil); ok {
		t.Fatal("no connection has a peer")
	}
}
