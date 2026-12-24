package main

import (
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("NAS_TEST_GATE") == "1" {
		os.Args = append(os.Args[:1], strings.Fields(os.Getenv("NAS_TEST_ARGS"))...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func gate(t *testing.T, script string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/sh", "-c", script, self)
	command.Env = append(os.Environ(), "NAS_TEST_GATE=1",
		"NAS_TEST_ARGS=--cockpit-socket /nonexistent/ws.sock --authentik-url http://127.0.0.1:1/identity --token-file /nonexistent/token")
	// scripts/go-coverage.py collects the counters here; the child would not know.
	if directory := flag.Lookup("test.gocoverdir").Value.String(); directory != "" {
		command.Env = append(command.Env, "GOCOVERDIR="+directory)
	}
	return command
}

func TestInheritedListener(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "gate.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	command := gate(t, `LISTEN_FDS=1 LISTEN_PID=$$ exec "$0"`)
	command.ExtraFiles = []*os.File{file}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()

	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", socket) }}}
	response, err := client.Get("http://nas/cockpit/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, _ := io.ReadAll(response.Body); response.StatusCode != http.StatusForbidden {
		t.Fatalf("%s %s", response.Status, body)
	}
}

func TestItRefusesToOpenAListenerItself(t *testing.T) {
	output, err := gate(t, `exec "$0"`).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "systemd passed no listener") {
		t.Fatalf("%v: %s", err, output)
	}
}
