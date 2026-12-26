package main

import (
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("NAS_TEST_MCP") == "1" {
		os.Args = append(os.Args[:1], strings.Fields(os.Getenv("NAS_TEST_ARGS"))...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func server(t *testing.T, script string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	name, settings := account.Username, filepath.Join(t.TempDir(), "agents.json")
	command := exec.Command("/bin/sh", "-c", script, self)
	command.Env = append(os.Environ(), "NAS_TEST_MCP=1",
		"NAS_TEST_ARGS="+strings.Join([]string{"--host nas.example --authentik-url http://127.0.0.1:1/identity --peer", name, "--settings", settings, "--waiting /nonexistent"}, " "))
	// scripts/go-coverage.py collects the counters here; the child would not know.
	if directory := flag.Lookup("test.gocoverdir").Value.String(); directory != "" {
		command.Env = append(command.Env, "GOCOVERDIR="+directory)
	}
	return command
}

func TestInheritedListener(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "mcp.sock")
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
	command := server(t, `LISTEN_FDS=1 LISTEN_PID=$$ exec "$0"`)
	command.ExtraFiles = []*os.File{file}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()

	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", socket) }}}
	response, err := client.Get("http://nas/mcp/helper")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, _ := io.ReadAll(response.Body); response.StatusCode != http.StatusNotFound {
		t.Fatalf("%s %s", response.Status, body)
	}
}

func TestItRefusesToOpenAListenerItself(t *testing.T) {
	output, err := server(t, `exec "$0"`).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "systemd passed no listener") {
		t.Fatalf("%v: %s", err, output)
	}
}

func TestItRefusesUnsafeArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--host", "nas.example/x"}, {"--host", "nas.example", "--authentik-url", "http://192.0.2.1:9000"},
		{"--host", "nas.example", "--authentik-url", "http://127.0.0.1:9000", "--peer", "no such user"}, {"--unknown"},
	} {
		if err := run(args); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
}
