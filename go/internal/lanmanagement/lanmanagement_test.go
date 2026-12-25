package lanmanagement

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// host answers for the programs of the NAS. A closure starts at the time 100.
type host struct {
	*manager
	t       *testing.T
	session string // the properties of the login session
	route   string // the interface that leads to its address
	address string // the address of the VPN
	fail    string // a command that fails
	nft     string // the rules in force
}

func newHost(t *testing.T) *host {
	root := t.TempDir()
	h := &host{t: t, address: "5: wt0 inet 100.64.0.1/10", route: "wt0", session: login("100.64.0.2", "200"), manager: &manager{
		config: filepath.Join(root, "config"), kept: filepath.Join(root, "var/closed"),
		closed: filepath.Join(root, "run/closed"), cgroup: filepath.Join(root, "cgroup"), stdout: io.Discard,
	}}
	h.run = h.answer
	if err := os.Mkdir(filepath.Join(root, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(h.config, `{"interfaces":["wt0"]}`)
	h.write(h.cgroup, "0::/user.slice/user-1000.slice/session-7.scope\n")
	return h
}

func login(address, start string) string {
	return "Id=7\nService=sshd\nRemote=yes\nRemoteHost=" + address + "\nTimestampMonotonic=" + start + "\n"
}

func (h *host) write(path, text string) {
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) answer(input string, argv ...string) (string, error) {
	line := strings.Join(argv, " ")
	switch {
	case h.fail != "" && strings.HasPrefix(line, h.fail):
		return "", errors.New("failed")
	case argv[0] == "nft":
		h.nft = strings.TrimPrefix(input, forget)
	case strings.HasPrefix(line, "loginctl show-session 7 "):
		return h.session, nil
	case strings.HasPrefix(line, "ip -json route get "):
		return `[{"dst":"x","dev":"` + h.route + `"}]`, nil
	case argv[0] == "ip":
		return h.address, nil
	case strings.HasPrefix(line, "systemctl show"):
		return "Id=nas-lan-management.timer\nActiveEnterTimestampMonotonic=100\n", nil
	}
	return "", nil
}

func (h *host) must(action func([]string) error) {
	h.t.Helper()
	if err := h.change(action); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) refuses(action func([]string) error) {
	h.t.Helper()
	if h.change(action) == nil {
		h.t.Fatal("accepted")
	}
}

func (h *host) expect(closed, kept bool) {
	h.t.Helper()
	isClosed, isKept, err := h.state()
	if err != nil || isClosed != closed || isKept != kept || (h.nft != "") != closed {
		h.t.Fatalf("closed %v, kept %v, rules %q, %v", isClosed, isKept, h.nft, err)
	}
}

func TestClosureStaysOnlyWhenKept(t *testing.T) {
	h := newHost(t)
	h.must(h.close)
	h.expect(true, false)
	if !strings.Contains(h.nft, `iifname != { "lo", "wt0" } tcp dport 22 ct state new drop`) {
		t.Fatal(h.nft)
	}
	h.must(h.apply) // the end of the trial, or a restart
	h.expect(false, false)
	h.refuses(h.keep)

	h.must(h.close)
	h.must(h.keep)
	h.must(h.apply)
	h.expect(true, true)
	h.refuses(h.close)

	// A configuration without another way in opens the LAN.
	h.write(h.config, `{"interfaces":[]}`)
	h.must(h.apply)
	h.expect(false, true)
	h.write(h.config, `{"interfaces":["wt0"]}`)
	h.must(h.apply)
	h.expect(true, true)
	h.must(h.open)
	h.expect(false, false)
}

func TestKeepNeedsANewSessionOverAnotherNetwork(t *testing.T) {
	for name, change := range map[string]func(*host){
		"over the LAN":       func(h *host) { h.route = "enp1s0" },
		"before the closure": func(h *host) { h.session = login("100.64.0.2", "99") },
		"local console":      func(h *host) { h.session = "Id=7\nService=login\nRemote=no\nRemoteHost=\nTimestampMonotonic=200\n" },
		"no session":         func(h *host) { h.write(h.cgroup, "0::/system.slice/x.service\n") },
		"unknown address":    func(h *host) { h.session = login("peer.example", "200") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.must(h.close)
			change(h)
			h.refuses(h.keep)
			h.expect(true, false)
		})
	}
}

func TestCloseNeedsAWayBack(t *testing.T) {
	for name, change := range map[string]func(*host){
		"no other network": func(h *host) { h.write(h.config, `{"interfaces":[]}`) },
		"not connected":    func(h *host) { h.address = "" },
		"no timer":         func(h *host) { h.fail = "systemctl restart" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			change(h)
			h.refuses(h.close)
			h.expect(false, false)
		})
	}
}

func TestStatusFollowsTheClosure(t *testing.T) {
	h := newHost(t)
	var output strings.Builder
	h.stdout = &output
	for _, action := range []func([]string) error{h.close, h.open} {
		h.must(action)
		output.Reset()
		if err := h.status(); err != nil {
			t.Fatal(err)
		}
		if closed := strings.HasPrefix(output.String(), "closed:"); closed != (h.nft != "") {
			t.Fatal(output.String())
		}
	}
}

func TestCommandLine(t *testing.T) {
	var output strings.Builder
	if Main([]string{"close", "now"}, io.Discard, &output) != 2 || output.String() != usage {
		t.Fatal(output.String())
	}
	if text, err := run("rules", "cat"); err != nil || text != "rules" {
		t.Fatal(text, err)
	}
	if _, err := run("", "sh", "-c", "echo reason >&2; exit 3"); err == nil || !strings.Contains(err.Error(), "reason") {
		t.Fatal(err)
	}
}
