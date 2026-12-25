// Package lanmanagement closes and opens the management plane on the LAN.
//
// A closure starts as a trial. A timer ends it unless an administrator keeps it
// from an SSH session that came over another network after the closure. Only a
// kept closure survives a restart, so a restart also ends a trial.
package lanmanagement

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

const (
	usage = `usage: nas-lan-management {status|close|keep|open}

status  show whether SSH and the administration pages are open on the LAN
close   close them on the LAN for ten minutes
keep    keep them closed; works only in a new SSH session over another network
open    open them again
`
	trialTimer = "nas-lan-management.timer"
	table      = "inet nas-lan-management"
	forget     = "table " + table + "\ndelete table " + table + "\n"
)

var errClosed = errors.New("the administration is already closed on the LAN")

type manager struct {
	config string // the interfaces with SSH beside the LAN
	kept   string // the closure that survives a restart
	closed string // the closure in force; Caddy reads it as well
	cgroup string
	run    func(input string, argv ...string) (string, error)
	stdout io.Writer
}

// Main is the command line. "apply" belongs to the unit that restores the state
// at boot, with a new configuration and at the end of a trial.
func Main(arguments []string, stdout, stderr io.Writer) int {
	m := &manager{
		config: "/etc/nas-control/lan-management.json",
		kept:   "/var/lib/nas-lan-management/closed",
		closed: "/run/nas-lan-management/closed",
		cgroup: "/proc/self/cgroup",
		run:    run,
		stdout: stdout,
	}
	var err error
	switch strings.Join(arguments, " ") {
	case "status":
		err = m.status()
	case "close":
		err = m.change(m.close)
	case "keep":
		err = m.change(m.keep)
	case "open":
		err = m.change(m.open)
	case "apply":
		err = m.change(m.apply)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		if os.Geteuid() != 0 {
			err = errors.New("run this command with sudo")
		}
		fmt.Fprintf(stderr, "nas-lan-management: %v\n", err)
		return 1
	}
	return 0
}

func run(input string, argv ...string) (string, error) {
	result, err := nascommon.RunCommand(argv, nascommon.RunOptions{HasInput: true, Input: input, ShowErrors: true})
	if err != nil {
		return "", err
	}
	if result.ReturnCode != 0 {
		return "", fmt.Errorf("%s failed: %s", argv[0], strings.TrimSpace(result.Stderr))
	}
	return result.Stdout, nil
}

// change runs action with the interfaces of the configuration. It waits for
// another change, such as the end of the trial that "keep" wants to prevent.
func (m *manager) change(action func(networks []string) error) error {
	lock, err := os.OpenFile(filepath.Join(filepath.Dir(m.closed), "lock"), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits
		return err
	}
	var config struct {
		Interfaces []string `json:"interfaces"`
	}
	if err := statefile.ReadDescriptor(m.config, &config); err != nil {
		return err
	}
	return action(config.Interfaces)
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (m *manager) state() (closed, kept bool, err error) {
	closed, closedErr := exists(m.closed)
	kept, keptErr := exists(m.kept)
	return closed, kept, errors.Join(closedErr, keptErr)
}

func (m *manager) status() error {
	closed, err := exists(m.closed)
	if err != nil {
		return err
	}
	if closed {
		fmt.Fprintln(m.stdout, "closed: SSH and the administration pages are not available on the LAN")
	} else {
		fmt.Fprintln(m.stdout, "open: SSH and the administration pages are available on the LAN")
	}
	return nil
}

func (m *manager) close(networks []string) error {
	closed, kept, err := m.state()
	if err != nil {
		return err
	}
	if closed && kept {
		return errClosed
	}
	if !m.connected(networks) {
		return errors.New(`no other network with SSH is connected: add "ssh" to nas.networking.overlays.NAME.management and unlock the NAS first`)
	}
	// Before the closure, which nothing would end otherwise.
	if _, err := m.run("", "systemctl", "restart", trialTimer); err != nil {
		return err
	}
	if err := m.enforce(networks); err != nil {
		return err
	}
	fmt.Fprint(m.stdout, "SSH and the administration pages are closed on the LAN for ten minutes.\n"+
		"Now connect with SSH over the other network and run there:\n\n  sudo nas-lan-management keep\n\n"+
		"Without this command they open again. Connections that already exist stay open.\n")
	return nil
}

func (m *manager) connected(networks []string) bool {
	for _, network := range networks {
		addresses, err := m.run("", "ip", "-o", "address", "show", "dev", network, "scope", "global")
		if err == nil && addresses != "" {
			return true
		}
	}
	return false
}

func (m *manager) keep(networks []string) error {
	closed, kept, err := m.state()
	if err != nil {
		return err
	}
	if !closed {
		return errors.New("the administration is open on the LAN; run nas-lan-management close first")
	}
	if kept {
		return errClosed
	}
	login, err := m.login()
	if err != nil {
		return err
	}
	timer, err := m.run("", "systemctl", "show", "--property=Id,ActiveEnterTimestampMonotonic", trialTimer)
	if err != nil {
		return err
	}
	began, err := strconv.ParseUint(nascommon.ParseSystemdShow(timer)[trialTimer]["ActiveEnterTimestampMonotonic"], 10, 64)
	if err != nil {
		return fmt.Errorf("the start of the closure is unknown: %w", err)
	}
	if !firewallrule.ProvesOtherWay(login, began, networks) {
		return errors.New("this must be an SSH session that you opened over the other network after the closure")
	}
	if err := statefile.Write(m.kept, nil, 0o600); err != nil {
		return err
	}
	fmt.Fprintln(m.stdout, "SSH and the administration pages stay closed on the LAN. \"nas-lan-management open\" opens them again.")
	_, err = m.run("", "systemctl", "stop", trialTimer)
	return err
}

func (m *manager) open([]string) error {
	if err := errors.Join(statefile.Remove(m.kept), m.release()); err != nil {
		return err
	}
	fmt.Fprintln(m.stdout, "SSH and the administration pages are open on the LAN.")
	_, err := m.run("", "systemctl", "stop", trialTimer)
	return err
}

func (m *manager) apply(networks []string) error {
	kept, err := exists(m.kept)
	if firewallrule.LANClosed(kept, networks) {
		return m.enforce(networks)
	}
	return errors.Join(err, m.release())
}

// enforce refuses new SSH connections in a table of its own, before firewalld
// looks at them, and tells Caddy to refuse the administration pages.
func (m *manager) enforce(networks []string) error {
	if _, err := m.run(forget+rules(networks), "nft", "--file", "-"); err != nil {
		return err
	}
	return statefile.Write(m.closed, nil, 0o644)
}

func (m *manager) release() error {
	_, err := m.run(forget, "nft", "--file", "-")
	return errors.Join(err, statefile.Remove(m.closed))
}

func rules(networks []string) string {
	open := `"lo"`
	for _, network := range networks {
		open += ", " + strconv.Quote(network)
	}
	return "table " + table + ` {
  chain input {
    type filter hook input priority filter - 5; policy accept;
    iifname != { ` + open + ` } tcp dport 22 ct state new drop
  }
}
`
}

// login describes the session that runs this command. Its device stays empty when
// the session has no remote address.
func (m *manager) login() (login firewallrule.Login, err error) {
	group, err := os.ReadFile(m.cgroup)
	if err != nil {
		return login, err
	}
	// sudo keeps the process in the control group of its login session.
	_, scope, _ := strings.Cut(string(group), "/session-")
	session, _, found := strings.Cut(scope, ".scope")
	if !found {
		return login, errors.New("this is no login session; use a new SSH session over the other network")
	}
	output, err := m.run("", "loginctl", "show-session", session,
		"--property=Id", "--property=Service", "--property=Remote", "--property=RemoteHost", "--property=TimestampMonotonic")
	if err != nil {
		return login, err
	}
	values := nascommon.ParseSystemdShow(output)[session]
	login.Service, login.Remote = values["Service"], values["Remote"] == "yes"
	if login.Start, err = strconv.ParseUint(values["TimestampMonotonic"], 10, 64); err != nil {
		return login, err
	}
	address, err := netip.ParseAddr(values["RemoteHost"])
	if err != nil {
		return login, nil
	}
	output, err = m.run("", "ip", "-json", "route", "get", address.String())
	if err != nil {
		return login, err
	}
	var routes []struct {
		Device string `json:"dev"`
	}
	if err := json.Unmarshal([]byte(output), &routes); err != nil || len(routes) != 1 {
		return login, fmt.Errorf("the route to %s is unknown", address)
	}
	login.Device = routes[0].Device
	return login, nil
}
