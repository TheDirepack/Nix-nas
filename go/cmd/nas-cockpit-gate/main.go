// Command nas-cockpit-gate forwards the requests of Caddy to the shared root
// session of Cockpit, and ends them when the administrator behind them loses
// the right to it. systemd passes its listener.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitgate"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// docs/development/invariants.md states the delays that follow from these.
const (
	checkInterval = 20 * time.Second
	checkTimeout  = 5 * time.Second
	outageGrace   = 10 * time.Minute
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "nas-cockpit-gate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if err := hardening.DisableDumps(); err != nil {
		return fmt.Errorf("unable to disable process dumps: %w", err)
	}
	flags := flag.NewFlagSet("nas-cockpit-gate", flag.ContinueOnError)
	socket := flags.String("cockpit-socket", "", "absolute path of the cockpit-ws socket")
	authentik := flags.String("authentik-url", "", "http://127.0.0.1:PORT address of Authentik")
	tokenFile := flags.String("token-file", "", "absolute path of the Authentik API token")
	if err := flags.Parse(args); err != nil {
		return err
	}
	upstream, err := syspath.NewAbs(*socket)
	if err != nil || flags.NArg() != 0 {
		return errors.New("--cockpit-socket must be an absolute path")
	}
	token, err := syspath.NewAbs(*tokenFile)
	if err != nil {
		return errors.New("--token-file must be an absolute path")
	}
	endpoint, ok := identityrule.ParseEndpoint(*authentik)
	if !ok {
		return errors.New("--authentik-url must be http://127.0.0.1:PORT with an optional path")
	}
	listener, err := inheritedListener()
	if err != nil {
		return err
	}
	gate := cockpitgate.New(cockpitgate.Options{
		Authentik: cockpitgate.Authentik{URL: endpoint.String(), TokenFile: token.String(), Timeout: checkTimeout},
		Socket:    upstream.String(),
		Interval:  checkInterval,
		Grace:     outageGrace,
		SignIns:   audit.SignIns,
	})
	server := &http.Server{Handler: gate, ReadHeaderTimeout: 10 * time.Second}
	return server.Serve(listener)
}

// inheritedListener takes the socket that systemd opened. There is no fallback
// to a listener of its own, which could have other permissions.
func inheritedListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("systemd passed no listener")
	}
	file := os.NewFile(3, "nas-cockpit-gate.socket")
	defer file.Close()
	return net.FileListener(file)
}
