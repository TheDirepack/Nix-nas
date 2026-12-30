// Command nas-mcp lets agents manage the NAS over the Model Context Protocol.
// systemd passes its listener, which only Caddy can use.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitgate"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/identity"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/mcp"
)

const (
	checkTimeout   = 10 * time.Second
	maxConnections = 32
)

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "nas-mcp:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if err := hardening.DisableDumps(); err != nil {
		return fmt.Errorf("unable to disable process dumps: %w", err)
	}
	if len(args) == 1 && args[0] == "--tools" {
		return json.NewEncoder(os.Stdout).Encode(mcp.Catalogue())
	}
	flags := flag.NewFlagSet("nas-mcp", flag.ContinueOnError)
	name := flags.String("host", "", "name of the NAS in the addresses")
	authentik := flags.String("authentik-url", "", "http://127.0.0.1:PORT address of Authentik")
	peer := flags.String("peer", "caddy", "user that may connect")
	settings := flags.String("settings", agents.Path, "settings of the agents")
	waiting := flags.String("waiting", agents.WaitingDirectory, "directory of the calls that wait")
	if err := flags.Parse(args); err != nil {
		return err
	}
	host, err := identity.NewPublicHost(*name)
	if err != nil || flags.NArg() != 0 {
		return errors.New("--host must be the name of the NAS")
	}
	endpoint, ok := identityrule.ParseEndpoint(*authentik)
	if !ok {
		return errors.New("--authentik-url must be http://127.0.0.1:PORT with an optional path")
	}
	account, err := user.Lookup(*peer)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return err
	}
	listener, err := hardening.InheritedListener()
	if err != nil {
		return err
	}
	audit.OwnRecords()
	gate := cockpitgate.Authentik{URL: endpoint.String(), Timeout: checkTimeout}
	server := &http.Server{
		Handler: &mcp.Server{
			Origin: "https://" + host.String(), AuthentikPath: endpoint.Path(), Claims: gate.Claims,
			Settings: *settings, Waiting: *waiting, App: cockpitapi.New(cockpitapi.ConfigFromEnv()), Now: time.Now,
		},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(hardening.LimitListener(listener, maxConnections, func(conn net.Conn) bool {
			peer, ok := hardening.PeerUID(conn)
			return ok && (peer == 0 || peer == uint32(uid)) // #nosec G115 -- ParseUint read 32 bits
		}))
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	// A running change may take as long as the unit allows.
	return server.Shutdown(context.Background())
}
