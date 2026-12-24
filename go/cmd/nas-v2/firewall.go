package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/firewalld"
)

func runFirewall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 firewalld-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("manifest", "", "path to the generated firewalld manifest")
	var host firewalld.Host
	flags.StringVar(&host.Client, "firewall-cmd", "firewall-cmd", "firewall-cmd executable")
	flags.StringVar(&host.Offline, "firewall-offline-cmd", "firewall-offline-cmd", "firewall-offline-cmd executable")
	flags.StringVar(&host.Config, "config-root", "", "firewalld's system configuration directory")
	lan := flags.String("lan-zone", "", "firewalld zone of the trusted LAN that the management policy admits")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	host.Config = filepath.Clean(host.Config)
	if *path == "" || host.Client == "" || host.Offline == "" || !filepath.IsAbs(host.Config) || *lan == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 firewalld-reconcile --manifest FILE --lan-zone ZONE --config-root DIRECTORY [--firewall-cmd FILE] [--firewall-offline-cmd FILE]")
		return 2
	}
	result, err := firewalld.Reconcile(ctx, *path, *lan, host)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 firewalld-reconcile: %v\n", err)
		return 1
	}
	return 0
}
