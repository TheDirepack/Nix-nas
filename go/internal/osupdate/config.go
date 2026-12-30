// Package osupdate deploys a reviewed revision of the NAS configuration. It
// builds a candidate, activates it, checks it and returns to the previous
// system when a check fails. The journal in the state directory names every
// step before it starts; osupdaterule decides what follows a step and what an
// interrupted update left behind.
package osupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Lookup reads one environment variable.
type Lookup func(string) (string, bool)

// Paths are the files that say how an update stands.
type Paths struct {
	Journal       string
	CurrentSystem string
	SystemProfile string
}

// DefaultPaths are the paths on an installed NAS.
func DefaultPaths() Paths {
	return Paths{
		Journal:       "/var/lib/nas-update/journal.json",
		CurrentSystem: "/run/current-system",
		SystemProfile: "/nix/var/nix/profiles/system",
	}
}

type config struct {
	Paths
	directory     string
	machine       string
	configuration string
	stateRoot     string
	cacheDir      string
	desiredState  []string
	// settings are the directories that a rollback puts back.
	settings []string

	storageBackend storageplanrule.Backend

	allowedSigners string
	probe          string

	authentikReady    string
	caddyCA           string
	lanHost           string
	management        string
	firewall          bool
	firewallZone      string
	trustedInterfaces []string
	v2State           string
	v2Pending         string
	copypartySocket   string
	cockpitSocket     string

	// runtime holds the question to the administrator and the answer.
	runtime string

	settle time.Duration
	poll   time.Duration
	answer time.Duration
	retain int
}

func configFrom(lookup Lookup) (config, error) {
	get := func(name, fallback string) string {
		if value, ok := lookup(name); ok && value != "" {
			return value
		}
		return fallback
	}
	number := func(name, fallback string, low, high int) (int, error) {
		value, err := strconv.Atoi(get(name, fallback))
		if err != nil || value < low || value > high {
			return 0, &exitError{2, fmt.Sprintf("%s must be an integer between %d and %d.", name, low, high)}
		}
		return value, nil
	}
	settle, err := number("NAS_UPDATE_APPLICATION_SETTLE_SECONDS", "300", 1, 3600)
	if err != nil {
		return config{}, err
	}
	retain, err := number("NAS_UPDATE_STATE_RETAIN_COUNT", "3", 0, 20)
	if err != nil {
		return config{}, err
	}
	hostname, err := os.Hostname()
	if err != nil {
		return config{}, err
	}
	paths := DefaultPaths()
	return config{
		Paths:          paths,
		directory:      get("NAS_CONFIG_DIR", "/etc/nixos/nixos-nas"),
		machine:        get("NAS_MACHINE_DIR", "/etc/nixos/machine"),
		configuration:  get("NAS_NIXOS_CONFIGURATION", "nas"),
		stateRoot:      filepath.Dir(paths.Journal),
		cacheDir:       get("NAS_UPDATE_CACHE_DIR", "/var/cache/nas-update"),
		storageBackend: storage.Selected(),
		desiredState:   []string{"/var/lib/nas-control/services", "/var/lib/nas-control/services.yaml"},
		settings:       filepath.SplitList(get("NAS_UPDATE_SETTINGS", "")),
		allowedSigners: get("NAS_UPDATE_ALLOWED_SIGNERS_FILE", ""),
		probe:          get("NAS_UPDATE_EXTERNAL_PROBE_COMMAND_JSON", ""),
		authentikReady: "http://127.0.0.1:" + get("NAS_AUTHENTIK_PORT", "1021") +
			get("NAS_AUTHENTIK_PATH", "/identity/") + "-/health/ready/",
		caddyCA:           get("NAS_CADDY_CA_FILE", "/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt"),
		lanHost:           get("NAS_LAN_HOST", hostname+".local"),
		management:        "127.0.0.1:443",
		firewall:          get("NAS_FIREWALL_ENABLED", "1") == "1",
		firewallZone:      get("NAS_FIREWALL_ZONE", "nas-lan"),
		trustedInterfaces: strings.Fields(get("NAS_TRUSTED_INTERFACES", "")),
		v2State:           "/run/nas-control/systemd-reconciled.json",
		v2Pending:         "/run/nas-control/reconcile.pending",
		copypartySocket:   "/run/copyparty/http.sock",
		cockpitSocket:     "/run/nas-cockpit-sso/ws.sock",
		settle:            time.Duration(settle) * time.Second,
		poll:              2 * time.Second,
		answer:            15 * time.Minute,
		runtime:           "/run/nas-update",
		retain:            retain,
	}, nil
}
