package identity

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Config carries the validated environment-derived settings of
// nas-identity-sync.
type Config struct {
	AuthentikURL         identityrule.Endpoint
	TokenFile            syspath.Abs
	BootstrapTokenFile   syspath.Abs
	ShareRoot            syspath.Abs
	StatePath            syspath.Abs
	SyncthingJournalPath syspath.Abs
	AccountJournalPath   syspath.Abs
	SyncthingEnabled     bool
	// PublicHost is validated when a command needs it.
	PublicHost         string
	SyncthingURL       identityrule.Endpoint
	SyncthingURLError  string
	SyncthingConfigDir syspath.Abs
	SyncthingUser      syspath.Account
	AutomationRoleWait time.Duration
	Stderr             io.Writer
}

func envOr(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

func envPath(name, fallback string) (syspath.Abs, error) {
	path, err := syspath.NewAbs(envOr(name, fallback))
	if err != nil {
		return syspath.Abs{}, syncErrFrom(err, "%s is not an absolute path: %s", name, err)
	}
	return path, nil
}

// ConfigFromEnv reads and validates the NAS_* environment.
func ConfigFromEnv() (Config, error) {
	cfg := Config{Stderr: os.Stderr, PublicHost: strings.TrimSpace(envOr("NAS_PUBLIC_HOST", "")),
		AutomationRoleWait: 600 * time.Second}
	var ok bool
	if cfg.AuthentikURL, ok = identityrule.ParseEndpoint(envOr("NAS_AUTHENTIK_URL", "http://127.0.0.1:1021/identity")); !ok {
		return Config{}, syncErr("NAS_AUTHENTIK_URL must be http://127.0.0.1:PORT with an optional path")
	}
	var err error
	for _, field := range []struct {
		dest     *syspath.Abs
		env, def string
	}{
		{&cfg.TokenFile, "NAS_AUTHENTIK_TOKEN_FILE", "/run/nas-secrets/authentik/api-token"},
		{&cfg.BootstrapTokenFile, "NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE", "/run/nas-secrets/authentik/bootstrap-token"},
		{&cfg.ShareRoot, "NAS_SHARE_ROOT", "/tank/shares"},
		{&cfg.StatePath, "NAS_IDENTITY_STATE", "/var/lib/nas-identity-sync/state.json"},
		{&cfg.SyncthingJournalPath, "NAS_SYNCTHING_JOURNAL", "/var/lib/nas-identity-sync/syncthing-reconcile-journal.json"},
		{&cfg.AccountJournalPath, "NAS_ACCOUNT_JOURNAL", "/var/lib/nas-identity-sync/account-plan-journal.json"},
		{&cfg.SyncthingConfigDir, "NAS_SYNCTHING_CONFIG_DIR", "/var/lib/syncthing/.config/syncthing"},
	} {
		if *field.dest, err = envPath(field.env, field.def); err != nil {
			return Config{}, err
		}
	}
	switch envOr("NAS_SYNCTHING_ENABLE", "0") {
	case "0":
	case "1":
		cfg.SyncthingEnabled = true
	default:
		return Config{}, syncErr("NAS_SYNCTHING_ENABLE must be 0 or 1")
	}
	if cfg.SyncthingUser, err = syspath.NewAccount(envOr("NAS_SYNCTHING_USER", "syncthing")); err != nil {
		return Config{}, syncErrFrom(err, "NAS_SYNCTHING_USER is invalid: %s", err)
	}
	if raw, ok := os.LookupEnv("NAS_AUTOMATION_ROLE_WAIT_SECONDS"); ok {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds < 0 || seconds > 3600 {
			return Config{}, syncErr("NAS_AUTOMATION_ROLE_WAIT_SECONDS must be an integer from 0 to 3600")
		}
		cfg.AutomationRoleWait = time.Duration(seconds) * time.Second
	}
	cfg.SyncthingURL, cfg.SyncthingURLError = resolveSyncthingURL()
	return cfg, nil
}

// resolveSyncthingURL prefers NAS_SYNCTHING_URL, then the effective V2 state.
// A failure is deferred to the call site so the endpoint can never fall back
// to an address that would receive the API key.
func resolveSyncthingURL() (identityrule.Endpoint, string) {
	if explicit := os.Getenv("NAS_SYNCTHING_URL"); explicit != "" {
		endpoint, ok := identityrule.ParseEndpoint(explicit)
		if !ok {
			return identityrule.Endpoint{}, "NAS_SYNCTHING_URL is invalid"
		}
		return endpoint, ""
	}
	data, err := nascommon.LoadEffectiveAuthority("")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Effective state is absent before the first compile; systemd
			// conditions gate real execution until it exists.
			endpoint, _ := identityrule.LocalEndpoint(8384)
			return endpoint, ""
		}
		return identityrule.Endpoint{}, "unable to resolve syncthing URL from effective state: " + err.Error()
	}
	port, found := syncthingWebPort(data)
	endpoint, ok := identityrule.LocalEndpoint(port)
	if !found || !ok {
		return identityrule.Endpoint{}, "unable to resolve syncthing URL from effective state: syncthing web target port missing in effective state"
	}
	return endpoint, ""
}

// syncthingWebPort reads services.syncthing.routes.web.target.port from the
// effective state (already validated by LoadEffectiveAuthority).
func syncthingWebPort(effective map[string]any) (int, bool) {
	services, _ := effective["services"].(map[string]any)
	service, _ := services["syncthing"].(map[string]any)
	routes, _ := service["routes"].(map[string]any)
	web, _ := routes["web"].(map[string]any)
	target, _ := web["target"].(map[string]any)
	number, ok := nascommon.Number(target["port"])
	if !ok || !nascommon.EqualsInt(target["port"], int(number)) {
		return 0, false
	}
	return int(number), true
}

func (c Config) stderr() io.Writer {
	if c.Stderr != nil {
		return c.Stderr
	}
	return os.Stderr
}
