package cockpitapi

import (
	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/alert"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"os"
	"time"
)

// Config holds every path and name the worker consults. Production reads it
// from the environment exported by the nas-cockpit-api wrapper; tests set
// fields directly.
type Config struct {
	StorageBackend   storageplanrule.Backend
	StoragePool      string
	StorageVolume    string
	StorageRoot      string
	ConfigDir        string
	PortalModel      string
	FirstStartConfig string
	IdentityURL      string
	PublicHost       string
	SetupBin         string
	// Monitoring says that nas-alert measures the NAS, and Alerts is its directory.
	Monitoring bool
	Alerts     string

	// V2Bin and V2Authority locate the nas-v2 apply-budget probe.
	V2Bin       string
	V2Authority string

	SetupState     string
	SetupActiveJob string
	PagesDirectory string
	SetupCode      string
	CaddyUser      string
	CaddyGroup     string

	// Agents and AgentsWaiting are the settings and the waiting calls of the
	// agents.
	Agents        string
	AgentsWaiting string

	CACertificate    string
	Database         string
	DatabaseCopy     string
	JobsDir          string
	RequestRoot      string
	ReadyPath        string
	TokenWarningPath string

	MaxConnections    int
	SocketTimeout     time.Duration
	DiagnosticsStderr bool
}

// ConfigFromEnv reads the worker configuration. A variable that is set but
// empty overrides its default.
func ConfigFromEnv() Config {
	return ConfigFromLookup(os.LookupEnv)
}

// ConfigFromLookup is ConfigFromEnv over an arbitrary lookup function.
func ConfigFromLookup(lookup func(string) (string, bool)) Config {
	setting := func(key, fallback string) string {
		if value, ok := lookup(key); ok {
			return value
		}
		return fallback
	}
	authority := setting("NAS_V2_DESIRED", "")
	if authority == "" {
		authority = setting("NAS_V2_SPEC", "")
	}
	if authority == "" {
		authority = inputrule.DefaultAuthority
	}
	diagnostics, _ := lookup("NAS_DIAGNOSTICS_STDERR")
	// #nosec G101 -- the token warning setting names a runtime marker file.
	return Config{
		StorageBackend:    storage.Selected(),
		StoragePool:       setting("NAS_STORAGE_POOL", "tank"),
		StorageVolume:     setting("NAS_STORAGE_VOLUME", "tank/nas"),
		StorageRoot:       setting("NAS_STORAGE_ROOT", "/tank"),
		ConfigDir:         setting("NAS_CONFIG_DIR", "/etc/nixos/nixos-nas"),
		PortalModel:       setting("NAS_V2_PORTAL", "/run/nas-control/portal.json"),
		FirstStartConfig:  setting("NAS_FIRST_START_CONFIG", "/var/lib/nas-first-start/first-start.json"),
		IdentityURL:       setting("NAS_IDENTITY_URL", "/identity/if/user/"),
		Monitoring:        setting("NAS_MONITORING", "") == "1",
		Alerts:            alert.Directory,
		PublicHost:        setting("NAS_PUBLIC_HOST", ""),
		SetupBin:          setting("NAS_SETUP_BIN", "nas-setup"),
		V2Bin:             setting("NAS_V2_GO_BIN", "/run/current-system/sw/bin/nas-v2"),
		V2Authority:       authority,
		SetupState:        setting("NAS_SETUP_STATE", "/var/lib/nas-setup/state.json"),
		PagesDirectory:    "/run/current-system/sw/share/cockpit",
		SetupActiveJob:    setting("NAS_SETUP_ACTIVE_JOB", "/run/nas-first-start/active-job.json"),
		SetupCode:         SetupCodePath,
		CaddyUser:         setting("NAS_CADDY_USER", "caddy"),
		CaddyGroup:        setting("NAS_CADDY_GROUP", "caddy"),
		Agents:            agents.Path,
		AgentsWaiting:     agents.WaitingDirectory,
		CACertificate:     setting("NAS_CADDY_CA_FILE", ""),
		Database:          setting(backupstatus.DatabaseEnv, ""),
		DatabaseCopy:      backupstatus.DatabaseCopyPath,
		JobsDir:           "/var/lib/nas-setup/jobs",
		RequestRoot:       "/run/nas-first-start",
		ReadyPath:         "/run/nas-secrets/ready",
		TokenWarningPath:  "/run/nas-secrets/authentik-token-warning",
		MaxConnections:    8,
		SocketTimeout:     30 * time.Second,
		DiagnosticsStderr: diagnostics == "1",
	}
}
