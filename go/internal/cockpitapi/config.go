package cockpitapi

import (
	"os"
	"time"
)

// Config holds every path and name the worker consults. Production reads it
// from the environment exported by the nas-cockpit-api wrapper; tests set
// fields directly.
type Config struct {
	ZFSPool        string
	ZFSDataset     string
	ZFSRoot        string
	ConfigDir      string
	PortalModel    string
	FirstRunConfig string
	IdentityURL    string
	PublicHost     string
	SetupBin       string

	// V2Bin and V2Authority locate the nas-v2 apply-budget probe.
	V2Bin       string
	V2Authority string

	UpdateManualRecovery string
	SetupState           string
	SetupActiveJob       string
	CapabilityDir        string
	CaddyUser            string
	CaddyGroup           string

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
	get := func(key, fallback string) string {
		if value, ok := lookup(key); ok {
			return value
		}
		return fallback
	}
	authority := get("NAS_V2_DESIRED", "")
	if authority == "" {
		authority = get("NAS_V2_SPEC", "")
	}
	if authority == "" {
		authority = "/var/lib/nas-control/services.yaml"
	}
	diagnostics, _ := lookup("NAS_DIAGNOSTICS_STDERR")
	// #nosec G101 -- the token warning setting names a runtime marker file.
	return Config{
		ZFSPool:              get("NAS_ZFS_POOL", "tank"),
		ZFSDataset:           get("NAS_ZFS_DATASET", "tank/nas"),
		ZFSRoot:              get("NAS_ZFS_ROOT", "/tank"),
		ConfigDir:            get("NAS_CONFIG_DIR", "/etc/nixos/nixos-nas"),
		PortalModel:          get("NAS_V2_PORTAL", "/run/nas-control/portal.json"),
		FirstRunConfig:       get("NAS_FIRST_RUN_CONFIG", "/var/lib/nas-first-start/first-run.json"),
		IdentityURL:          get("NAS_IDENTITY_URL", "/identity/if/user/"),
		PublicHost:           get("NAS_PUBLIC_HOST", ""),
		SetupBin:             get("NAS_SETUP_BIN", "nas-setup"),
		V2Bin:                get("NAS_V2_GO_BIN", "/run/current-system/sw/bin/nas-v2"),
		V2Authority:          authority,
		UpdateManualRecovery: get("NAS_UPDATE_MANUAL_RECOVERY", "/var/lib/nas-update/manual-recovery-required.json"),
		SetupState:           get("NAS_SETUP_STATE", "/var/lib/nas-setup/state.json"),
		SetupActiveJob:       get("NAS_SETUP_ACTIVE_JOB", "/run/nas-first-start/active-job.json"),
		CapabilityDir:        get("NAS_SETUP_CAPABILITY_DIR", "/run/nas-first-start/capabilities"),
		CaddyUser:            get("NAS_CADDY_USER", "caddy"),
		CaddyGroup:           get("NAS_CADDY_GROUP", "caddy"),
		JobsDir:              "/var/lib/nas-setup/jobs",
		RequestRoot:          "/run/nas-first-start",
		ReadyPath:            "/run/nas-secrets/ready",
		TokenWarningPath:     "/run/nas-secrets/authentik-token-warning",
		MaxConnections:       8,
		SocketTimeout:        30 * time.Second,
		DiagnosticsStderr:    diagnostics == "1",
	}
}
