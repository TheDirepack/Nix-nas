// Package nassetup is the first-run and account provisioning orchestrator of
// the NAS appliance (nas-setup). It sequences other authorities and owns none
// of them:
//
//   - KeePassXC and nas-secrets own machine and service secrets.
//   - nas-setup-storage owns managed storage creation and encryption.
//   - Authentik and nas-identity-sync own human identities and assignments.
//   - CopyParty owns share ACLs; setup only creates the backing directories.
//   - the Managed Services V2 application files own mutable service lifecycle policy.
//
// The setup JSON therefore contains only base identity roles and optional V2
// service lifecycle modes.
package nassetup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2store"
)

const (
	// SetupApplicationSlug is the Authentik application that serves the wizard.
	SetupApplicationSlug = "nas-setup"
	// BootstrapAdminUser is the disposable first-boot administrator.
	BootstrapAdminUser = "akadmin"
	// StorageMutationUnit is the fixed systemd unit of the pool/dataset mutation.
	StorageMutationUnit = "nas-storage-host-first-start.service"
	// Workflow names the first-run journal.
	Workflow = "first-run-v2"
	// StatusStorageProbeSeconds bounds each probe of the status path: three
	// probes plus status work must finish inside Cockpit's 60 s call.
	StatusStorageProbeSeconds = 12
)

// OperationClasses are the lock classes held by first start.
var OperationClasses = []string{"appliance", "first-start", "identity", "runtime", "secrets", "state", "storage", "update"}

// InstalledPreflightEnv keeps release integrity checks but skips developer tooling.
var InstalledPreflightEnv = map[string]string{
	"NAS_PREFLIGHT_REQUIRE_COMPLETE":    "0",
	"NAS_PREFLIGHT_SKIP_COCKPIT_BUNDLE": "1",
	"NAS_PREFLIGHT_SKIP_FUZZ":           "1",
	"NAS_PREFLIGHT_SKIP_NIX":            "1",
	"NAS_PREFLIGHT_SKIP_TESTS":          "1",
	"NAS_PREFLIGHT_SKIP_TOOLING":        "1",
	"NAS_PREFLIGHT_VERIFY_MANIFEST":     "0",
}

// Config holds every path and policy value the wrapper exports.
type Config struct {
	AdminStatePath         string
	BootstrapRuntimeRoot   string
	KeepassDatabase        string
	KeepassKeyFile         string
	ZFSPool                PoolName
	ZFSDataset             DatasetName
	ZFSRoot                string
	ZFSEncryption          bool
	ShareRoot              string
	SyncthingEnabled       bool
	StatePath              string
	JournalPath            string
	InstallationEvidence   [2]string
	RequireEnrollment      bool
	FirstStartStatusPath   string
	ManagedServicesControl string
	ManagedServicesDesired string
	JobRetainCount         int
	JobRetainSeconds       int64
	CommandTimeout         time.Duration
	CommandMaxOutput       int
	StorageBin             string
	SysBlockRoot           string
	// AllowRoot is NAS_SETUP_ALLOW_ROOT=1: the Cockpit-authorized root execution path.
	AllowRoot bool
}

func envString(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

// envInt reads an optional number. A value outside the range is refused, not
// replaced: a limit nobody chose must not decide what gets deleted or killed.
func envInt(name string, fallback, minimum, maximum int64) (int64, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback, nil
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < minimum || n > maximum {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", name, minimum, maximum)
	}
	return n, nil
}

// ConfigFromEnv reads the environment exported by the nas-setup wrapper.
func ConfigFromEnv() (Config, error) {
	pool, err := NewPoolName(envString("NAS_ZFS_POOL", "tank"))
	if err != nil {
		return Config{}, fmt.Errorf("NAS_ZFS_POOL: %w", err)
	}
	dataset, err := NewDatasetName(envString("NAS_ZFS_DATASET", "tank/nas"), pool)
	if err != nil {
		return Config{}, fmt.Errorf("NAS_ZFS_DATASET: %w", err)
	}
	zfsRoot := envString("NAS_ZFS_ROOT", "/tank")
	timeout, timeoutErr := envInt("NAS_SETUP_COMMAND_TIMEOUT_SECONDS", 900, 1, setuprule.MaxTimeoutSeconds)
	maxOutput, outputErr := envInt("NAS_SETUP_COMMAND_MAX_OUTPUT_BYTES", 256*1024, 4096, 64*1024*1024)
	retainCount, countErr := envInt("NAS_FIRST_START_JOB_RETAIN_COUNT", 20, 1, 1000)
	retainSeconds, secondsErr := envInt("NAS_FIRST_START_JOB_RETAIN_SECONDS", 7*24*60*60, 0, setuprule.MaxRetainSeconds)
	if err := errors.Join(timeoutErr, outputErr, countErr, secondsErr); err != nil {
		return Config{}, err
	}
	return Config{
		AdminStatePath:         envString("NAS_ADMIN_STATE", "/var/lib/nas-setup/local-administrator.json"),
		BootstrapRuntimeRoot:   envString("NAS_BOOTSTRAP_RUNTIME_ROOT", "/var/lib/nas-control-plane"),
		KeepassDatabase:        envString("NAS_KEEPASS_DATABASE", "/var/lib/nas-control-plane/nas-secrets/NAS.kdbx"),
		KeepassKeyFile:         envString("NAS_KEEPASS_KEY_FILE", ""),
		ZFSPool:                pool,
		ZFSDataset:             dataset,
		ZFSRoot:                zfsRoot,
		ZFSEncryption:          os.Getenv("NAS_ZFS_ENCRYPTION_ENABLE") == "1",
		ShareRoot:              envString("NAS_SHARE_ROOT", filepath.Join(zfsRoot, "shares")),
		SyncthingEnabled:       os.Getenv("NAS_SYNCTHING_ENABLE") == "1",
		StatePath:              envString("NAS_SETUP_STATE", "/var/lib/nas-setup/state.json"),
		JournalPath:            envString("NAS_SETUP_JOURNAL", "/var/lib/nas-setup/first-run-journal.json"),
		InstallationEvidence:   [2]string{"/etc/nas-setup", "/var/lib/nas-setup"},
		RequireEnrollment:      os.Getenv("NAS_REQUIRE_INSTALLATION_ENROLLMENT") == "1",
		FirstStartStatusPath:   envString("NAS_FIRST_START_STATUS", "/var/lib/nas-first-start/status.json"),
		ManagedServicesControl: envString("NAS_MANAGED_SERVICES_CONTROL", "nas-managed-services-control"),
		ManagedServicesDesired: envString("NAS_V2_DESIRED", v2store.DefaultPath),
		JobRetainCount:         int(retainCount),
		JobRetainSeconds:       retainSeconds,
		CommandTimeout:         time.Duration(timeout) * time.Second,
		CommandMaxOutput:       int(maxOutput),
		StorageBin:             envString("NAS_SETUP_STORAGE_BIN", "nas-setup-storage"),
		SysBlockRoot:           "/sys/dev/block",
		AllowRoot:              os.Getenv("NAS_SETUP_ALLOW_ROOT") == "1",
	}, nil
}

// LocalHomeRoot is the ZFS-backed home directory root of the permanent administrator.
func (c Config) LocalHomeRoot() string { return filepath.Join(c.ZFSRoot, "homes") }

// AuthentikCredentials is the root-only boot-side credential directory.
func (c Config) AuthentikCredentials() string {
	return filepath.Join(c.BootstrapRuntimeRoot, "authentik-credentials")
}

// AuthentikEnvironment is the one-time Authentik environment file.
func (c Config) AuthentikEnvironment() string {
	return filepath.Join(c.AuthentikCredentials(), "environment")
}

// AuthentikToken is the first-boot superuser API token.
func (c Config) AuthentikToken() string { return filepath.Join(c.AuthentikCredentials(), "api-token") }

// AuthentikOutpostToken is the least-privilege token locked boots use.
func (c Config) AuthentikOutpostToken() string {
	return filepath.Join(c.AuthentikCredentials(), "outpost-token")
}

// SetupBlueprintPath is the mutable Authentik blueprint of the setup application.
func (c Config) SetupBlueprintPath() string {
	return filepath.Join(c.BootstrapRuntimeRoot, "authentik/blueprints/nas-setup.yaml")
}

func (c Config) jobsDir() string { return filepath.Join(filepath.Dir(c.StatePath), "jobs") }
