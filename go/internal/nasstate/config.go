// Package nasstate exports, validates, compares and restores signed appliance
// state bundles.
package nasstate

import (
	"fmt"
	"os"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/staterule"
)

// StateError is an expected appliance-state operation failure.
type StateError struct {
	Msg   string
	Cause error
}

func (e *StateError) Error() string { return e.Msg }
func (e *StateError) Unwrap() error { return e.Cause }

func stateErrorf(format string, args ...any) error {
	return &StateError{Msg: fmt.Sprintf(format, args...)}
}

func causedErrorf(cause error, format string, args ...any) error {
	return &StateError{Msg: fmt.Sprintf(format, args...), Cause: cause}
}

const (
	SchemaVersion   = 2
	RegistryVersion = 1
	BundleManifest  = restorerule.BundleManifest
	PayloadRoot     = restorerule.PayloadRoot

	copyChunk = 1024 * 1024
)

// Config carries every environment-selected path and limit.
type Config struct {
	RollbackRoot          string
	RuntimeRoot           string
	RestoreJournal        string
	MaxArchiveMembers     int64
	MaxArchiveBytes       int64
	MaxMetadataBytes      int64
	RollbackRetainCount   int64
	RollbackRetainSeconds int64
	CommandOutputLimit    int64
	ProducerVersion       string
	SourceRevision        string
	SigningKeyPath        string
	RegistryFile          string
	RegistryJSON          *string
	AllowUnprivileged     bool
	ExportQuiesce         bool
	QuiesceUnitsJSON      *string
	RestoreUnitsJSON      string
	EffectivePath         string
	PGDumpCommand         *string
	PGRestoreCommand      *string
	PGCompareCommand      *string
}

// Getenv looks up one environment variable.
type Getenv func(string) (string, bool)

// OSGetenv reads the process environment.
func OSGetenv(key string) (string, bool) { return os.LookupEnv(key) }

// DefaultConfig returns the production defaults.
func DefaultConfig() Config {
	return Config{
		RollbackRoot:          "/var/lib/nas-state",
		RestoreJournal:        "/var/lib/nas-state/restore-operation.json",
		MaxArchiveMembers:     100000,
		MaxArchiveBytes:       20 * 1024 * 1024 * 1024,
		MaxMetadataBytes:      64 * 1024,
		RollbackRetainCount:   5,
		RollbackRetainSeconds: 30 * 24 * 60 * 60,
		CommandOutputLimit:    256 * 1024,
		ProducerVersion:       "unknown",
		SourceRevision:        "unknown",
		SigningKeyPath:        "/run/nas-secrets/state/bundle-signing-key",
		ExportQuiesce:         true,
		EffectivePath:         "/run/nas-control/effective.json",
	}
}

// ConfigFromEnv applies the NAS_STATE_* environment over the defaults.
func ConfigFromEnv(getenv Getenv) (Config, error) {
	cfg := DefaultConfig()
	text := func(key string, target *string) {
		if value, ok := getenv(key); ok {
			*target = value
		}
	}
	optional := func(key string) *string {
		if value, ok := getenv(key); ok {
			return &value
		}
		return nil
	}
	// Out-of-range limits are refused, never clamped: staterule's overflow
	// proofs assume these ranges.
	integer := func(key string, target *int64, lo, hi int64) error {
		value, ok := getenv(key)
		if !ok {
			return nil
		}
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || parsed < lo || parsed > hi {
			return stateErrorf("%s must be an integer from %d to %d", key, lo, hi)
		}
		*target = parsed
		return nil
	}
	text("NAS_STATE_ROLLBACK_ROOT", &cfg.RollbackRoot)
	text("NAS_STATE_RESTORE_JOURNAL", &cfg.RestoreJournal)
	text("NAS_STATE_RUNTIME_ROOT", &cfg.RuntimeRoot)
	text("NAS_VERSION", &cfg.ProducerVersion)
	text("NAS_SOURCE_REVISION", &cfg.SourceRevision)
	text("NAS_STATE_SIGNING_KEY", &cfg.SigningKeyPath)
	text("NAS_STATE_REGISTRY_FILE", &cfg.RegistryFile)
	text("NAS_V2_EFFECTIVE", &cfg.EffectivePath)
	cfg.RegistryJSON = optional("NAS_STATE_REGISTRY_JSON")
	cfg.QuiesceUnitsJSON = optional("NAS_STATE_QUIESCE_UNITS_JSON")
	cfg.PGDumpCommand = optional("NAS_STATE_PG_DUMP_COMMAND")
	cfg.PGRestoreCommand = optional("NAS_STATE_PG_RESTORE_COMMAND")
	cfg.PGCompareCommand = optional("NAS_STATE_PG_COMPARE_COMMAND")
	if value, ok := getenv("NAS_STATE_RESTORE_UNITS_JSON"); ok {
		cfg.RestoreUnitsJSON = value
	}
	if value, _ := getenv("NAS_STATE_ALLOW_UNPRIVILEGED"); value == "1" {
		cfg.AllowUnprivileged = true
	}
	if value, ok := getenv("NAS_STATE_EXPORT_QUIESCE"); ok {
		cfg.ExportQuiesce = value == "1"
	}

	for _, field := range []struct {
		key    string
		target *int64
		lo, hi int64
	}{
		{"NAS_STATE_MAX_ARCHIVE_MEMBERS", &cfg.MaxArchiveMembers, 1, staterule.MaxArchiveMembers},
		{"NAS_STATE_MAX_ARCHIVE_BYTES", &cfg.MaxArchiveBytes, 1, staterule.MaxArchiveBytes},
		{"NAS_STATE_MAX_ARCHIVE_METADATA_BYTES", &cfg.MaxMetadataBytes, 0, staterule.MaxMetadataBytes},
		{"NAS_STATE_ROLLBACK_RETAIN_COUNT", &cfg.RollbackRetainCount, 1, staterule.MaxRetainCount},
		{"NAS_STATE_ROLLBACK_RETAIN_SECONDS", &cfg.RollbackRetainSeconds, 0, setuprule.MaxRetainSeconds},
		{"NAS_STATE_COMMAND_OUTPUT_BYTES", &cfg.CommandOutputLimit, staterule.MinOutputBytes, staterule.MaxOutputBytes},
	} {
		if err := integer(field.key, field.target, field.lo, field.hi); err != nil {
			return Config{}, err
		}
	}
	return cfg, nil
}
