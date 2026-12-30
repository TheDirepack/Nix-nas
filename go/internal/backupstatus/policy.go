// Package backupstatus reports the state of the backups for the health check
// and Cockpit. Hangar runs them and owns its jobs, repositories and records;
// this package only reads those. It says where each repository lives, how the
// last run and the last restore verification ended, and never returns the
// repository string, because that can hold a password.
package backupstatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	DefaultPolicyPath    = "/etc/nas-control/backup-policy.json"
	DefaultMountinfoPath = "/proc/self/mountinfo"
	PolicyEnv            = "NAS_BACKUP_POLICY"
	MountinfoEnv         = "NAS_BACKUP_MOUNTINFO"

	maxPolicyBytes    = 64 * 1024
	maxMountinfoBytes = 16 << 20
	maxRecordBytes    = 64 * 1024

	maxRuntimeStateBytes = 16 << 20
)

// RecordNames are the units whose runs are recorded here. Hangar records its own.
var RecordNames = []string{"restore-verify", "replication"}

// Error reports an unusable backup policy, repository reference or record name.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

func fail(message string) *Error { return &Error{Message: message} }

// Policy is the validated runtime policy written by modules/nas/internal/backup-policy.nix.
type Policy struct {
	Enabled             bool
	RestoreVerification bool
	// ReplicationTarget is empty when ZFS replication is disabled.
	ReplicationTarget string
	StoragePool       string
	StorageRoot       syspath.Abs
	RecordDirectory   syspath.Abs
	// HangarConfiguration holds jobs and repos, HangarState the records.
	HangarConfiguration syspath.Abs
	HangarState         syspath.Abs
	RcloneConfiguration syspath.Abs
	// SourceTree is where the appliance shows what its backup has to hold.
	SourceTree syspath.Abs
	// RuntimeState lists the snapshots and dumps that the backup must remove.
	RuntimeState syspath.Abs
}

// policyFile is the wire form: every field is required and has one type.
type policyFile struct {
	SchemaVersion       *int    `json:"schemaVersion"`
	Enabled             *bool   `json:"enabled"`
	ReplicationTarget   *string `json:"replicationTarget"`
	RestoreVerification *bool   `json:"restoreVerification"`
	StorageRoot         *string `json:"storageRoot"`
	HangarConfiguration *string `json:"hangarConfiguration"`
	HangarState         *string `json:"hangarState"`
	RcloneConfiguration *string `json:"rcloneConfiguration"`
	SourceTree          *string `json:"sourceTree"`
	RecordDirectory     *string `json:"recordDirectory"`
	RuntimeState        *string `json:"runtimeState"`
}

// readBounded reads at most limit bytes of valid UTF-8 from path.
func readBounded(path string, limit int64) ([]byte, bool) {
	raw, err := readBoundedFile(path, limit)
	return raw, err == nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- the policy, mount table or record path is root-selected
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit || !utf8.Valid(raw) {
		return nil, errors.New("file is too large or is not UTF-8")
	}
	return raw, nil
}

// decodeStrict decodes exactly one JSON value, rejecting unknown fields.
func decodeStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

// LoadPolicy reads and validates the policy file at path.
func LoadPolicy(path string) (*Policy, error) {
	raw, ok := readBounded(path, maxPolicyBytes)
	if !ok {
		return nil, fail("Backup policy is unavailable: " + path)
	}
	var file policyFile
	if decodeStrict(raw, &file) != nil {
		return nil, fail("Backup policy has an unsupported shape: " + path)
	}
	if file.SchemaVersion == nil || *file.SchemaVersion != 1 {
		return nil, fail("Backup policy has an unsupported shape: " + path)
	}
	policy := &Policy{}
	for key, field := range map[string]struct {
		value  *bool
		target *bool
	}{
		"enabled":             {file.Enabled, &policy.Enabled},
		"restoreVerification": {file.RestoreVerification, &policy.RestoreVerification},
	} {
		if field.value == nil {
			return nil, fail("Backup policy field " + key + " must be a boolean")
		}
		*field.target = *field.value
	}
	// Setup chooses the pool, so the policy of the build does not know it.
	policy.StoragePool = os.Getenv("NAS_STORAGE_POOL")
	if !setuprule.ValidPool(policy.StoragePool) {
		return nil, fail("NAS_STORAGE_POOL must name the pool of the NAS")
	}
	if file.ReplicationTarget == nil {
		return nil, fail("Backup policy field replicationTarget must be a string")
	}
	policy.ReplicationTarget = *file.ReplicationTarget
	for key, field := range map[string]struct {
		value  *string
		target *syspath.Abs
	}{
		"storageRoot":         {file.StorageRoot, &policy.StorageRoot},
		"hangarConfiguration": {file.HangarConfiguration, &policy.HangarConfiguration},
		"hangarState":         {file.HangarState, &policy.HangarState},
		"rcloneConfiguration": {file.RcloneConfiguration, &policy.RcloneConfiguration},
		"sourceTree":          {file.SourceTree, &policy.SourceTree},
		"recordDirectory":     {file.RecordDirectory, &policy.RecordDirectory},
		"runtimeState":        {file.RuntimeState, &policy.RuntimeState},
	} {
		if field.value == nil {
			return nil, fail("Backup policy field " + key + " must be a clean absolute path")
		}
		path, err := syspath.NewAbs(*field.value)
		if err != nil {
			return nil, fail("Backup policy field " + key + " must be a clean absolute path")
		}
		*field.target = path
	}
	return policy, nil
}

// destinationFingerprint identifies where the named unit reads or writes, so
// that a result recorded for another destination does not count for this one. It
// is not known while the repositories cannot be read.
func destinationFingerprint(policy *Policy, name string) (string, bool) {
	if name == "replication" {
		sum := sha256.Sum256([]byte("nas-replication-target\x00" + policy.ReplicationTarget))
		return hex.EncodeToString(sum[:]), policy.ReplicationTarget != ""
	}
	digest := sha256.New()
	jobs, _ := readJobs(policy)
	known := false
	for _, job := range jobs {
		if !job.holdsSystem(policy.SourceTree.String()) {
			continue
		}
		identity := policy.destination(job.Repo, nil).identity
		if identity == "" {
			return "", false
		}
		known = true
		_, _ = digest.Write([]byte(job.ID + "\x00" + identity + "\x00"))
	}
	return hex.EncodeToString(digest.Sum(nil)), known
}
