// Package backupstatus interprets the configured Restic recovery backup for
// status and readiness. Nix owns the backup configuration and writes a
// non-secret policy file; this package classifies where the configured
// repository lives, reports the last recorded backup and restore-verification
// results, and never returns the repository string itself because a Restic
// repository URL may embed credentials.
package backupstatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	DefaultPolicyPath    = "/etc/nas-control/backup-policy.json"
	DefaultMountinfoPath = "/proc/self/mountinfo"
	PolicyEnv            = "NAS_BACKUP_POLICY"
	MountinfoEnv         = "NAS_BACKUP_MOUNTINFO"

	maxRepositoryBytes = 4096
	maxPolicyBytes     = 64 * 1024
	maxMountinfoBytes  = 16 << 20
	maxRecordBytes     = 64 * 1024

	maxRuntimeStateBytes = 16 << 20
)

// RecordNames are the backup units whose runs are recorded.
var RecordNames = []string{"backup", "restore-verify", "replication"}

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
	// RepositoryFile is the zero Abs when the repository is the local one.
	RepositoryFile  syspath.Abs
	ZFSPool         string
	ZFSRoot         syspath.Abs
	LocalRepository syspath.Abs
	RecordDirectory syspath.Abs
	// RuntimeState lists the snapshots and dumps that the backup must remove.
	RuntimeState syspath.Abs
}

// policyFile is the wire form: every field is required and has one type.
type policyFile struct {
	SchemaVersion       *int    `json:"schemaVersion"`
	Enabled             *bool   `json:"enabled"`
	ReplicationTarget   *string `json:"replicationTarget"`
	RestoreVerification *bool   `json:"restoreVerification"`
	RepositorySource    *string `json:"repositorySource"`
	RepositoryFile      *string `json:"repositoryFile"`
	ZFSPool             *string `json:"zfsPool"`
	ZFSRoot             *string `json:"zfsRoot"`
	LocalRepository     *string `json:"localRepository"`
	RecordDirectory     *string `json:"recordDirectory"`
	RuntimeState        *string `json:"runtimeState"`
}

// readBounded reads at most limit bytes of valid UTF-8 from path.
func readBounded(path string, limit int64) ([]byte, bool) {
	file, err := os.Open(path) // #nosec G304 -- the policy, mount table or record path is root-selected
	if err != nil {
		return nil, false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit || !utf8.Valid(raw) {
		return nil, false
	}
	return raw, true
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
	if file.ZFSPool == nil || !setuprule.ValidPool(*file.ZFSPool) {
		return nil, fail("Backup policy field zfsPool must be a ZFS pool name")
	}
	policy.ZFSPool = *file.ZFSPool
	if file.ReplicationTarget == nil {
		return nil, fail("Backup policy field replicationTarget must be a string")
	}
	policy.ReplicationTarget = *file.ReplicationTarget
	for key, field := range map[string]struct {
		value  *string
		target *syspath.Abs
	}{
		"zfsRoot":         {file.ZFSRoot, &policy.ZFSRoot},
		"localRepository": {file.LocalRepository, &policy.LocalRepository},
		"recordDirectory": {file.RecordDirectory, &policy.RecordDirectory},
		"runtimeState":    {file.RuntimeState, &policy.RuntimeState},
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
	switch {
	case file.RepositorySource == nil:
	case *file.RepositorySource == "local" && file.RepositoryFile == nil:
		return policy, nil
	case *file.RepositorySource == "repository-file" && file.RepositoryFile != nil:
		path, err := syspath.NewAbs(*file.RepositoryFile)
		if err != nil {
			return nil, fail("Backup policy repositoryFile must be a clean absolute path")
		}
		policy.RepositoryFile = path
		return policy, nil
	}
	return nil, fail("Backup policy repositorySource must be local without a repositoryFile or repository-file with one")
}

// UsesRepositoryFile reports whether the repository is named by a private file.
func (p *Policy) UsesRepositoryFile() bool { return !p.RepositoryFile.IsZero() }

func (p *Policy) source() string {
	if p.UsesRepositoryFile() {
		return "repository-file"
	}
	return "local"
}

// ReadRepositoryReference reads the repository string the way Restic's
// --repository-file does: the whole file with surrounding white space removed.
func ReadRepositoryReference(path string) (string, error) {
	file, err := os.Open(path) // #nosec G304 -- repository file path comes from the backup policy
	if err != nil {
		return "", fail("The Restic repository file is unreadable")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxRepositoryBytes+1))
	if err != nil {
		return "", fail("The Restic repository file is unreadable")
	}
	if len(raw) > maxRepositoryBytes {
		return "", fail("The Restic repository file is too large")
	}
	if !utf8.Valid(raw) {
		return "", fail("The Restic repository file is not UTF-8 text")
	}
	value := strings.TrimSpace(string(raw))
	if value == "" || strings.ContainsAny(value, "\n\r") {
		return "", fail("The Restic repository file must contain exactly one repository")
	}
	return value, nil
}

func (p *Policy) repositoryReference() (string, error) {
	if p.UsesRepositoryFile() {
		return ReadRepositoryReference(p.RepositoryFile.String())
	}
	return p.LocalRepository.String(), nil
}

// RepositoryFingerprint identifies the destination a run used without storing
// the secret string; ok is false when the reference is unusable.
func RepositoryFingerprint(policy *Policy) (string, bool) {
	reference, err := policy.repositoryReference()
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256([]byte("nas-backup-repository\x00" + policy.source() + "\x00" + reference))
	return hex.EncodeToString(sum[:]), true
}

// destinationFingerprint identifies where the named unit writes, so that a
// result recorded for another destination does not count for this one.
func destinationFingerprint(policy *Policy, name string) (string, bool) {
	if name != "replication" {
		return RepositoryFingerprint(policy)
	}
	sum := sha256.Sum256([]byte("nas-replication-target\x00" + policy.ReplicationTarget))
	return hex.EncodeToString(sum[:]), policy.ReplicationTarget != ""
}
