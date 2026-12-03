// Package backupstatus interprets the configured Restic recovery backup for
// status and readiness. Nix owns the backup configuration and writes a
// non-secret policy file; this package classifies where the configured
// repository lives, reports the last recorded backup and restore-verification
// results, and never returns the repository string itself because a Restic
// repository URL may embed credentials.
package backupstatus

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math/big"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	DefaultPolicyPath    = "/etc/nas-control/backup-policy.json"
	DefaultMountinfoPath = "/proc/self/mountinfo"
	PolicyEnv            = "NAS_BACKUP_POLICY"
	MountinfoEnv         = "NAS_BACKUP_MOUNTINFO"

	maxRepositoryBytes = 4096
)

// RecordNames are the backup units whose runs are recorded.
var RecordNames = []string{"backup", "restore-verify"}

// Error reports an unusable backup policy, repository reference or record name.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

func fail(message string) *Error { return &Error{Message: message} }

// Policy is the validated runtime policy written by modules/nas/internal/backup-policy.nix.
type Policy struct {
	Enabled                 bool
	AllowSamePoolRepository bool
	Replication             bool
	RestoreVerification     bool
	RepositorySource        string
	ZFSPool                 string
	ZFSRoot                 string
	LocalRepository         string
	RecordDirectory         string
	RepositoryFile          string
}

// LoadPolicy reads and validates the policy file at path.
func LoadPolicy(path string) (*Policy, error) {
	display := pathString(path)
	text, ok := readOptionalText(display)
	if !ok {
		return nil, fail("Backup policy is unavailable: " + display)
	}
	parsed, err := parseJSON(text)
	if err != nil {
		return nil, fail("Backup policy is unavailable: " + display)
	}
	value, isObject := parsed.(map[string]any)
	if !isObject || !equalsOne(value["schemaVersion"]) {
		return nil, fail("Backup policy has an unsupported shape: " + display)
	}
	policy := &Policy{}
	for key, target := range map[string]*bool{
		"enabled":                 &policy.Enabled,
		"allowSamePoolRepository": &policy.AllowSamePoolRepository,
		"replication":             &policy.Replication,
		"restoreVerification":     &policy.RestoreVerification,
	} {
		flag, isBool := value[key].(bool)
		if !isBool {
			return nil, fail("Backup policy field " + key + " must be a boolean")
		}
		*target = flag
	}
	source, _ := value["repositorySource"].(string)
	if source != "local" && source != "repository-file" {
		return nil, fail("Backup policy repositorySource must be local or repository-file")
	}
	policy.RepositorySource = source
	for _, field := range []struct {
		key    string
		target *string
	}{
		{"zfsPool", &policy.ZFSPool},
		{"zfsRoot", &policy.ZFSRoot},
		{"localRepository", &policy.LocalRepository},
		{"recordDirectory", &policy.RecordDirectory},
	} {
		text, isString := value[field.key].(string)
		if !isString || text == "" {
			return nil, fail("Backup policy field " + field.key + " must be a non-empty string")
		}
		*field.target = text
	}
	for _, field := range []struct{ key, text string }{
		{"zfsRoot", policy.ZFSRoot},
		{"localRepository", policy.LocalRepository},
		{"recordDirectory", policy.RecordDirectory},
	} {
		if !strings.HasPrefix(field.text, "/") {
			return nil, fail("Backup policy field " + field.key + " must be absolute")
		}
	}
	if source == "repository-file" {
		file, isString := value["repositoryFile"].(string)
		if !isString || !strings.HasPrefix(file, "/") {
			return nil, fail("Backup policy repositoryFile must be an absolute path")
		}
		policy.RepositoryFile = file
	}
	return policy, nil
}

// equalsOne reports whether a decoded JSON value equals 1 under Python's
// comparison (True and 1.0 also equal 1).
func equalsOne(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case interface{ String() string }:
		rational, ok := new(big.Rat).SetString(typed.String())
		return ok && rational.Cmp(big.NewRat(1, 1)) == 0
	}
	return false
}

// ReadRepositoryReference reads the repository string the way Restic's
// --repository-file does.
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
	value := pyStrip(string(raw), "")
	if value == "" || strings.ContainsAny(value, "\n\r") {
		return "", fail("The Restic repository file must contain exactly one repository")
	}
	return value, nil
}

// pyIsSpace matches str.isspace for the characters str.split and str.strip use.
func pyIsSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

func pyStrip(text, cutset string) string {
	if cutset == "" {
		return strings.TrimFunc(text, pyIsSpace)
	}
	return strings.Trim(text, cutset)
}

func readOptionalText(path string) (string, bool) {
	raw, err := os.ReadFile(path) // #nosec G304 -- caller supplies the mount inventory path
	if err != nil || !utf8.Valid(raw) {
		return "", false
	}
	return string(raw), true
}

// ReadOptionalText returns the file's text, or false when it is missing,
// unreadable or not UTF-8. It is how callers obtain the mountinfo argument.
func ReadOptionalText(path string) (string, bool) {
	return readOptionalText(pathString(path))
}

func repositoryReference(policy *Policy) (source, reference string, err error) {
	if policy.RepositorySource == "repository-file" {
		reference, err = ReadRepositoryReference(pathString(policy.RepositoryFile))
		return "repository-file", reference, err
	}
	return "local", policy.LocalRepository, nil
}

func fingerprint(source, reference string) string {
	sum := sha256.Sum256([]byte("nas-backup-repository\x00" + source + "\x00" + reference))
	return hex.EncodeToString(sum[:])
}

// RepositoryFingerprint identifies the destination a run used without storing
// the secret string; ok is false when the reference is unusable.
func RepositoryFingerprint(policy *Policy) (string, bool) {
	source, reference, err := repositoryReference(policy)
	if err != nil {
		return "", false
	}
	return fingerprint(source, reference), true
}
