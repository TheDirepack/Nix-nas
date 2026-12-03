package backupstatus

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

var (
	serviceResultPattern = regexp.MustCompile(`\A[a-z][a-z-]{0,63}\z`)

	// Replaced by tests to interrupt WriteRecord and the status read ordering.
	removeFile       = os.Remove
	readAttemptFunc  = ReadAttempt
	isoSecondsLayout = "2006-01-02T15:04:05-07:00"
)

func recordPath(policy *Policy, name string, attempt bool) (string, error) {
	if !slices.Contains(RecordNames, name) {
		return "", fail("Unknown backup record: " + name)
	}
	file := name + ".json"
	if attempt {
		file = name + ".attempt.json"
	}
	return joinPath(pathString(policy.RecordDirectory), file), nil
}

func readJSONObject(path, timestamp string) map[string]any {
	text, ok := readOptionalText(path)
	if !ok {
		return nil
	}
	parsed, err := parseJSON(text)
	if err != nil {
		return nil
	}
	value, isObject := parsed.(map[string]any)
	if !isObject {
		return nil
	}
	if _, isString := value[timestamp].(string); !isString {
		return nil
	}
	return value
}

// ReadRecord returns the durable result of the last finished run, or nil when
// it is missing or malformed.
func ReadRecord(policy *Policy, name string) (map[string]any, error) {
	path, err := recordPath(policy, name, false)
	if err != nil {
		return nil, err
	}
	value := readJSONObject(path, "finishedAt")
	if value == nil {
		return nil, nil
	}
	if _, isString := value["result"].(string); !isString {
		return nil, nil
	}
	return value, nil
}

// ReadAttempt returns the start marker of the current or last run, or nil.
func ReadAttempt(policy *Policy, name string) (map[string]any, error) {
	path, err := recordPath(policy, name, true)
	if err != nil {
		return nil, err
	}
	return readJSONObject(path, "startedAt"), nil
}

func fsyncDirectory(path string) error {
	directory, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY, 0) // #nosec G304 -- sync the directory selected by the backup policy
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func ensureRecordDirectory(directory string) error {
	err := os.Mkdir(directory, 0o700)
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(directory), 0o750); err == nil {
			err = os.Mkdir(directory, 0o700)
		}
	}
	if errors.Is(err, fs.ErrExist) {
		if info, statErr := os.Stat(directory); statErr == nil && info.IsDir() {
			return nil
		}
	}
	return err
}

func writePrivateJSON(path string, value any) (err error) {
	directory := filepath.Dir(path)
	if err = ensureRecordDirectory(directory); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if _, err = file.WriteString(dumps(value, -1) + "\n"); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Chmod(temporary, 0o600); err != nil {
		return err
	}
	if err = os.Rename(temporary, path); err != nil {
		return err
	}
	return fsyncDirectory(directory)
}

func uuid4Hex() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return hex.EncodeToString(raw[:]), nil
}

func isoSeconds(now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return now.Format(isoSecondsLayout)
}

func nullable(value string, ok bool) any {
	if ok {
		return value
	}
	return nil
}

// WriteAttempt records a starting run and the repository it is about to use
// (ExecStartPre). A zero now means the current time.
func WriteAttempt(policy *Policy, name string, now time.Time) (map[string]any, error) {
	path, err := recordPath(policy, name, true)
	if err != nil {
		return nil, err
	}
	runID, err := uuid4Hex()
	if err != nil {
		return nil, err
	}
	fingerprint, ok := RepositoryFingerprint(policy)
	attempt := map[string]any{
		"runId":      runID,
		"startedAt":  isoSeconds(now),
		"repository": nullable(fingerprint, ok),
	}
	if err := writePrivateJSON(path, attempt); err != nil {
		return nil, err
	}
	return attempt, nil
}

func truncateCharacters(text string, limit int) string {
	count := 0
	for i := 0; i < len(text); {
		if count == limit {
			return text[:i]
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
		count++
	}
	return text
}

// WriteRecord persists systemd's ExecStopPost result for one backup unit run.
//
// The repository fingerprint comes from the attempt captured at start, so a
// repository file replaced during the run does not relabel its result. A zero
// now means the current time.
func WriteRecord(policy *Policy, name string, environment map[string]string, now time.Time) (map[string]any, error) {
	path, err := recordPath(policy, name, false)
	if err != nil {
		return nil, err
	}
	result := environment["SERVICE_RESULT"]
	if !serviceResultPattern.MatchString(result) {
		return nil, fail("SERVICE_RESULT is missing; run this from ExecStopPost")
	}
	attempt, _ := readAttemptFunc(policy, name)
	var fingerprint, startedAt, runID any
	if attempt != nil {
		fingerprint, runID, startedAt = attempt["repository"], attempt["runId"], attempt["startedAt"]
	} else if value, ok := RepositoryFingerprint(policy); ok {
		fingerprint = value
	}
	if id, isString := runID.(string); !isString || id == "" {
		generated, err := uuid4Hex()
		if err != nil {
			return nil, err
		}
		runID = generated
	}
	if _, isString := fingerprint.(string); !isString {
		fingerprint = nil
	}
	record := map[string]any{
		"runId":      runID,
		"result":     result,
		"exitCode":   truncateCharacters(environment["EXIT_CODE"], 64),
		"exitStatus": truncateCharacters(environment["EXIT_STATUS"], 64),
		"startedAt":  startedAt,
		"finishedAt": isoSeconds(now),
		"repository": fingerprint,
	}
	if err := writePrivateJSON(path, record); err != nil {
		return nil, err
	}
	attemptPath, err := recordPath(policy, name, true)
	if err != nil {
		return nil, err
	}
	if err := removeFile(attemptPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return record, nil
}

// EnvironmentMap converts KEY=VALUE entries as returned by os.Environ.
func EnvironmentMap(environ []string) map[string]string {
	values := make(map[string]string, len(environ))
	for _, entry := range environ {
		if key, value, found := strings.Cut(entry, "="); found && key != "" {
			values[key] = value
		}
	}
	return values
}
