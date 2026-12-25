package backupstatus

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// stoppedStatus is the exit status of a run that systemd stopped; its unit
// lists the status as a success, so that a lock of the NAS raises no alert.
const stoppedStatus = "130"

var (
	// Replaced by tests to interrupt WriteRecord and the status read ordering.
	removeFile      = os.Remove
	readAttemptFunc = ReadAttempt
)

// Attempt is the start marker of a run (ExecStartPre).
type Attempt struct {
	RunID      string  `json:"runId"`
	StartedAt  string  `json:"startedAt"`
	Repository *string `json:"repository"`
}

// Record is the durable result of a finished run (ExecStopPost).
type Record struct {
	RunID      string  `json:"runId"`
	Result     string  `json:"result"`
	ExitCode   string  `json:"exitCode"`
	ExitStatus string  `json:"exitStatus"`
	StartedAt  *string `json:"startedAt"`
	FinishedAt string  `json:"finishedAt"`
	Repository *string `json:"repository"`
}

func recordPath(policy *Policy, name string, attempt bool) (string, error) {
	if !slices.Contains(RecordNames, name) {
		return "", fail("Unknown backup record: " + name)
	}
	file := name + ".json"
	if attempt {
		file = name + ".attempt.json"
	}
	return filepath.Join(policy.RecordDirectory.String(), file), nil
}

// readRecordFile decodes a record file strictly; a missing, oversized or
// malformed file is reported as absent.
func readRecordFile(path string, target any) bool {
	raw, ok := readBounded(path, maxRecordBytes)
	return ok && decodeStrict(raw, target) == nil
}

// ReadRecord returns the durable result of the last finished run, or nil when
// it is missing or malformed.
func ReadRecord(policy *Policy, name string) (*Record, error) {
	path, err := recordPath(policy, name, false)
	if err != nil {
		return nil, err
	}
	var record Record
	if !readRecordFile(path, &record) || record.Result == "" || record.FinishedAt == "" {
		return nil, nil
	}
	return &record, nil
}

// ReadAttempt returns the start marker of the current or last run, or nil.
func ReadAttempt(policy *Policy, name string) (*Attempt, error) {
	path, err := recordPath(policy, name, true)
	if err != nil {
		return nil, err
	}
	var attempt Attempt
	if !readRecordFile(path, &attempt) || attempt.StartedAt == "" {
		return nil, nil
	}
	return &attempt, nil
}

func ensureRecordDirectory(directory string) error {
	err := os.Mkdir(directory, 0o700)
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(directory), 0o750); err == nil {
			err = os.Mkdir(directory, 0o700)
		}
	}
	if errors.Is(err, fs.ErrExist) {
		if info, statErr := os.Lstat(directory); statErr == nil && info.IsDir() {
			return nil
		}
	}
	return err
}

func writePrivateJSON(path string, value any) (err error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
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
	if _, err = file.Write(append(encoded, '\n')); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(temporary, path); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(directory)
}

func newRunID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func timestamp(at time.Time) string {
	if at.IsZero() {
		at = now()
	}
	return at.UTC().Format(time.RFC3339)
}

func optional(value string, ok bool) *string {
	if ok {
		return &value
	}
	return nil
}

// WriteAttempt records a starting run and the repository it is about to use
// (ExecStartPre). A zero now means the current time.
func WriteAttempt(policy *Policy, name string, now time.Time) (*Attempt, error) {
	path, err := recordPath(policy, name, true)
	if err != nil {
		return nil, err
	}
	runID, err := newRunID()
	if err != nil {
		return nil, err
	}
	attempt := &Attempt{RunID: runID, StartedAt: timestamp(now), Repository: optional(destinationFingerprint(policy, name))}
	if err := writePrivateJSON(path, attempt); err != nil {
		return nil, err
	}
	return attempt, nil
}

func truncateRunes(text string, limit int) string {
	count := 0
	for i := range text {
		if count == limit {
			return text[:i]
		}
		count++
	}
	return text
}

// WriteRecord persists systemd's ExecStopPost result for one backup unit run.
//
// The repository fingerprint comes from the attempt captured at start, so a
// repository file replaced during the run does not relabel its result. A zero
// now means the current time. A run that a lock of the NAS stopped says nothing
// about the backup, so it leaves the last record alone and returns none.
func WriteRecord(policy *Policy, name string, environment map[string]string, now time.Time) (*Record, error) {
	path, err := recordPath(policy, name, false)
	if err != nil {
		return nil, err
	}
	result := environment["SERVICE_RESULT"]
	if !inputrule.Word(result, inputrule.Lower, inputrule.LowerHyphen, 64) {
		return nil, fail("SERVICE_RESULT is missing; run this from ExecStopPost")
	}
	attemptPath, err := recordPath(policy, name, true)
	if err != nil {
		return nil, err
	}
	if result == "success" && environment["EXIT_STATUS"] == stoppedStatus {
		return nil, removeAttempt(attemptPath)
	}
	record := &Record{
		Result:     result,
		ExitCode:   truncateRunes(validText(environment["EXIT_CODE"]), 64),
		ExitStatus: truncateRunes(validText(environment["EXIT_STATUS"]), 64),
		FinishedAt: timestamp(now),
	}
	attempt, _ := readAttemptFunc(policy, name)
	if attempt != nil {
		record.RunID, record.StartedAt, record.Repository = attempt.RunID, &attempt.StartedAt, attempt.Repository
	} else {
		record.Repository = optional(destinationFingerprint(policy, name))
	}
	if record.RunID == "" {
		if record.RunID, err = newRunID(); err != nil {
			return nil, err
		}
	}
	if err := writePrivateJSON(path, record); err != nil {
		return nil, err
	}
	if err := removeAttempt(attemptPath); err != nil {
		return nil, err
	}
	return record, nil
}

func removeAttempt(path string) error {
	if err := removeFile(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func validText(text string) string {
	if utf8.ValidString(text) {
		return text
	}
	return ""
}
