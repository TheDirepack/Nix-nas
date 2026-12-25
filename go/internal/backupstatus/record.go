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

var (
	// Replaced by tests to interrupt Finish and the status read ordering.
	removeFile      = os.Remove
	readAttemptFunc = readAttempt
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

// Runs is where the runs of one unit are recorded. The backup units and the
// cloud sync tasks share this format.
type Runs struct {
	Directory, Name string
	// Destination identifies where the unit writes; empty when it is unknown.
	Destination string
	// Hidden says that the destination cannot be read at present, as on a locked
	// NAS. The last result then stays valid.
	Hidden bool
}

func policyRuns(policy *Policy, name string) (Runs, error) {
	if !slices.Contains(RecordNames, name) {
		return Runs{}, fail("Unknown backup record: " + name)
	}
	destination, ok := destinationFingerprint(policy, name)
	if !ok {
		destination = ""
	}
	hidden := name != "replication" && !ok && len(SystemJobs(policy)) != 0 &&
		!secretsShown(filepath.Join(policy.HangarConfiguration.String(), "repos"))
	return Runs{Directory: policy.RecordDirectory.String(), Name: name, Destination: destination, Hidden: hidden}, nil
}

func (r Runs) recordPath() string  { return filepath.Join(r.Directory, r.Name+".json") }
func (r Runs) attemptPath() string { return filepath.Join(r.Directory, r.Name+".attempt.json") }

// readRecordFile decodes a record file strictly; a missing, oversized or
// malformed file is reported as absent.
func readRecordFile(path string, target any) bool {
	raw, ok := readBounded(path, maxRecordBytes)
	return ok && decodeStrict(raw, target) == nil
}

func (r Runs) record() *Record {
	var record Record
	if !readRecordFile(r.recordPath(), &record) || record.Result == "" || record.FinishedAt == "" {
		return nil
	}
	return &record
}

func readAttempt(r Runs) *Attempt {
	var attempt Attempt
	if !readRecordFile(r.attemptPath(), &attempt) || attempt.StartedAt == "" {
		return nil
	}
	return &attempt
}

// ReadRecord returns the durable result of the last finished run, or nil when
// it is missing or malformed.
func ReadRecord(policy *Policy, name string) (*Record, error) {
	runs, err := policyRuns(policy, name)
	if err != nil {
		return nil, err
	}
	return runs.record(), nil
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

func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// Start records a starting run and the destination it is about to use
// (ExecStartPre). A zero now means the current time.
func (r Runs) Start(now time.Time) (*Attempt, error) {
	runID, err := newRunID()
	if err != nil {
		return nil, err
	}
	attempt := &Attempt{RunID: runID, StartedAt: timestamp(now), Repository: optional(r.Destination)}
	if err := writePrivateJSON(r.attemptPath(), attempt); err != nil {
		return nil, err
	}
	return attempt, nil
}

// WriteAttempt records a starting run of a backup unit.
func WriteAttempt(policy *Policy, name string, now time.Time) (*Attempt, error) {
	runs, err := policyRuns(policy, name)
	if err != nil {
		return nil, err
	}
	return runs.Start(now)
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

// Finish persists systemd's ExecStopPost result for one run.
//
// The destination comes from the attempt captured at start, so a repository
// file replaced during the run does not relabel its result. A zero now means
// the current time. A run that systemd stopped, for example because the NAS was
// locked, says nothing about the task: Finish keeps the last result and returns
// none.
func (r Runs) Finish(environment map[string]string, now time.Time) (*Record, error) {
	result := environment["SERVICE_RESULT"]
	if !inputrule.Word(result, inputrule.Lower, inputrule.LowerHyphen, 64) {
		return nil, fail("SERVICE_RESULT is missing; run this from ExecStopPost")
	}
	// systemd reports a stop as a success with another status.
	if status := environment["EXIT_STATUS"]; result == "success" && status != "" && status != "0" {
		return nil, r.Discard()
	}
	record := &Record{
		Result:     result,
		ExitCode:   truncateRunes(validText(environment["EXIT_CODE"]), 64),
		ExitStatus: truncateRunes(validText(environment["EXIT_STATUS"]), 64),
		FinishedAt: timestamp(now),
	}
	if attempt := readAttemptFunc(r); attempt != nil {
		record.RunID, record.StartedAt, record.Repository = attempt.RunID, &attempt.StartedAt, attempt.Repository
	} else {
		record.Repository = optional(r.Destination)
	}
	if record.RunID == "" {
		runID, err := newRunID()
		if err != nil {
			return nil, err
		}
		record.RunID = runID
	}
	if err := writePrivateJSON(r.recordPath(), record); err != nil {
		return nil, err
	}
	return record, r.Discard()
}

// Discard forgets the attempt and keeps the result of the run before it.
func (r Runs) Discard() error {
	if err := removeFile(r.attemptPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// WriteRecord persists the result of one run of a backup unit.
func WriteRecord(policy *Policy, name string, environment map[string]string, now time.Time) (*Record, error) {
	runs, err := policyRuns(policy, name)
	if err != nil {
		return nil, err
	}
	return runs.Finish(environment, now)
}

func validText(text string) string {
	if utf8.ValidString(text) {
		return text
	}
	return ""
}
