package cockpitapi

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func decodeStrict(data []byte, into any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into) == nil && !decoder.More()
}

// setupComplete says that setup recorded its completion.
func (a *App) setupComplete() bool {
	data, err := os.ReadFile(a.Cfg.SetupState)
	if err != nil {
		return false
	}
	var state struct {
		Status string `json:"status"`
	}
	return json.Unmarshal(data, &state) == nil && state.Status == "complete"
}

// writePrivateReplace atomically replaces path with content through a
// private temporary file in the same directory.
func writePrivateReplace(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// #nosec G302 -- this secures the directory containing the record of the job.
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return statefile.WritePrivate(path, []byte(content))
}

// writeReplace treats a record that is in place as written. Whoever cleaned up
// after it would leave a record of a job without its files. A power cut that
// loses the record also ends the job.
func (a *App) writeReplace(path, content string) error {
	write := writePrivateReplace
	if a.writeReplaceFn != nil {
		write = a.writeReplaceFn
	}
	err := write(path, content)
	if outcome.IsCommitted(err) {
		a.diagnostic("warning: " + err.Error())
		return nil
	}
	return err
}

type activeJobRecord struct {
	SchemaVersion int    `json:"schemaVersion"`
	JobID         string `json:"jobId"`
}

func (a *App) recordActiveSetupJob(job JobID) error {
	text, err := jsonLine(activeJobRecord{1, job.String()})
	if err != nil {
		return err
	}
	return a.writeReplace(a.Cfg.SetupActiveJob, string(text))
}

func (a *App) readActiveSetupJob() (JobID, bool) {
	data, err := os.ReadFile(a.Cfg.SetupActiveJob)
	if err != nil {
		return JobID{}, false
	}
	var record activeJobRecord
	if !decodeStrict(data, &record) || record.SchemaVersion != 1 {
		a.clearActiveSetupJob()
		return JobID{}, false
	}
	job, err := NewJobID(record.JobID)
	if err != nil {
		a.clearActiveSetupJob()
		return JobID{}, false
	}
	return job, true
}

func (a *App) clearActiveSetupJob() { _ = os.Remove(a.Cfg.SetupActiveJob) }
