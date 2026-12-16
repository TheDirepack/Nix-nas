package cockpitapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const (
	// capabilityHeader carries the setup job capability; the token never
	// appears in URLs, logs, command arguments or environment.
	capabilityHeader = "X-NAS-Setup-Capability"

	capabilityInactivitySeconds = 30 * 60
	capabilityLifetimeSeconds   = 24 * 60 * 60

	scopeJob       = "job-poll-reboot"
	scopeCompleted = "completed-reboot"
)

func monotonicNanos() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

func numberSeconds(v float64) json.Number {
	return json.Number(strconv.FormatFloat(v, 'f', -1, 64))
}

// capabilityRecord is the persisted, hash-named capability state.
type capabilityRecord struct {
	SchemaVersion int    `json:"schemaVersion"`
	Scope         string `json:"scope"`
	JobID         string `json:"jobId,omitempty"`
	PlanDigest    string `json:"planDigest,omitempty"`
	CompletedAt   *int64 `json:"completedAt,omitempty"`
	// Seconds are stored as raw JSON numbers so the on-disk format is unchanged.
	IssuedAt   json.Number `json:"issuedAt"`
	LastUsedAt json.Number `json:"lastUsedAt"`
}

func decodeStrict(data []byte, into any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into) == nil && !decoder.More()
}

// completedIdentity is the durable completed-plan state.
type completedIdentity struct {
	digest      PlanDigest
	completedAt int64
}

func (a *App) setupComplete() bool {
	_, ok := a.completedIdentity()
	return ok
}

func (a *App) completedIdentity() (completedIdentity, bool) {
	data, err := os.ReadFile(a.Cfg.SetupState)
	if err != nil {
		return completedIdentity{}, false
	}
	var state struct {
		Status      string `json:"status"`
		PlanDigest  string `json:"planDigest"`
		CompletedAt *int64 `json:"completedAt"`
	}
	if json.Unmarshal(data, &state) != nil || !isCompleteStatus(state.Status) || state.CompletedAt == nil {
		return completedIdentity{}, false
	}
	digest, err := NewPlanDigest(state.PlanDigest)
	if err != nil {
		return completedIdentity{}, false
	}
	return completedIdentity{digest, *state.CompletedAt}, true
}

func (a *App) capabilityPath(token Capability) string {
	digest := sha256.Sum256([]byte(token.String()))
	return filepath.Join(a.Cfg.CapabilityDir, hex.EncodeToString(digest[:])+".json")
}

// capabilityGuard serializes capability state across service threads and
// processes.
func (a *App) capabilityGuard(fn func()) error {
	a.capabilityMu.Lock()
	defer a.capabilityMu.Unlock()
	if err := os.MkdirAll(a.Cfg.CapabilityDir, 0o700); err != nil {
		return err
	}
	// #nosec G302 -- this is the private capability directory.
	if err := os.Chmod(a.Cfg.CapabilityDir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(a.Cfg.CapabilityDir, ".lock"), os.O_RDWR|os.O_CREATE|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = unix.Flock(int(lock.Fd()), unix.LOCK_UN) }()
	fn()
	return nil
}

// writePrivateReplace atomically replaces path with content through a
// private temporary file in the same directory.
func writePrivateReplace(path, content string) (err error) {
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// #nosec G302 -- this secures the directory containing capability records.
	if err = os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	if _, err = tmp.WriteString(content); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(dir)
}

func (a *App) writeReplace(path, content string) error {
	if a.writeReplaceFn != nil {
		return a.writeReplaceFn(path, content)
	}
	return writePrivateReplace(path, content)
}

func (a *App) writeRecord(path string, record capabilityRecord) error {
	text, err := jsonLine(record)
	if err != nil {
		return err
	}
	return a.writeReplace(path, string(text))
}

func (a *App) issue(record capabilityRecord) (Capability, error) {
	token, err := NewCapability(tokenHex(24))
	if err != nil {
		return Capability{}, err
	}
	var writeErr error
	if err := a.capabilityGuard(func() { writeErr = a.writeRecord(a.capabilityPath(token), record) }); err != nil {
		return Capability{}, err
	}
	return token, writeErr
}

// IssueSetupCapability mints a header capability for one setup job; only its
// hash names the persisted record.
func (a *App) IssueSetupCapability(job JobID) (Capability, error) {
	moment := float64(a.Now()) / 1e9
	return a.issue(capabilityRecord{SchemaVersion: 2, Scope: scopeJob, JobID: job.String(), IssuedAt: numberSeconds(moment), LastUsedAt: numberSeconds(moment)})
}

// IssueCompletedSetupCapability mints reboot-only authority bound to the
// current durable completed plan.
func (a *App) IssueCompletedSetupCapability(status PreparedStart) (Capability, error) {
	identity, ok := a.completedIdentity()
	if !ok || !status.Complete() || status.CompletedAt == nil || *status.CompletedAt != identity.completedAt || !digestEqual(status.PlanDigest, identity.digest) {
		return Capability{}, apiErrorf("Completed setup state no longer matches the current setup plan")
	}
	moment := float64(a.Now()) / 1e9
	completedAt := identity.completedAt
	return a.issue(capabilityRecord{
		SchemaVersion: 2, Scope: scopeCompleted, PlanDigest: identity.digest.String(), CompletedAt: &completedAt,
		IssuedAt: numberSeconds(moment), LastUsedAt: numberSeconds(moment),
	})
}

var validJobStates = map[string]bool{"pending": true, "submitted": true, "running": true, "complete": true, "complete-unverified": true, "failed": true}

// lookup validates a capability of the given scope, refreshes its inactivity
// window and returns the record, or revokes it.
func (a *App) lookup(token Capability, scope string) (capabilityRecord, bool) {
	moment := float64(a.Now()) / 1e9
	path := a.capabilityPath(token)
	var found capabilityRecord
	var valid bool
	_ = a.capabilityGuard(func() {
		// #nosec G304 -- capability records are read under the lock in a root-private directory.
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var record capabilityRecord
		if !decodeStrict(data, &record) || record.SchemaVersion != 2 {
			_ = os.Remove(path)
			return
		}
		issued, issueErr := record.IssuedAt.Float64()
		lastUsed, useErr := record.LastUsedAt.Float64()
		if record.Scope != scope || issueErr != nil || useErr != nil ||
			moment-issued > capabilityLifetimeSeconds || moment-lastUsed > capabilityInactivitySeconds {
			if record.Scope == scope {
				_ = os.Remove(path)
			}
			return
		}
		switch scope {
		case scopeJob:
			job, err := NewJobID(record.JobID)
			if err != nil {
				_ = os.Remove(path)
				return
			}
			status, err := a.firstStartJobStatus(job)
			if err != nil || !validJobStates[status.Status] {
				_ = os.Remove(path)
				return
			}
		case scopeCompleted:
			identity, ok := a.completedIdentity()
			if !ok || record.CompletedAt == nil || *record.CompletedAt != identity.completedAt || record.PlanDigest != identity.digest.String() {
				_ = os.Remove(path)
				return
			}
		}
		record.LastUsedAt = numberSeconds(moment)
		if a.writeRecord(path, record) != nil {
			return
		}
		found, valid = record, true
	})
	return found, valid
}

// LookupSetupCapability resolves a job capability to proof of authority.
func (a *App) LookupSetupCapability(token Capability) (JobAuthority, bool) {
	record, ok := a.lookup(token, scopeJob)
	if !ok {
		return JobAuthority{}, false
	}
	job, err := NewJobID(record.JobID)
	return JobAuthority{job}, err == nil
}

func (a *App) LookupCompletedSetupCapability(token Capability) bool {
	_, ok := a.lookup(token, scopeCompleted)
	return ok
}

func (a *App) revoke(selected func(capabilityRecord) bool) int {
	revoked := 0
	_ = a.capabilityGuard(func() {
		paths, err := filepath.Glob(filepath.Join(a.Cfg.CapabilityDir, "*.json"))
		if err != nil {
			return
		}
		for _, path := range paths {
			// #nosec G304 -- capability records are read under the lock in a root-private directory.
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var record capabilityRecord
			if !decodeStrict(data, &record) || selected(record) {
				if os.Remove(path) == nil {
					revoked++
				}
			}
		}
	})
	return revoked
}

func (a *App) RevokeJobCapabilities(job JobID) int {
	return a.revoke(func(r capabilityRecord) bool { return r.JobID == job.String() })
}

func (a *App) RevokeAllSetupCapabilities() int {
	return a.revoke(func(capabilityRecord) bool { return true })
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
