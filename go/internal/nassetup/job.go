package nassetup

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/privfile"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

const maxJobRequestBytes = 64 * 1024

// jobDocument is the bounded, secret-free result of one first-start job.
type jobDocument struct {
	SchemaVersion  int             `json:"schemaVersion"`
	JobID          string          `json:"jobId"`
	Status         string          `json:"status"`
	StartedAt      *int64          `json:"startedAt,omitempty"`
	CompletedAt    *int64          `json:"completedAt,omitempty"`
	Result         *setupReport    `json:"result,omitempty"`
	Error          string          `json:"error,omitempty"`
	SetupJournal   *journalSummary `json:"setupJournal,omitempty"`
	ManualRecovery *manualRecovery `json:"manualRecovery,omitempty"`
}

// writeJobDocument replaces the job document only along a legal transition: a
// finished document never changes.
func writeJobDocument(path string, document jobDocument) error {
	existing := ""
	if raw, err := os.ReadFile(path); err == nil { // #nosec G304 -- the job document path is the root-owned jobs directory plus a ValidJobID-verified name
		var current struct {
			Status string `json:"status"`
		}
		if decodeLenient(raw, &current) != nil || current.Status == "" {
			current.Status = "?"
		}
		existing = current.Status
	} else if !os.IsNotExist(err) {
		existing = "?"
	}
	if !firststartrule.JobWrite(existing, document.Status) {
		return setupErrorf("The first-start job result %s is %q and cannot become %q", filepath.Base(path), existing, document.Status)
	}
	return opjournal.AtomicWriteJSON(path, document, 0o600)
}

// readSecureJobFile reads a private regular file without following symlinks.
// A root worker additionally requires root ownership so an unprivileged
// writer cannot substitute the request.
func (s *Setup) readSecureJobFile(path, label string, maxBytes int) ([]byte, error) {
	owner := os.Geteuid()
	if s.Euid() == 0 {
		owner = 0
	}
	file, err := privfile.Open(path, owner)
	if err != nil {
		problem, _ := privfile.ProblemOf(err)
		switch problem {
		case privfile.CannotOpen:
			return nil, setupErrorf("Unable to open %s without following symlinks", label)
		case privfile.CannotStat:
			return nil, setupErrorf("Unable to inspect %s", label)
		case privfile.WrongOwner:
			if owner == 0 {
				return nil, setupErrorf("%s must be root-owned", label)
			}
			return nil, setupErrorf("%s must be owned by the invoking user", label)
		case privfile.UntrustedParent:
			return nil, setupErrorf("the directory of %s must be owned by root or the invoking user and not writable by group or other", label)
		case privfile.NotRegular, privfile.GroupOrOther:
			return nil, setupErrorf("%s must be a private regular file", label)
		}
		return nil, setupErrorf("%s must be a private regular file", label)
	}
	defer file.Close()
	value, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil {
		return nil, setupErrorf("Unable to read %s", label)
	}
	if !utf8.Valid(value) {
		clear(value)
		return nil, setupErrorf("%s must be valid UTF-8", label)
	}
	if len(value) > maxBytes {
		clear(value)
		return nil, setupErrorf("%s exceeds its size limit", label)
	}
	return value, nil
}

// pruneFirstStartJobResults bounds the retained job documents by count and age.
func (s *Setup) pruneFirstStartJobResults(root, keep string) {
	type entry struct {
		path    string
		modTime int64
	}
	matches, _ := filepath.Glob(filepath.Join(root, "*.json"))
	var candidates []entry
	for _, path := range matches {
		info, err := os.Stat(path)
		if path == keep || err != nil || !info.Mode().IsRegular() {
			continue
		}
		candidates = append(candidates, entry{path, info.ModTime().UnixNano()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].modTime > candidates[j].modTime })
	slots := s.Cfg.JobRetainCount
	if _, err := os.Stat(keep); err == nil {
		slots--
	}
	slots = max(0, slots)
	now := max(0, s.Now().UnixNano())
	for index, item := range candidates {
		tooOld := setuprule.Expired(now, max(0, item.modTime), s.Cfg.JobRetainSeconds)
		if index >= slots || tooOld {
			_ = os.Remove(item.path)
		}
	}
}

func ensureJobDirectory(root string) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// #nosec G302 -- this is a private job input directory.
	return os.Chmod(root, 0o700)
}

// recoverJobIdentity extracts the bounded result identity of a rejected
// request: only a well-formed job id, never execution fields, so rejected
// detached jobs do not remain pending.
func recoverJobIdentity(request []byte) string {
	var identity struct {
		JobID string `json:"jobId"`
	}
	if decodeLenient(request, &identity) != nil || !firststartrule.ValidJobID(identity.JobID) {
		return ""
	}
	return identity.JobID
}

// RunFirstStartJob is the systemd worker: it validates the root-owned request
// and secret files, deletes them, runs first start and records the outcome
// in a bounded job document that never contains a secret.
func (s *Setup) RunFirstStartJob(requestFile, passwordFile string) (result *setupReport, err error) {
	var jobID, resultPath string
	var secrets setupconfig.FirstStartSecrets
	defer func() {
		if err != nil && resultPath != "" && jobID != "" {
			if ensureJobDirectory(filepath.Dir(resultPath)) == nil {
				s.pruneFirstStartJobResults(filepath.Dir(resultPath), resultPath)
				completed := s.Now().Unix()
				summary, recovery := s.firstStartJobRecovery()
				_ = writeJobDocument(resultPath, jobDocument{
					SchemaVersion: 1, JobID: jobID, Status: "failed", CompletedAt: &completed,
					Error: err.Error(), SetupJournal: summary, ManualRecovery: recovery,
				})
			}
		}
		secrets.KeePass.Password().Destroy()
		secrets.Administrator.Password.Destroy()
		_ = os.Remove(passwordFile)
		_ = os.Remove(requestFile)
	}()

	requestBytes, err := s.readSecureJobFile(requestFile, "First-start job request", maxJobRequestBytes)
	if err != nil {
		return nil, err
	}
	request, err := setupconfig.ParseFirstStartRequest(string(requestBytes))
	if err != nil {
		if recovered := recoverJobIdentity(requestBytes); recovered != "" {
			jobID = recovered
			resultPath = filepath.Join(s.Cfg.jobsDir(), jobID+".json")
		}
		return nil, err
	}
	digest, err := NewPlanDigest(request.PlanDigest)
	if err != nil {
		return nil, setupErrorf("First-start job plan digest is invalid")
	}
	jobID = request.JobID
	resultRoot := s.Cfg.jobsDir()
	resultPath = filepath.Join(resultRoot, jobID+".json")
	if err = ensureJobDirectory(resultRoot); err != nil {
		return nil, err
	}
	s.pruneFirstStartJobResults(resultRoot, resultPath)
	passwordBytes, err := s.readSecureJobFile(passwordFile, "First-start password file", setupconfig.MaxFirstStartSecretBytes)
	if err != nil {
		return nil, err
	}
	secrets, err = setupconfig.ParseFirstStartSecrets(passwordBytes)
	clear(passwordBytes)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(passwordFile)
	_ = os.Remove(requestFile)
	args := FirstStartArgs{
		Config:                  request.Config,
		CreateDatabase:          true,
		ConfirmStorageDevice:    append([]string(nil), request.Devices...),
		AllowDestructiveStorage: request.AllowDestructiveStorage,
		EncryptStorage:          request.EncryptStorage,
		ConfirmPlanDigest:       digest,
		KeepassPassword:         &secrets.KeePass,
		Administrator:           &secrets.Administrator,
	}
	started := s.Now().Unix()
	if err = writeJobDocument(resultPath, jobDocument{SchemaVersion: 1, JobID: jobID, Status: "running", StartedAt: &started}); err != nil {
		return nil, err
	}
	if result, err = s.RunFirstStart(args); err != nil {
		return nil, err
	}
	completed := s.Now().Unix()
	if err = writeJobDocument(resultPath, jobDocument{SchemaVersion: 1, JobID: jobID, Status: "complete", CompletedAt: &completed, Result: result}); err != nil {
		return nil, err
	}
	s.pruneFirstStartJobResults(resultRoot, resultPath)
	return result, nil
}

// ParseSecretPayloadLine validates the one bounded JSON line accepted by
// `first-start --secret-payload-stdin`.
func ParseSecretPayloadLine(reader io.Reader) (setupconfig.FirstStartSecrets, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, setupconfig.MaxFirstStartSecretBytes+2))
	if err != nil {
		return setupconfig.FirstStartSecrets{}, setupErrorf("First-start secret input must be one bounded JSON line")
	}
	defer clear(raw)
	body := raw
	if n := len(body); n > 0 && body[n-1] == '\n' {
		body = body[:n-1]
	}
	if len(raw) > setupconfig.MaxFirstStartSecretBytes || strings.ContainsAny(string(body), "\r\n") {
		return setupconfig.FirstStartSecrets{}, setupErrorf("First-start secret input must be one bounded JSON line")
	}
	return setupconfig.ParseFirstStartSecrets(body)
}
