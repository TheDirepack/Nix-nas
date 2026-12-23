// Package cockpitapi implements the allow-listed privileged backend for the
// Cockpit NAS page and the first-start setup API served on a Unix socket.
package cockpitapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

const (
	maxPasswordLength      = 4096
	maxStringListItems     = 256
	maxStringListItemRunes = 256
	maxJSONInputBytes      = 128 * 1024
)

var (
	firstStartOps = []string{"appliance", "first-start", "identity", "runtime", "secrets", "state", "storage", "update"}
	// protectedRestartConflicts are the operation classes protected-restart admits against.
	protectedRestartConflicts = []string{"identity", "runtime"}
)

// APIError is an expected appliance operation failure. Status is the HTTP
// status used by the setup API; zero means 400.
type APIError struct {
	Message string
	Status  int
}

func (e *APIError) Error() string { return e.Message }

func apiErrorf(format string, args ...any) error {
	return &APIError{Message: fmt.Sprintf(format, args...)}
}

func statusError(status int, message string) error {
	return &APIError{Message: message, Status: status}
}

func errorStatus(err error) int {
	var api *APIError
	if errors.As(err, &api) && api.Status != 0 {
		return api.Status
	}
	return 400
}

// Runner executes argv without a shell. A type alias, not a defined type:
// Gobra cannot encode a struct field whose type is a defined type with a
// function underlying type.
type Runner = func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error)

// App is the Cockpit worker. Its function fields are the process-level
// seams; New installs the production implementations.
type App struct {
	Cfg    Config
	Stderr io.Writer

	Runner            Runner
	Syslog            func(priority syslog.Priority, message string) error
	BackupStatus      func() (json.RawMessage, error)
	OperationState    func() (oplock.State, error)
	ReserveOperation  func(action string, classes []string) (oplock.OperationReservation, error)
	CancelReservation func(token string) error
	WithOperation     func(action string, classes []string, fn func(oplock.ActiveOperation) error) error
	Hostname          func() (string, error)
	// Now is a monotonic clock in nanoseconds.
	Now func() int64
	// Policy returns the current peer policy for the setup socket.
	Policy func() PeerPolicy
	// ProbeTimeout bounds each overview probe.
	ProbeTimeout time.Duration

	capabilityMu sync.Mutex
	submissionMu sync.Mutex

	startFirstStartFn      func(request FirstStartRequest) (StartOutcome, error)
	firstStartWorkerLiveFn func(job JobID) (bool, error)
	storageHostActiveFn    func() (bool, error)
	writeReplaceFn         func(path, content string) error
}

// New returns an App wired to the host.
func New(cfg Config) *App {
	a := &App{
		Cfg:    cfg,
		Stderr: os.Stderr,
		Runner: nascommon.RunCommand,
		BackupStatus: func() (json.RawMessage, error) {
			return marshalPlain(backupstatus.StatusFromEnvironment())
		},
		OperationState:    oplock.OperationState,
		ReserveOperation:  oplock.ReserveOperation,
		CancelReservation: oplock.CancelReservation,
		WithOperation: func(action string, classes []string, fn func(oplock.ActiveOperation) error) error {
			return oplock.WithOperation(action, classes, oplock.Options{}, fn)
		},
		Hostname:     os.Hostname,
		Now:          monotonicNanos,
		ProbeTimeout: 35 * time.Second,
		Syslog:       defaultSyslog().write,
	}
	a.Policy = a.defaultPolicy
	return a
}

type syslogSink struct {
	mu     sync.Mutex
	writer *syslog.Writer
}

var sharedSyslog = &syslogSink{}

func defaultSyslog() *syslogSink { return sharedSyslog }

func (s *syslogSink) write(priority syslog.Priority, message string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer == nil {
		writer, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, "nas-cockpit-api")
		if err != nil {
			return err
		}
		s.writer = writer
	}
	var err error
	if priority == syslog.LOG_ERR {
		err = s.writer.Err(message)
	} else {
		err = s.writer.Info(message)
	}
	if err != nil {
		_ = s.writer.Close()
		s.writer = nil
	}
	return err
}

func truncateRunes(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit])
}

func (a *App) diagnostic(message string) {
	message = truncateRunes(message, 2000)
	if err := a.Syslog(syslog.LOG_ERR, message); err != nil && a.Cfg.DiagnosticsStderr {
		fmt.Fprintln(a.Stderr, message)
	}
}

func (a *App) info(message string) { _ = a.Syslog(syslog.LOG_INFO, message) }

func tokenHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func isSecretCommand(command []string) bool {
	if len(command) == 0 {
		return false
	}
	name := command[0]
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	return name == "nas-secrets"
}

func (a *App) setupEntry() string {
	if a.Cfg.SetupBin != "" {
		return a.Cfg.SetupBin
	}
	return "nas-setup"
}

func (a *App) operationError(command []string, result nascommon.CommandResult) error {
	reference := tokenHex(6)
	detail := "[secret command output redacted]"
	if !isSecretCommand(command) {
		text := result.Stderr
		if text == "" {
			text = result.Stdout
		}
		detail = truncateRunes(strings.TrimSpace(text), 1000)
		if clean, ok := naslog.Sanitize(detail).(string); ok {
			detail = clean
		}
	}
	a.diagnostic(fmt.Sprintf("nas-cockpit-api reference=%s command=%q rc=%d detail=%q", reference, command, result.ReturnCode, detail))
	// Every caller is an administrator, so the reason need not stay in the journal.
	lines := strings.Split(detail, "\n")
	reason := truncateRunes(lines[len(lines)-1], 300)
	if reason == "" {
		reason = fmt.Sprintf("%s ended with status %d", command[0], result.ReturnCode)
	}
	return apiErrorf("Operation failed: %s (reference %s)", reason, reference)
}

func (a *App) run(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
	return a.Runner(argv, opts)
}

// runChecked turns a nonzero exit into an operation error.
func (a *App) runChecked(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
	result, err := a.run(argv, opts)
	if err != nil {
		return result, err
	}
	if result.ReturnCode != 0 {
		return result, a.operationError(argv, result)
	}
	return result, nil
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

// commandDocument runs argv and returns its JSON object output. When
// optional, failures become {"ok": false, "error": ...} documents instead of
// errors.
func (a *App) commandDocument(argv []string, optional bool, timeout time.Duration, input *string) (json.RawMessage, error) {
	opts := nascommon.RunOptions{Timeout: timeout}
	if input != nil {
		opts.HasInput, opts.Input = true, *input
	}
	result, err := a.run(argv, opts)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (json.RawMessage, error) {
		if optional {
			return mustMarshal(map[string]any{"ok": false, "error": err.Error()}), nil
		}
		return nil, err
	}
	if result.ReturnCode != 0 {
		return fail(a.operationError(argv, result))
	}
	if !json.Valid([]byte(result.Stdout)) {
		return fail(apiErrorf("%s returned invalid JSON", strings.Join(argv, " ")))
	}
	if !isJSONObject([]byte(result.Stdout)) {
		return fail(apiErrorf("%s returned invalid data", strings.Join(argv, " ")))
	}
	return json.RawMessage(strings.TrimSpace(result.Stdout)), nil
}
