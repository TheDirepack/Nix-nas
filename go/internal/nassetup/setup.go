package nassetup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setupkp"
)

// SetupError is an expected setup failure.
type SetupError = setupconfig.SetupError

func setupErrorf(format string, args ...any) error {
	return &SetupError{Msg: fmt.Sprintf(format, args...)}
}

// Completed is the outcome of one child process.
type Completed struct {
	Command    []string
	Stdout     string
	Stderr     string
	ReturnCode int
	// Secret is the stdout of a command run with SecretOutput.
	Secret secret.Secret
}

// RunOpts tunes one child process. The zero value checks the exit status,
// captures output and uses the configured timeout.
type RunOpts struct {
	// Input carries secret stdin; it is consumed by the call.
	Input *secret.Payload
	// OwnErrors keeps the stderr of a program of this repository that reads
	// Input: those hold secrets in types that never print. Any other program's
	// stderr is dropped.
	OwnErrors bool
	// InputText carries non-secret stdin when HasInputText is set.
	InputText    string
	HasInputText bool
	NoCheck      bool
	NoCapture    bool
	// SecretOutput returns stdout as Completed.Secret instead of text.
	SecretOutput bool
	Env          map[string]string
	Timeout      time.Duration
}

// Runner executes argv without a shell. The error is non-nil only when the
// command could not be started; a timeout reports return code 124.
type Runner interface {
	Exec(argv []string, opts RunOpts) (Completed, error)
}

// UserInfo is the passwd entry of an account.
type UserInfo struct {
	Name string
	UID  int
	GID  int
	Home string
}

// FileStat is the subset of stat(2) the storage checks need.
type FileStat struct {
	IsBlock bool
	Rdev    uint64
}

// Setup holds the configuration and every host seam. NewSetup wires the real
// host; tests replace individual fields.
type Setup struct {
	Cfg    Config
	Runner Runner

	Euid        func() int
	Username    func() string
	LookupUser  func(name string) (UserInfo, error)
	GroupExists func(name string) (bool, error)
	Now         func() time.Time
	Sleep       func(time.Duration)
	Dial        func(address string, timeout time.Duration) error
	Stat        func(path string) (FileStat, error)
	Stdin       io.Reader
	Stderr      io.Writer
	// Prompt reads a secret line from the controlling terminal without echo.
	Prompt func(label string) (secret.Secret, error)

	// Acquire holds the appliance mutation lock while fn runs.
	Acquire           func(action string, classes []string, blocking bool, fn func() error) error
	CancelReservation func(token string) error
	CoordinationToken func() (string, error)

	// FS performs privileged changes inside service-owned directories.
	FS rootFS

	// ReadFile probes journal readability before any privileged escalation.
	ReadFile func(path string) ([]byte, error)
	// RunFirstRun is the first-run implementation the job worker invokes.
	RunFirstRun func(args FirstRunArgs) (*setupReport, error)

	// VerifyDatabase opens or creates the KDBX through setupkp.
	VerifyDatabase func(db *setupkp.Database, mode setupkp.Mode, pw secret.KeePassPassword, admin *secret.Secret, dataset setupkp.DatasetEncryption) (setupkp.Result, error)
}

// NewSetup wires the real host and the environment-derived configuration.
func NewSetup() (*Setup, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	s := &Setup{
		Cfg:    cfg,
		Runner: osRunner{maxOutput: cfg.CommandMaxOutput},
		Euid:   os.Geteuid,
		Username: func() string {
			if u, err := user.LookupId(strconv.Itoa(os.Geteuid())); err == nil {
				return u.Username
			}
			return strconv.Itoa(os.Geteuid())
		},
		LookupUser: lookupUser,
		GroupExists: func(name string) (bool, error) {
			_, err := user.LookupGroup(name)
			if errors.As(err, new(user.UnknownGroupError)) {
				return false, nil
			}
			return err == nil, err
		},
		Now:   time.Now,
		Sleep: time.Sleep,
		Dial: func(address string, timeout time.Duration) error {
			connection, err := net.DialTimeout("tcp", address, timeout)
			if err != nil {
				return err
			}
			return connection.Close()
		},
		Stat: func(path string) (FileStat, error) {
			var info unix.Stat_t
			if err := unix.Stat(path, &info); err != nil {
				return FileStat{}, &os.PathError{Op: "stat", Path: path, Err: err}
			}
			return FileStat{IsBlock: info.Mode&unix.S_IFMT == unix.S_IFBLK, Rdev: uint64(info.Rdev)}, nil //nolint:unconvert
		},
		Stdin:  os.Stdin,
		Stderr: os.Stderr,
		Prompt: promptNoEcho,
		Acquire: func(action string, classes []string, blocking bool, fn func() error) error {
			return oplock.WithOperation(action, classes, oplock.Options{Blocking: blocking}, func(oplock.ActiveOperation) error { return fn() })
		},
		CancelReservation: oplock.CancelReservation,
		CoordinationToken: oplock.CurrentCoordinationToken,
	}
	s.ReadFile = os.ReadFile
	s.FS = hostRootFS{s}
	s.RunFirstRun = s.FirstRun
	s.VerifyDatabase = func(db *setupkp.Database, mode setupkp.Mode, pw secret.KeePassPassword, admin *secret.Secret, dataset setupkp.DatasetEncryption) (setupkp.Result, error) {
		runner := cmdexec.NewOS()
		runner.NonInteractive = true
		db.Runner = runner
		db.Escalate = runner.Escalate
		return db.VerifyOrCreate(context.Background(), mode, pw, admin, dataset)
	}
	return s, nil
}

func lookupUser(name string) (UserInfo, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return UserInfo{}, err
	}
	uid, uidErr := strconv.Atoi(u.Uid)
	gid, gidErr := strconv.Atoi(u.Gid)
	if err := errors.Join(uidErr, gidErr); err != nil {
		return UserInfo{}, err
	}
	return UserInfo{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir}, nil
}

func (s *Setup) progress(format string, args ...any) {
	_, _ = fmt.Fprintf(s.Stderr, "nas-setup: "+format+"\n", args...)
}

func formatSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'g', 6, 64)
}

// run executes argv, mapping a timeout and (unless NoCheck) a failure to SetupError.
func (s *Setup) run(argv []string, opts RunOpts) (Completed, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = s.Cfg.CommandTimeout
	}
	result, err := s.Runner.Exec(argv, opts)
	if err != nil {
		return Completed{}, err
	}
	result.Command = argv
	rendered := renderCommand(argv)
	if result.ReturnCode == 124 {
		return result, setupErrorf("Command timed out after %s seconds: %s", formatSeconds(opts.Timeout), rendered)
	}
	if !opts.NoCheck && result.ReturnCode != 0 {
		detail := strings.TrimSpace(result.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(result.Stdout)
		}
		if detail == "" {
			detail = fmt.Sprintf("exit status %d", result.ReturnCode)
		}
		return result, setupErrorf("Command failed: %s: %s", rendered, detail)
	}
	return result, nil
}

// renderCommand joins argv for messages that reach job documents and logs. The
// coordination token would let a reader act under this operation's lock.
func renderCommand(argv []string) string {
	words := make([]string, len(argv))
	for i, word := range argv {
		if strings.HasPrefix(word, oplock.CoordinationTokenEnv+"=") {
			word = oplock.CoordinationTokenEnv + "=" + secret.Redacted
		}
		words[i] = word
	}
	return strings.Join(words, " ")
}

func (s *Setup) currentUsername() string { return s.Username() }

// localAdministratorUsername is the configured permanent administrator, or the
// bootstrap identity until one has been persisted.
func (s *Setup) localAdministratorUsername() string {
	raw, err := os.ReadFile(s.Cfg.AdminStatePath)
	if err != nil {
		return BootstrapAdminUser
	}
	var state struct {
		Username Username `json:"username"`
	}
	if err := decodeStrict(raw, &state); err != nil {
		return BootstrapAdminUser
	}
	if state.Username.String() == "" {
		return BootstrapAdminUser
	}
	return state.Username.String()
}

// adminCommand wraps argv to run as the configured local administrator.
func (s *Setup) adminCommand(argv []string) ([]string, error) {
	administrator := s.localAdministratorUsername()
	current := s.currentUsername()
	if current == administrator {
		return append([]string(nil), argv...), nil
	}
	if s.Euid() == 0 {
		info, err := s.LookupUser(administrator)
		if err != nil {
			return nil, setupErrorf("Configured local administrator does not exist: %s", administrator)
		}
		wrapped := []string{"runuser", "-u", administrator, "--", "env", "--chdir=" + info.Home, "HOME=" + info.Home, "PATH=" + os.Getenv("PATH")}
		return append(wrapped, argv...), nil
	}
	return nil, setupErrorf("Run nas-setup as %s or root, not %s", administrator, current)
}

func (s *Setup) runAdmin(argv []string, opts RunOpts) (Completed, error) {
	wrapped, err := s.adminCommand(argv)
	if err != nil {
		return Completed{}, err
	}
	return s.run(wrapped, opts)
}

func (s *Setup) runInteractivePrivileged(argv []string, opts RunOpts) (Completed, error) {
	if s.Euid() == 0 && s.Cfg.AllowRoot {
		return s.run(append([]string{"env", "--chdir=" + dirOf(s.Cfg.StatePath)}, argv...), opts)
	}
	return s.runAdmin(argv, opts)
}

// coordinatedChild prefixes argv with the active coordination token so the
// child validates the parent's lock instead of taking its own.
func (s *Setup) coordinatedChild(argv []string) ([]string, error) {
	token, err := s.CoordinationToken()
	if err != nil {
		return nil, setupErrorf("Nested mutation requested without an active appliance operation lock")
	}
	return append([]string{"env", oplock.CoordinationTokenEnv + "=" + token}, argv...), nil
}

func (s *Setup) runRoot(argv []string, opts RunOpts) (Completed, error) {
	if s.Euid() == 0 {
		return s.run(argv, opts)
	}
	// A caller-bounded command must not wait longer on the authorization refresh.
	refresh, err := s.run([]string{"sudo", "-n", "-v"}, RunOpts{NoCheck: true, Timeout: opts.Timeout})
	if err != nil {
		return Completed{}, err
	}
	if refresh.ReturnCode != 0 {
		detail := strings.TrimSpace(refresh.Stderr)
		if detail == "" {
			detail = "cached sudo authorization is unavailable"
		}
		return Completed{}, setupErrorf("Privileged setup authorization expired: %s", detail)
	}
	return s.run(append([]string{"sudo", "-n", "--"}, argv...), opts)
}

func (s *Setup) runRootNoninteractive(argv []string, opts RunOpts) (Completed, error) {
	if s.Euid() == 0 {
		return s.run(argv, opts)
	}
	if s.currentUsername() != s.localAdministratorUsername() {
		return Completed{Command: argv, Stderr: "privileged status requires the configured local administrator", ReturnCode: 1}, nil
	}
	return s.run(append([]string{"sudo", "-n", "--"}, argv...), opts)
}

// requireSetupOperator admits only the configured administrator, or root on
// the Cockpit-authorized worker path.
func (s *Setup) requireSetupOperator() error {
	current := s.currentUsername()
	if s.Euid() == 0 && s.Cfg.AllowRoot {
		s.progress("using Cockpit-authorized root setup execution")
		return nil
	}
	administrator := s.localAdministratorUsername()
	if current != administrator {
		return setupErrorf("Run mutating nas-setup commands as the configured local administrator %q, not %q.", administrator, current)
	}
	s.progress("validating local administrator sudo authorization")
	_, err := s.run([]string{"sudo", "-v"}, RunOpts{NoCapture: true})
	return err
}

// maintainedSudoAuthorization validates the operator and keeps the cached sudo
// credential fresh until the returned function is called.
func (s *Setup) maintainedSudoAuthorization() (func(), error) {
	if err := s.requireSetupOperator(); err != nil {
		return nil, err
	}
	if s.Euid() == 0 {
		return func() {}, nil
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if result, err := s.run([]string{"sudo", "-n", "-v"}, RunOpts{NoCheck: true}); err != nil || result.ReturnCode != 0 {
					s.progress("warning: unable to refresh cached sudo authorization")
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
			}
		})
	}, nil
}

func dirOf(path string) string {
	i := strings.LastIndexByte(path, '/')
	switch {
	case i > 0:
		return path[:i]
	case i == 0:
		return "/"
	}
	return "."
}
