package nassetup

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

const usageText = `usage: nas-setup <command> [options]

First-start and account provisioning for the NixOS NAS appliance.

commands:
  validate-config <config>      Validate and normalize a first-start JSON file
  prepare-first-start --config FILE
                                Publish non-secret first-start state for Cockpit and systemd
  check-first-start-admission   Refuse when setup is complete or its evidence is damaged
  prepare-first-login           Create the first-start login and show its password on the console
  storage-options               Inspect storage choices without changing disks
  inspect-pool [--pool NAME]    Show what a pool of another system holds, without writing to it
  import-pool [--pool NAME] [--dataset NAME] [--used-elsewhere]
                                Import a pool of another system before the plan is created
  record-storage                Keep how the pool is built, for a recovery
  create-first-start-plan --config FILE
                                Create the initial plan, or replace its storage until a run
                                starts, from non-secret stdin JSON
  first-start --config FILE --confirm-plan-digest DIGEST [options]
                                Perform idempotent first-time appliance setup
  reconcile-first-start --note TEXT
                                Acknowledge a manually repaired first-start journal before resuming
  abandon-first-start           Give up an unfinished first start whose storage was never created
  account apply --username NAME [options]
                                Create or update one Authentik account
  account disable NAME          Disable one managed account without deleting it
  status                        Report first-start, storage, identity, and Managed Services V2 status
`

// usageError is a command-line mistake, reported with exit status 2.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// boolSetter registers --name and --no-name for one boolean.
type boolSetter struct {
	target *bool
	value  bool
}

func (b boolSetter) String() string   { return "" }
func (b boolSetter) IsBoolFlag() bool { return true }
func (b boolSetter) Set(string) error { *b.target = b.value; return nil }

// tristate records whether --enabled or --disabled was given.
type tristate struct {
	target **bool
	value  bool
}

func (t tristate) String() string   { return "" }
func (t tristate) IsBoolFlag() bool { return true }
func (t tristate) Set(string) error { v := t.value; *t.target = &v; return nil }

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("nas-setup "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string, positional int) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, &usageError{err.Error()}
	}
	if fs.NArg() != positional {
		return nil, &usageError{fmt.Sprintf("expected %d positional argument(s), got %d", positional, fs.NArg())}
	}
	return fs.Args(), nil
}

func require(name, value string) error {
	if value == "" {
		return &usageError{"the following arguments are required: --" + name}
	}
	return nil
}

// Main runs the command line against the real host and returns the exit status.
func Main(args []string) int {
	s, err := NewSetup()
	if err != nil {
		fmt.Fprintf(os.Stderr, "nas-setup: %v\n", err)
		return 1
	}
	return s.Run(args, os.Stdout, os.Stderr)
}

// Run dispatches one command line.
func (s *Setup) Run(args []string, stdout, stderr io.Writer) int {
	s.Stderr = stderr
	result, err := s.dispatch(args, stdout, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case err != nil:
		var usage *usageError
		if errors.As(err, &usage) {
			_, _ = fmt.Fprint(stderr, usageText)
			_, _ = fmt.Fprintf(stderr, "nas-setup: error: %s\n", usage.msg)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "nas-setup: %v\n", err)
		return 1
	case result == nil:
		return 0
	}
	encoded, err := nascommon.MarshalIndentJSON(result)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nas-setup: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(encoded)
	return 0
}

func (s *Setup) dispatch(args []string, stdout, stderr io.Writer) (any, error) {
	if len(args) == 0 {
		return nil, &usageError{"the following arguments are required: command"}
	}
	command, rest := args[0], args[1:]
	switch command {
	case "-h", "--help":
		_, _ = io.WriteString(stdout, usageText)
		return nil, flag.ErrHelp
	case "validate-config":
		fs := newFlagSet(command, stderr)
		positional, err := parseFlags(fs, rest, 1)
		if err != nil {
			return nil, err
		}
		return s.readConfigSource(positional[0])
	case "prepare-first-start":
		fs := newFlagSet(command, stderr)
		config := fs.String("config", "", "Setup JSON file")
		if _, err := parseFlags(fs, rest, 0); err != nil {
			return nil, err
		}
		if err := require("config", *config); err != nil {
			return nil, err
		}
		return s.prepareFirstStart(*config)
	case "check-first-start-admission":
		if _, err := parseFlags(newFlagSet(command, stderr), rest, 0); err != nil {
			return nil, err
		}
		return nil, s.rejectCompletedFirstStart()
	case "prepare-first-login":
		if _, err := parseFlags(newFlagSet(command, stderr), rest, 0); err != nil {
			return nil, err
		}
		return nil, s.prepareFirstLogin()
	case "storage-options":
		if _, err := parseFlags(newFlagSet(command, stderr), rest, 0); err != nil {
			return nil, err
		}
		return s.storageOptions()
	case "inspect-pool":
		fs := newFlagSet(command, stderr)
		pool := fs.String("pool", "", "Name of the pool")
		if _, err := parseFlags(fs, rest, 0); err != nil {
			return nil, err
		}
		return s.inspectPool(storageChoice{Pool: *pool})
	case "import-pool":
		fs := newFlagSet(command, stderr)
		pool := fs.String("pool", "", "Name of the pool")
		dataset := fs.String("dataset", "", "Dataset that the NAS makes for itself in the pool")
		elsewhere := fs.Bool("used-elsewhere", false, "Import a pool that another system never exported. No other system may still use the disks")
		if _, err := parseFlags(fs, rest, 0); err != nil {
			return nil, err
		}
		if err := s.importPool(storageChoice{Pool: *pool, Dataset: *dataset}, *elsewhere); err != nil {
			return nil, err
		}
		return s.storageOptions()
	case "record-storage":
		if _, err := parseFlags(newFlagSet(command, stderr), rest, 0); err != nil {
			return nil, err
		}
		return nil, s.recordStorage(false)
	case "create-first-start-plan":
		fs := newFlagSet(command, stderr)
		config := fs.String("config", "", "Initial setup JSON destination")
		if _, err := parseFlags(fs, rest, 0); err != nil {
			return nil, err
		}
		if err := require("config", *config); err != nil {
			return nil, err
		}
		return s.createFirstStartPlanFromStdin(*config)
	case "first-start":
		return s.firstStartCommand(rest, stderr)
	case "run-first-start-job":
		fs := newFlagSet(command, stderr)
		requestFile := fs.String("request-file", "", "")
		passwordFile := fs.String("password-file", "", "")
		if _, err := parseFlags(fs, rest, 0); err != nil {
			return nil, err
		}
		if err := errors.Join(require("request-file", *requestFile), require("password-file", *passwordFile)); err != nil {
			return nil, &usageError{strings.ReplaceAll(err.Error(), "\n", "; ")}
		}
		return s.RunFirstStartJob(*requestFile, *passwordFile)
	case "reconcile-first-start":
		fs := newFlagSet(command, stderr)
		note := fs.String("note", "", "Operator recovery note recorded in the journal")
		if _, err := parseFlags(fs, rest, 0); err != nil {
			return nil, err
		}
		if err := require("note", *note); err != nil {
			return nil, err
		}
		var result reconcileResult
		err := s.Acquire("reconcile-first-start", []string{"first-start", "state"}, false, func() (err error) {
			result, err = s.reconcileFirstStart(*note)
			return err
		})
		return result, err
	case "abandon-first-start":
		if _, err := parseFlags(newFlagSet(command, stderr), rest, 0); err != nil {
			return nil, err
		}
		var status *firstStartStatus
		err := s.Acquire(command, OperationClasses, false, func() (err error) {
			status, err = s.abandonFirstStart()
			return err
		})
		return status, err
	case "account":
		return s.accountCommand(rest, stderr)
	case "root-fs":
		return nil, s.rootFSCommand(rest, stderr)
	case "status":
		if _, err := parseFlags(newFlagSet(command, stderr), rest, 0); err != nil {
			return nil, err
		}
		return s.statusReport()
	}
	return nil, &usageError{fmt.Sprintf("argument command: invalid choice: %s", strconv.Quote(command))}
}

func (s *Setup) firstStartCommand(args []string, stderr io.Writer) (any, error) {
	fs := newFlagSet("first-start", stderr)
	run := FirstStartArgs{CreateDatabase: true, EncryptStorage: true}
	var devices stringList
	var secretPayload bool
	fs.StringVar(&run.Config, "config", "", "Setup JSON file")
	fs.BoolVar(&run.KeepassPasswordStdin, "keepass-password-stdin", false, "Read one KeePass password line from stdin")
	fs.BoolVar(&secretPayload, "secret-payload-stdin", false, "Read bounded first-start KeePass/administrator JSON from trusted process stdin")
	fs.Var(boolSetter{&run.CreateDatabase, true}, "create-database", "Create the KeePassXC database when none exists; one that the password opens is kept")
	fs.Var(boolSetter{&run.CreateDatabase, false}, "no-create-database", "Require an existing KeePassXC database")
	fs.Var(boolSetter{&run.EncryptStorage, true}, "encrypt-storage", "Create the managed ZFS dataset with KeePassXC-backed native encryption")
	fs.Var(boolSetter{&run.EncryptStorage, false}, "no-encrypt-storage", "Create the managed ZFS dataset without encryption")
	fs.Var(&devices, "confirm-storage-device", "Exact configured device path; repeat once per device before creating a new pool")
	fs.BoolVar(&run.AllowDestructiveStorage, "allow-destructive-storage", false, "Permit creation of a new pool after every configured device is confirmed")
	var digest string
	fs.StringVar(&digest, "confirm-plan-digest", "", "SHA-256 digest returned by prepare-first-start for the complete normalized plan")
	if _, err := parseFlags(fs, args, 0); err != nil {
		return nil, err
	}
	if err := require("config", run.Config); err != nil {
		return nil, err
	}
	if err := require("confirm-plan-digest", digest); err != nil {
		return nil, err
	}
	planDigest, err := NewPlanDigest(digest)
	if err != nil {
		return nil, &usageError{"argument --confirm-plan-digest: must be 64 lowercase hex digits"}
	}
	run.ConfirmPlanDigest = planDigest
	if secretPayload && run.KeepassPasswordStdin {
		return nil, &usageError{"argument --secret-payload-stdin: not allowed with argument --keepass-password-stdin"}
	}
	run.ConfirmStorageDevice = devices
	if secretPayload {
		secrets, err := ParseSecretPayloadLine(s.Stdin)
		if err != nil {
			return nil, err
		}
		defer secrets.KeePass.Password().Destroy()
		defer secrets.Administrator.Password.Destroy()
		run.KeepassPassword, run.Administrator = &secrets.KeePass, &secrets.Administrator
	}
	return s.FirstStart(run)
}

func (s *Setup) accountCommand(args []string, stderr io.Writer) (any, error) {
	if len(args) == 0 {
		return nil, &usageError{"the following arguments are required: account_command"}
	}
	switch args[0] {
	case "apply":
		fs := newFlagSet("account apply", stderr)
		var apply AccountApplyArgs
		var groups stringList
		fs.StringVar(&apply.Username, "username", "", "")
		fs.StringVar(&apply.Name, "name", "", "")
		fs.StringVar(&apply.Email, "email", "", "")
		fs.Var(&groups, "group", "Base identity role; application capability groups are assigned directly in Authentik")
		fs.BoolVar(&apply.Administrator, "administrator", false, "Add "+nascommon.AdminGroup+" without dropping existing roles")
		fs.Var(tristate{&apply.Active, true}, "enabled", "")
		fs.Var(tristate{&apply.Active, false}, "disabled", "")
		fs.BoolVar(&apply.SetPassword, "set-password", false, "Prompt for a password")
		fs.BoolVar(&apply.PasswordStdin, "password-stdin", false, "Read one account password line from stdin")
		if _, err := parseFlags(fs, args[1:], 0); err != nil {
			return nil, err
		}
		if err := require("username", apply.Username); err != nil {
			return nil, err
		}
		apply.Groups = groups
		if apply.PasswordStdin && apply.SetPassword {
			return nil, setupErrorf("Choose only one of --set-password or --password-stdin")
		}
		var result accountApplyResult
		s.subject = apply.Username
		err := s.Acquire("account-apply", []string{"identity", "runtime"}, true, func() (err error) {
			result, err = s.oneAccount(apply)
			return err
		})
		return result, err
	case "disable":
		fs := newFlagSet("account disable", stderr)
		positional, err := parseFlags(fs, args[1:], 1)
		if err != nil {
			return nil, err
		}
		var result json.RawMessage
		s.subject = positional[0]
		err = s.Acquire("account-disable", []string{"identity", "runtime"}, true, func() (err error) {
			result, err = s.disableAccount(positional[0])
			return err
		})
		return result, err
	}
	return nil, &usageError{fmt.Sprintf("argument account_command: invalid choice: %s", strconv.Quote(args[0]))}
}

const maxPlanInputBytes = 64 * 1024

func (s *Setup) createFirstStartPlanFromStdin(configPath string) (any, error) {
	raw, err := io.ReadAll(io.LimitReader(s.Stdin, maxPlanInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPlanInputBytes {
		return nil, setupErrorf("Initial plan input exceeds its size limit")
	}
	var request planRequest
	if err := decodeStrict(raw, &request); err != nil || len(request.Storage) == 0 {
		return nil, setupErrorf("Initial plan input must be an object containing only storage; account secrets are submitted separately")
	}
	return s.createFirstStartPlan(configPath, request)
}

// planRequest is the only input of plan creation; unknown fields (such as a
// password or a destination path) are rejected.
type planRequest struct {
	Storage json.RawMessage `json:"storage"`
	storageChoice
}

// createFirstStartPlan writes the initial plan from non-secret storage input
// and publishes its review status. Until a run has started it may also replace
// the storage of an existing plan; everything else in that plan stays.
func (s *Setup) createFirstStartPlan(configPath string, request planRequest) (firstStartStatus, error) {
	if s.Euid() != 0 {
		return firstStartStatus{}, setupErrorf("Creating the initial plan requires root authorization through sudo or the setup API")
	}
	config, err := setupconfig.ParseConfig(`{"schemaVersion":2,"storage":` + string(request.Storage) + `}`)
	if err != nil {
		return firstStartStatus{}, err
	}
	parent := filepath.Dir(configPath)
	if !filepath.IsAbs(configPath) || filepath.Clean(configPath) != configPath || resolveNonStrict(parent) != parent {
		return firstStartStatus{}, setupErrorf("Initial plan destination must be absolute with no symlink parents")
	}
	var status firstStartStatus
	err = s.Acquire("create-first-start-plan", OperationClasses, false, func() error {
		if err := s.requireUnstarted(); err != nil {
			return err
		}
		switch info, err := os.Lstat(configPath); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		case !info.Mode().IsRegular():
			return setupErrorf("The first-start configuration is not a regular file; change it where it is managed")
		default:
			existing, err := s.readConfigSource(configPath)
			if err != nil {
				return err
			}
			existing.Storage = config.Storage
			config = existing
		}
		if err := s.chooseStorage(request.storageChoice); err != nil {
			return err
		}
		present, err := s.poolExists(defaultProbe)
		if err != nil {
			return err
		}
		if present {
			// This makes a pool writable again whose inspection was cut short.
			if err := s.storage(true, s.Cfg.CommandTimeout).AdoptPool(s.Cfg.StoragePool.String(), false); err != nil {
				return err
			}
		}
		if _, err := s.validateStorageRequest(config.Storage, config.Storage.Devices, true); err != nil {
			return err
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
		if err := errors.Join(s.saveStorageChoice(), opjournal.AtomicWriteJSON(configPath, config, 0o600)); err != nil {
			return err
		}
		status, err = s.prepareFirstStart(configPath)
		return err
	})
	return status, err
}

// resolveNonStrict resolves symlinks in the existing part of path.
func resolveNonStrict(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path
	}
	return filepath.Join(resolveNonStrict(parent), filepath.Base(path))
}
