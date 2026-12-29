package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storagelife"
)

// environment is what the units give every command beside the choice of the
// operator (NAS_STORAGE_BACKEND, _POOL and _VOLUME).
type environment struct {
	storage.Programs
	// Root is where the volume is mounted.
	Root string
	// KeyFile is where activation stages the key of an encrypted volume.
	KeyFile string
	// SetupState is the file in which setup recorded the encryption that was
	// reviewed.
	SetupState string
}

// sink is where a command writes, so that a test can read it.
type sink struct{ out, err io.Writer }

type command struct {
	env     environment
	pool    string
	volume  string
	backend storage.Backend
	sink
	// alert is the program that tells the administrator, or empty.
	alert string
	// now and sent make the alert of a failed pool check testable.
	now  func() time.Time
	sent string
}

func load() (environment, error) {
	var env environment
	decoder := json.NewDecoder(strings.NewReader(os.Getenv("NAS_STORAGE_TOOLS")))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&env); err != nil {
		return environment{}, fmt.Errorf("invalid storage configuration: %w", err)
	}
	return env, nil
}

// execute runs a program with discrete arguments and no shell, and captures its
// output. Sanoid and Syncoid may run for hours.
func (c command) execute(argv ...string) (storage.Result, error) {
	timeout := 2 * time.Minute
	if len(argv) > 0 && (c.env.Sanoid != "" && argv[0] == c.env.Sanoid || c.env.Syncoid != "" && argv[0] == c.env.Syncoid) {
		timeout = 12 * time.Hour
	}
	result, err := nascommon.RunCommand(argv, nascommon.RunOptions{Timeout: timeout})
	return storage.Result{Code: result.ReturnCode, Stdout: result.Stdout, Stderr: result.Stderr}, err
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var handler func(command, []string) error
	switch args[0] {
	case "mount-check":
		handler = command.mountCheck
	case "snapshot":
		handler = command.snapshot
	case "scrub":
		handler = command.scrub
	case "snapshot-due":
		handler = command.snapshotDue
	case "replicate":
		handler = command.replicate
	case "check":
		handler = command.check
	case "backup-luks-headers":
		handler = command.backupLUKSHeaders
	default:
		return storagelife.Run(args)
	}
	env, err := load()
	if err != nil {
		fmt.Fprintln(stderr, "nas-storage:", err)
		return 1
	}
	env.Programs.StorageRoot = env.Root
	env.Programs.KeyFile = env.KeyFile
	var sent string
	if dir := os.Getenv("RUNTIME_DIRECTORY"); dir != "" {
		sent = filepath.Join(dir, "sent")
	}
	c := command{env: env, pool: os.Getenv("NAS_STORAGE_POOL"), volume: os.Getenv("NAS_STORAGE_VOLUME"),
		sink: sink{stdout, stderr}, alert: os.Getenv("NAS_STORAGE_ALERT"), now: time.Now, sent: sent}
	c.backend = storage.OpenWith(storage.Selected(), c.execute, env.Programs)
	var misuse badCall
	switch err := handler(c, args[1:]); {
	case err == nil:
		return 0
	case errors.Is(err, errProblems):
		return 1
	case errors.As(err, &misuse):
		fmt.Fprintln(stderr, "usage: nas-storage", misuse.text)
		return 2
	default:
		fmt.Fprintf(stderr, "nas-storage %s: %v\n", args[0], err)
		return 1
	}
}

// badCall is a call that does not fit the command.
type badCall struct{ text string }

func (b badCall) Error() string { return "usage: " + b.text }

func noArguments(name string, args []string) error {
	if len(args) != 0 {
		return badCall{name}
	}
	return nil
}

// reviewedEncryption is the encryption that setup reviewed with the
// administrator, or nil while there is no record.
func reviewedEncryption(path string) (*bool, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- a path of the Nix configuration
	if errors.Is(err, os.ErrNotExist) || err == nil && len(raw) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var state struct {
		Storage struct {
			Encrypted bool `json:"encrypted"`
		} `json:"storage"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return &state.Storage.Encrypted, nil
}

// stagedFingerprint reads the staged key like the unlock does and keeps nothing
// of it but its fingerprint.
func stagedFingerprint(path string) func() (string, error) {
	return func() (string, error) {
		key, err := secret.ReadStagedKey(path)
		if err != nil {
			return "", err
		}
		defer key.Secret().Destroy()
		return key.Fingerprint(), nil
	}
}

// mountCheck is the guard that stands before every protected service. It
// passes only when the volume is exactly where the NAS expects it.
func (c command) mountCheck(args []string) error {
	if err := noArguments("mount-check", args); err != nil {
		return err
	}
	encrypted, err := reviewedEncryption(c.env.SetupState)
	if err != nil {
		return err
	}
	return c.backend.CheckMount(c.volume, storage.Mounted{
		Mountpoint: c.env.Root, Encrypted: encrypted, KeyFile: c.env.KeyFile, StagedFingerprint: stagedFingerprint(c.env.KeyFile),
	})
}

// snapshot makes a snapshot of the volume and of those below it, which the
// schedule never removes.
func (c command) snapshot(args []string) error {
	if err := noArguments("snapshot", args); err != nil {
		return err
	}
	name := "manual-" + c.now().UTC().Format("2006-01-02T15-04-05Z")
	if err := c.backend.CreateSnapshots(c.volume, name); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Created the snapshot %s of %s.\n", name, c.volume)
	return nil
}

func (c command) scrub(args []string) error {
	if err := noArguments("scrub", args); err != nil {
		return err
	}
	return c.backend.Scrub(c.pool)
}

func (c command) backupLUKSHeaders(args []string) error {
	if err := noArguments("backup-luks-headers", args); err != nil {
		return err
	}
	count, err := storage.BackupPoolLUKSHeaders(c.execute, c.env.Cryptsetup, c.env.Blkid, c.env.HeaderBackupDir, c.pool)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Backed up %d LUKS2 header(s) for pool %s.\n", count, c.pool)
	return nil
}

func (c command) snapshotDue(args []string) error {
	if err := noArguments("snapshot-due", args); err != nil {
		return err
	}
	return c.backend.TakeDueSnapshots(c.volume)
}

func (c command) replicate(args []string) error {
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") || strings.ContainsAny(args[0], " \t\n") {
		return badCall{"replicate TARGET"}
	}
	return c.backend.Replicate(c.volume, args[0])
}

// errProblems is the exit of a check that found something. The report is already
// written.
var errProblems = errors.New("the check found a problem")

// check reports on the pool, on its capacity or on the freshness of its
// snapshots. A pool check also tells the administrator, once a day for the same
// disks; the units of the other checks tell it when they fail.
func (c command) check(args []string) error {
	if len(args) == 0 || len(args) > 2 || len(args) == 2 && (args[0] != "pool" || args[1] != "--alert") {
		return badCall{"check pool [--alert] | capacity | snapshots"}
	}
	var report storage.Report
	var err error
	switch args[0] {
	case "pool":
		report, err = c.backend.CheckPool(c.pool)
	case "capacity":
		report, err = storage.CheckCapacity(c.backend, c.pool)
	case "snapshots":
		report, err = c.backend.CheckSnapshots(c.volume)
	default:
		return badCall{"check pool [--alert] | capacity | snapshots"}
	}
	if err != nil {
		return err
	}
	if report.OK() {
		fmt.Fprintln(c.out, report.Summary)
		return nil
	}
	text := strings.Join(report.Problems, "\n")
	fmt.Fprintln(c.err, text)
	if len(report.Devices) > 0 {
		fmt.Fprintln(c.err, strings.Join(report.Devices, "\n"))
	}
	if len(args) == 2 && c.alert != "" {
		c.notify(text, report.Devices)
	}
	return errProblems
}

// notify sends the report again only when other disks are affected, and once a
// day until the pool is healthy. The report holds sizes and progress, which
// change all the time.
func (c command) notify(text string, devices []string) {
	slices.Sort(devices)
	current := c.now().Format("2006-01-02") + " " + strings.Join(devices, "\n")
	if c.sent != "" {
		if previous, err := os.ReadFile(c.sent); err == nil && strings.TrimSuffix(string(previous), "\n") == current { // #nosec G304 -- the runtime directory of the unit
			return
		}
	}
	body := text + "\n" + strings.Join(devices, "\n")
	result, err := c.execute(c.alert, "A storage pool needs attention", body)
	if err != nil || result.Code != 0 {
		fmt.Fprintln(c.err, "nas-storage: the alert was not sent:", err, strings.TrimSpace(result.Stderr))
		return
	}
	if c.sent != "" {
		if err := os.WriteFile(c.sent, []byte(current+"\n"), 0o600); err != nil {
			fmt.Fprintln(c.err, "nas-storage: cannot remember the alert:", err)
		}
	}
}
