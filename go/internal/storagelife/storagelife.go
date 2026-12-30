// Package storagelife locks, unlocks and creates the managed volume and exports
// its recovery key. The command nas-storage runs it for both ZFS and Btrfs.
package storagelife

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/nassecrets"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type settings struct {
	Backend                                                        string
	Pool, Volume, Mountpoint, Cipher, KeyFile, FingerprintProperty string
	ZFS, Zpool, Btrfs, Cryptsetup, Mount, Umount, Blkid            cmdexec.Program
	MountpointTool, Mktemp, Install, Remove, ID, NasSecrets        cmdexec.Program
}

func (s settings) isBtrfs() bool { return s.Backend == "btrfs" }

// validPath accepts a clean absolute path other than the root.
//
// @ ensures res ==> syspath.CleanSpec(path)
// @ decreases
func validPath(path string) (res bool) {
	p, err := syspath.NewAbs(path)
	return err == nil && !p.IsRoot()
}

/*@
ghost
decreases
pure func propertyByteSpec(c byte) bool {
	return ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-'
}
@*/

// @ ensures res == propertyByteSpec(c)
// @ decreases
func isPropertyByte(c byte) (res bool) {
	return ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-'
}

// validProperty accepts a ZFS user property: [a-z][a-z0-9_.:-]* with a colon.
// It is never an option or a native property.
//
// @ ensures res ==> 0 < len(s) && len(s) <= 255 && 'a' <= s[0] && s[0] <= 'z'
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> propertyByteSpec(s[i])
// @ ensures res ==> exists i int :: { s[i] } 0 <= i && i < len(s) && s[i] == ':'
// @ decreases
func validProperty(s string) (res bool) {
	if len(s) == 0 || len(s) > 255 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	colon := false
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> propertyByteSpec(s[j])
	// @ invariant colon ==> exists j int :: { s[j] } 0 <= j && j < i && s[j] == ':'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !isPropertyByte(s[i]) {
			return false
		}
		if s[i] == ':' {
			colon = true
		}
	}
	return colon
}

// validate refuses any setting that a command could read differently.
//
// @ ensures err == nil ==> s.Backend == "" || s.Backend == "zfs" || s.Backend == "btrfs"
// @ ensures err == nil ==> len(s.Pool) > 0 && len(s.Volume) <= 255 && len(s.Pool)+1 < len(s.Volume)
// @ ensures err == nil ==> s.Volume[:len(s.Pool)] == s.Pool && s.Volume[len(s.Pool)] == '/'
// @ ensures err == nil ==> forall i int :: { s.Volume[i] } len(s.Pool) <= i && i < len(s.Volume) && s.Volume[i] == '/' ==> syspath.ComponentSpec(s.Volume, i+1)
// @ ensures err == nil ==> syspath.CleanSpec(s.Mountpoint) && syspath.CleanSpec(s.KeyFile)
// @ ensures err == nil ==> 0 < len(s.FingerprintProperty) && s.FingerprintProperty[0] != '-'
// @ ensures err == nil ==> s.Cipher == "aes-128-gcm" || s.Cipher == "aes-192-gcm" || s.Cipher == "aes-256-gcm" || (s.Backend == "btrfs" && s.Cipher == "aes-xts-plain64")
// @ decreases
func (s settings) validate() (err error) {
	// @ openDupPkgInv
	if s.Backend != "" && s.Backend != "zfs" && s.Backend != "btrfs" {
		return errors.New("unknown storage backend")
	}
	if !setuprule.ValidPool(s.Pool) || !setuprule.ValidDataset(s.Volume, s.Pool) {
		return errors.New("managed dataset must be a child of a valid storage pool")
	}
	if !validPath(s.Mountpoint) || !validPath(s.KeyFile) {
		return errors.New("managed mountpoint and key file must be clean absolute paths")
	}
	if !validProperty(s.FingerprintProperty) {
		return errors.New("invalid ZFS key fingerprint property")
	}
	if s.Backend == "btrfs" {
		if s.Cipher != "aes-xts-plain64" {
			return errors.New("invalid LUKS2 encryption algorithm")
		}
	} else if !slices.Contains([]string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm"}, s.Cipher) {
		return errors.New("invalid ZFS encryption algorithm")
	}
	return nil
}

type app struct {
	settings
	runner *cmdexec.OS
}

/*@
pred (a *app) RunnerMem() {
	acc(a, _) && a.runner != nil && acc(a.runner.Mem(), _)
}
@*/

// cfg is the validated configuration; nothing writes it after execute.
//
// @ requires acc(a.RunnerMem(), _)
// @ pure
// @ decreases
func (a *app) cfg() settings { return /*@ unfolding acc(a.RunnerMem(), _) in @*/ a.settings }

// @ requires ctx != nil && command.Inv()
// @ preserves acc(a.RunnerMem(), _)
// @ ensures command.Inv()
// @ ensures command.HasStdin() ==> command.Stdin() == old(command.Stdin())
// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
func (a *app) run(ctx context.Context, command cmdexec.Command) (res cmdexec.Result, err error) {
	// @ unfold acc(a.RunnerMem(), _)
	return a.runner.Run(ctx, command)
}

// @ requires ctx != nil && acc(command.Inv(), _)
// @ preserves acc(a.RunnerMem(), _)
// @ ensures forall i int :: { &res.Stdout[i] } 0 <= i && i < len(res.Stdout) ==> acc(&res.Stdout[i])
// @ ensures forall i int :: { &res.Stderr[i] } 0 <= i && i < len(res.Stderr) ==> acc(&res.Stderr[i])
func (a *app) runRoot(ctx context.Context, command cmdexec.Privileged) (res cmdexec.Result, err error) {
	// @ unfold acc(a.RunnerMem(), _)
	return a.runner.RunRoot(ctx, command)
}

const usage = "Usage: nas-storage {lock|unlock|mount-existing|create-volume|export-recovery-key /absolute/output-file}"

type exitError int

/*@
pred (e exitError) ErrorMem() { true }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e exitError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e exitError) Duplicate() {
	unfold e.ErrorMem()
	fold e.ErrorMem()
	fold e.ErrorMem()
}
@*/

// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e) }

// Run carries out the command of the lifecycle that args names. It returns the
// exit status.
//
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires acc(hardening.DumpsDisabled(), _)
func Run(args []string) int {
	syscall.Umask(0o077)
	return run(args)
}

// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires acc(hardening.DumpsDisabled(), _)
func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	// @ assert forall i int :: { &args[1:][i] } 0 <= i && i < len(args[1:]) ==> &args[1:][i] == &args[i+1]
	name, args := args[0], args[1:]
	if name == "--publish-recovery-key" {
		if os.Geteuid() != 0 || len(args) != 1 || !validPath(args[0]) {
			fmt.Fprintln(os.Stderr, "recovery-key publisher requires root and an absolute output file")
			return 1
		}
		if err := publishRecoveryKey(args[0], os.Stdin, 0, 0); outcome.IsCommitted(err) {
			fmt.Fprintf(os.Stderr, "WARNING: %v. The file can be missing after a power loss, so run sync and read it again before you rely on it.\n", err)
		} else if err != nil {
			fmt.Fprintln(os.Stderr, "publish recovery key:", err)
			return 1
		}
		return 0
	}
	switch name {
	case "lock", "unlock", "mount-existing", "create-volume", "export-recovery-key":
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if name == "export-recovery-key" {
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nas-storage export-recovery-key /absolute/output-file")
			return 2
		}
		if !filepath.IsAbs(args[0]) {
			fmt.Fprintln(os.Stderr, "The output path must be absolute.")
			return 2
		}
		if !validPath(args[0]) {
			fmt.Fprintln(os.Stderr, "The output path must be a clean absolute file path.")
			return 2
		}
	} else if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "Usage: nas-storage", name)
		return 2
	}
	err := execute(name, args)
	if err == nil {
		return 0
	}
	fmt.Fprintf(os.Stderr, "nas-storage %s: %v\n", name, err)
	if status, ok := asExit(err); ok {
		return int(status)
	}
	return 1
}

// @ requires name == "export-recovery-key" ==> len(args) == 1
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires acc(hardening.DumpsDisabled(), _)
func execute(name string, args []string) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if err := s.validate(); err != nil {
		return err
	}
	ctx, cancel, signals := watchSignals()
	defer releaseSignals(cancel, signals)
	runner := cmdexec.NewOS()
	if name == "unlock" || name == "mount-existing" {
		// The oneshot runs as root. Direct invocations retain the caller's privileges.
		runner = &cmdexec.OS{}
		// @ fold runner.Mem()
	}
	a := &app{settings: s, runner: runner}
	// @ fold acc(a.RunnerMem(), _)
	switch name {
	case "lock":
		if s.isBtrfs() {
			err = a.btrfsLock(ctx)
		} else {
			err = a.lock(ctx)
		}
	case "unlock":
		if s.isBtrfs() {
			err = a.btrfsUnlock(ctx)
		} else {
			err = a.unlock(ctx)
		}
	case "mount-existing":
		if s.isBtrfs() {
			err = a.btrfsMountExisting(ctx)
		} else {
			err = a.mountExisting(ctx)
		}
	case "create-volume":
		if s.isBtrfs() {
			err = a.btrfsCreate(ctx)
		} else {
			err = a.create(ctx)
		}
	case "export-recovery-key":
		if s.isBtrfs() {
			err = a.btrfsExport(ctx, args[0])
		} else {
			err = a.export(ctx, args[0])
		}
	default:
		return exitError(2)
	}
	if status, ok := asExit(err); ok && status == 125 {
		return err
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err == nil && name == "create-volume" && !s.isBtrfs() {
		fmt.Printf("Created %s as a locked ZFS encryption root. Run nas-secrets activate to stage the key, unlock it, and start the NAS services.\n", s.Volume)
	}
	return err
}

// loadSettings decodes NAS_STORAGE_CONFIG. The json stub cannot describe the
// decoded fields, so the contract grants no knowledge of them.
//
// @ trusted
// @ decreases _
func loadSettings() (s settings, err error) {
	decoder := json.NewDecoder(strings.NewReader(os.Getenv("NAS_STORAGE_CONFIG")))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return settings{}, fmt.Errorf("invalid storage configuration: %w", err)
	}
	return s, nil
}

// watchSignals cancels the returned context with exit status 128+signal on
// SIGHUP, SIGINT or SIGTERM.
//
// @ trusted
// @ ensures ctx != nil && cancel != nil && cancel implements context.CancelCauseSpec
// @ decreases _
func watchSignals() (ctx context.Context, cancel context.CancelCauseFunc, signals chan os.Signal) {
	ctx, cancel = context.WithCancelCause(context.Background())
	signals = make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-signals:
			cancel(exitError(128 + sig.(syscall.Signal)))
		case <-ctx.Done():
		}
	}()
	return ctx, cancel, signals
}

// releaseSignals stops signal delivery, then cancels the context.
//
// @ requires cancel != nil && cancel implements context.CancelCauseSpec
func releaseSignals(cancel context.CancelCauseFunc, signals chan os.Signal) {
	signal.Stop(signals)
	var cause error
	cancel(cause) /*@ as context.CancelCauseSpec @*/
}

// asExit is errors.As for exitError.
//
// @ trusted
// @ decreases _
func asExit(err error) (status exitError, ok bool) {
	ok = errors.As(err, &status)
	return status, ok
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) administrator(ctx context.Context) bool {
	result, err := a.run(ctx, cmdexec.New(a.cfg().ID, cmdexec.Word("-nG")).Stdout(cmdexec.Capture))
	return err == nil && result.OK() && slices.Contains(strings.Fields(string(result.Stdout)), "nas-administrators")
}

// @ requires ctx != nil && acc(hardening.DumpsDisabled(), _)
// @ preserves acc(a.RunnerMem(), _)
// @ ensures err == nil ==> res.Inner().Mem()
func (a *app) readKey(ctx context.Context) (res secret.HexKey, err error) {
	settings, err := config.Load(os.Getenv("NAS_SECRETS_CONFIG"))
	if err != nil {
		return secret.HexKey{}, err
	}
	stdin := lineio.NewStdin(os.Stdin)
	source := nassecrets.FromStdin
	if stdin.IsTerminal() {
		source = nassecrets.FromTerminal
	}
	// @ unfold acc(a.RunnerMem(), _)
	reader := newReader(settings, a.runner, stdin)
	// @ fold reader.StdinMem()
	return reader.ReadStorageKey(ctx, source)
}

// newReader reads the managed key for this process's own identity.
//
// @ requires acc(settings, 1/2) && nassecrets.ValidSettings(settings) && (settings.KeyFile != nil ==> acc(settings.KeyFile, 1/2))
// @ requires acc(hardening.DumpsDisabled(), _)
// @ requires runner != nil && acc(runner.Mem(), _) && stdin != nil
// @ ensures res != nil && res.Inv() && acc(&res.In, _) && res.In == stdin
// @ decreases
func newReader(settings *config.Settings, runner *cmdexec.OS, stdin *lineio.Stdin) (res *nassecrets.App) {
	res = &nassecrets.App{
		S:   settings,
		R:   runner,
		In:  stdin,
		Out: os.Stdout,
		Err: os.Stderr,
		UID: os.Getuid(),
		GID: os.Getgid(),
	}
	// @ fold res.Inv()
	return res
}
