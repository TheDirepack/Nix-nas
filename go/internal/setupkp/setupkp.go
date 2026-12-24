// Package setupkp implements the KeePass steps of first-start setup that
// nas-setup delegates over stdin: the password strength floor, the
// salted journal verifier and the never-replace database guard.
package setupkp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"

	"golang.org/x/sys/unix"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// DecryptionTimeMS is the KDBX key-derivation target for a new database.
const DecryptionTimeMS = 1000

// Mode selects verify-only or verify-or-create; the set is closed.
type Mode int

const (
	// VerifyOnly requires an existing database that opens.
	VerifyOnly Mode = iota
	// Create opens an existing database or creates one.
	Create
)

// DatasetEncryption is the caller's observation of the managed dataset;
// any other value is treated as encrypted.
type DatasetEncryption int

const (
	// DatasetUnencrypted means no ZFS key depends on this database.
	DatasetUnencrypted DatasetEncryption = iota
	// DatasetEncrypted means the dataset key lives in the database.
	DatasetEncrypted
)

// @ ensures res == (d != DatasetUnencrypted)
// @ decreases
func (d DatasetEncryption) holdsKey() (res bool) {
	switch d {
	case DatasetUnencrypted:
		return false
	case DatasetEncrypted:
		return true
	}
	return true
}

// Outcome is what happened to the database.
type Outcome int

const (
	// Existing means an existing database opened with the password.
	Existing Outcome = iota
	// Created means a new database was created.
	Created
)

func (o Outcome) String() string {
	switch o {
	case Existing:
		return "existing"
	case Created:
		return "created"
	}
	return "unknown"
}

// Database is the never-replace database guard.
type Database struct {
	Path    syspath.Abs
	KeyFile *syspath.Abs
	Owner   syspath.Account
	Runner  cmdexec.Runner
	// Escalate reports whether root commands need sudo.
	Escalate bool
	Now      time.Time // zero for the current time
	Progress io.Writer
}

// Result reports the outcome and any preserved previous database.
type Result struct {
	Outcome   Outcome      `json:"-"`
	Name      string       `json:"result"`
	Preserved *syspath.Abs `json:"-"`
	Kept      string       `json:"preserved,omitempty"`
}

var usersGroup = syspath.MustAccount("users")

// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && acc(c.Inv(), _)
func (d *Database) root(ctx context.Context, c cmdexec.Privileged) error {
	// @ ghost var sudoOK bool
	if d.Escalate {
		sudo := cmdexec.New(cmdexec.Sudo, cmdexec.Word("-n"), cmdexec.Word("-v"))
		// @ assert sudo.Prog() == cmdexec.Sudo && sudo.NArgs() == 2 && sudo.ArgAt(0) == cmdexec.Word("-n") && sudo.ArgAt(1) == cmdexec.Word("-v")
		res, err := d.Runner.Run(ctx, sudo.Stderr(cmdexec.Capture))
		// @ sudoOK = err == nil && res.OK()
		if err != nil || !res.OK() {
			detail := "cached sudo authorization is unavailable"
			if len(res.Stderr) > 0 {
				detail = string(res.Stderr)
			}
			return fmt.Errorf("Privileged setup authorization expired: %s", detail)
		}
	}
	// @ assert d.Escalate ==> sudoOK
	res, err := d.Runner.RunRoot(ctx, c.Stderr(cmdexec.Capture))
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("Command failed: %v: %s", c.Argv(), res.Stderr)
	}
	return nil
}

// asOwner runs keepassxc-cli as the database owner, as nas-setup's
// admin_command does: directly when already that user, through runuser when
// root, otherwise refused.
// @ requires acc(d, _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], 1/2) && args[i] != nil && args[i].ArgValid()
// @ ensures acc(d, _)
// @ ensures err == nil ==> res.Inv()
// @ ensures err == nil && direct ==> res.Prog() == cmdexec.KeePassXC && res.NArgs() == len(args)
// @ ensures err == nil && !direct ==> euid == 0 && res.Prog() == cmdexec.Runuser && res.NArgs() == 8 + len(args)
// @ ensures err == nil && !direct ==> res.ArgAt(0) == cmdexec.Word("-u") && res.ArgAt(1) == d.Owner && res.ArgAt(2) == cmdexec.Word("--") && res.ArgAt(3) == cmdexec.Program(cmdexec.Env) && res.ArgAt(7) == cmdexec.Program(cmdexec.KeePassXC)
func (d *Database) asOwner(args []cmdexec.Arg) (res cmdexec.Command, err error /*@, ghost direct bool, ghost euid int @*/) {
	current, err := user.Current()
	if err != nil {
		return cmdexec.Command{}, err /*@, false, 0 @*/
	}
	if current.Username == d.Owner.String() {
		return cmdexec.New(cmdexec.KeePassXC, args...), nil /*@, true, 0 @*/
	}
	uid := os.Geteuid()
	if uid != 0 {
		return cmdexec.Command{}, fmt.Errorf("Run nas-setup as %s or root, not %s", d.Owner, current.Username) /*@, false, uid @*/
	}
	owner, err := user.Lookup(d.Owner.String())
	if err != nil {
		return cmdexec.Command{}, fmt.Errorf("Configured local administrator does not exist: %s", d.Owner) /*@, false, uid @*/
	}
	home, err := syspath.NewAbs(owner.HomeDir)
	if err != nil {
		return cmdexec.Command{}, err /*@, false, uid @*/
	}
	prefix := []cmdexec.Arg{cmdexec.Word("-u"), d.Owner, cmdexec.Word("--"), cmdexec.Program(cmdexec.Env),
		cmdexec.Word("--chdir=" + home.String()), cmdexec.Word("HOME=" + home.String()),
		cmdexec.Word("PATH=" + os.Getenv("PATH")), cmdexec.Program(cmdexec.KeePassXC)}
	// @ assert prefix[0].ArgValid() && prefix[1].ArgValid() && prefix[2].ArgValid() && prefix[3].ArgValid()
	// @ assert prefix[4].ArgValid() && prefix[5].ArgValid() && prefix[6].ArgValid() && prefix[7].ArgValid()
	argv := append( /*@ perm(1/2), @*/ prefix, args...)
	// @ assert argv[0].ArgValid() && argv[1].ArgValid() && argv[2].ArgValid() && argv[3].ArgValid()
	// @ assert argv[4].ArgValid() && argv[5].ArgValid() && argv[6].ArgValid() && argv[7].ArgValid()
	// @ assert argv[0] === cmdexec.Word("-u") && argv[1] === d.Owner && argv[2] === cmdexec.Word("--") && argv[3] === cmdexec.Program(cmdexec.Env) && argv[7] === cmdexec.Program(cmdexec.KeePassXC)
	// @ assert forall i int :: { &argv[i] } 8 <= i && i < len(argv) ==> argv[i] === args[i-8]
	// @ assert forall i int :: { &argv[i] } 0 <= i && i < 8 ==> i == 0 || i == 1 || i == 2 || i == 3 || i == 4 || i == 5 || i == 6 || i == 7
	res = cmdexec.New(cmdexec.Runuser, argv...)
	// @ assert res.ArgAt(0) === argv[0] && res.ArgAt(1) === argv[1] && res.ArgAt(2) === argv[2] && res.ArgAt(3) === argv[3] && res.ArgAt(7) === argv[7]
	return res, nil /*@, false, uid @*/
}

// @ requires acc(d, _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i] != nil && res[i].ArgValid()
func (d *Database) keyArgs(flag string) (res []cmdexec.Arg) {
	if d.KeyFile == nil {
		return nil
	}
	return []cmdexec.Arg{cmdexec.Word(flag), *d.KeyFile}
}

// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ preserves acc(pw.Inner().Mem(), 1/16)
func (d *Database) opens(ctx context.Context, path syspath.Abs, pw secret.KeePassPassword) error {
	args := append( /*@ perm(1/2), @*/ []cmdexec.Arg{cmdexec.Word("db-info"), cmdexec.Word("--quiet")}, d.keyArgs("--key-file")...)
	c, err /*@, direct, euid @*/ := d.asOwner(append( /*@ perm(1/2), @*/ args, path))
	if err != nil {
		return err
	}
	res, err := d.Runner.Run(ctx, c.WithStdin(secret.Lines(pw)))
	if err != nil {
		return err
	}
	if !res.OK() {
		return errors.New("Unable to unlock the KeePassXC database.")
	}
	return nil
}

// create is reachable only with a password that passed the strength floor.
// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _))
// @ preserves acc(pw.Inner().Mem(), 1/16)
func (d *Database) create(ctx context.Context, path syspath.Abs, pw secret.StrongKeePassPassword) error {
	args := []cmdexec.Arg{cmdexec.Word("db-create"), cmdexec.Word("--quiet"), cmdexec.Word("--set-password"),
		cmdexec.Word("--decryption-time"), cmdexec.Int(DecryptionTimeMS)}
	args = append( /*@ perm(1/2), @*/ args, d.keyArgs("--set-key-file")...)
	c, err /*@, direct, euid @*/ := d.asOwner(append( /*@ perm(1/2), @*/ args, path))
	if err != nil {
		return err
	}
	payload := secret.Lines(pw, pw)
	defer payload.Destroy()
	cmd := c.WithStdin(payload)
	res, err := d.Runner.Run(ctx, cmd)
	// @ unfold cmd.Inv()
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("KeePassXC could not create %s", path)
	}
	return nil
}

// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _)) && d.Path.IsClean()
func (d *Database) prepareParent(ctx context.Context) error {
	if d.Escalate {
		return d.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-d"), cmdexec.Word("-m"), cmdexec.Mode(0o700),
			cmdexec.Word("-o"), d.Owner, cmdexec.Word("-g"), usersGroup, d.Path.Dir()))
	}
	uid, uidErr := hostfs.UserID(d.Owner)
	gid, gidErr := hostfs.GroupID(usersGroup)
	if err := errors.Join(uidErr, gidErr); err != nil {
		return err
	}
	return hostfs.Mkdir(d.Path.Dir(), uid, gid, 0o700)
}

// VerifyOrCreate preserves any database that may hold the managed dataset key.
// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _)) && d.Path.IsClean()
// @ preserves acc(pw.Inner().Mem(), 1/16) && (admin != nil ==> acc(admin, 1/16) && acc((*admin).Mem(), 1/16))
func (d *Database) VerifyOrCreate(ctx context.Context, mode Mode, pw secret.KeePassPassword, admin *secret.Secret, dataset DatasetEncryption) (Result, error) {
	if err := d.prepareParent(ctx); err != nil {
		return Result{}, err
	}
	st, err := hostfs.Lstat(d.Path)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return Result{}, err
	}
	present := err == nil
	if present && st.Mode&unix.S_IFMT != unix.S_IFREG {
		return Result{}, fmt.Errorf("KeePass database path is not a regular file: %s", d.Path)
	}
	if !present && mode == VerifyOnly {
		return Result{}, fmt.Errorf("KeePass database does not exist: %s", d.Path)
	}
	if present && mode == VerifyOnly {
		if err := d.opens(ctx, d.Path, pw); err != nil {
			return Result{}, err
		}
		return result(Existing, nil), nil
	}
	if !present && dataset == DatasetEncrypted {
		return Result{}, fmt.Errorf("The managed ZFS dataset is encrypted with a key that a KeePassXC database holds, but %s does not exist. "+
			"Copy the database of the system that created the dataset there, then retry with its password", d.Path)
	}
	if present && dataset.holdsKey() {
		if err := d.opens(ctx, d.Path, pw); err != nil {
			return Result{}, fmt.Errorf("The managed ZFS dataset is already encrypted with a key held in %s. "+
				"Setup never replaces that database; retry with its password. (%w)", d.Path, err)
		}
		return result(Existing, nil), nil
	}
	strong, err := secret.NewStrongKeePassPassword(pw, admin)
	if err != nil {
		return Result{}, err
	}
	// An interrupted setup already created the database with this password.
	if present && d.opens(ctx, d.Path, pw) == nil {
		return result(Existing, nil), nil
	}
	return d.replace(ctx, present, pw, strong /*@, mode, dataset @*/)
}

// replace creates and checks the new database under a name of its own before
// it touches the real one, so an interruption leaves the old database in place.
//
// @ requires ctx != nil && acc(d, _) && d.Runner != nil && acc(d.Runner.Mem(), _) && (d.KeyFile != nil ==> acc(d.KeyFile, _)) && d.Path.IsClean()
// @ requires strong.Inner() == pw.Inner() && mode != VerifyOnly && (present ==> dataset == DatasetUnencrypted)
// @ preserves acc(pw.Inner().Mem(), 1/16)
// @ ensures err == nil ==> unix.NonReplacing()
func (d *Database) replace(ctx context.Context, present bool, pw secret.KeePassPassword, strong secret.StrongKeePassPassword /*@, ghost mode Mode, ghost dataset DatasetEncryption @*/) (res Result, err error) {
	next, err := syspath.NewAbs(d.Path.String() + ".new")
	if err != nil {
		return Result{}, err
	}
	// Only an interrupted run leaves this name, and nothing was stored in it yet.
	if err := hostfs.Unlink(next); err != nil {
		return Result{}, fmt.Errorf("Unable to remove the unfinished database %s: %w", next, err)
	}
	if err := d.create(ctx, next, strong); err != nil {
		return Result{}, err
	}
	created, err := hostfs.Lstat(next)
	if err != nil || created.Mode&unix.S_IFMT != unix.S_IFREG {
		return Result{}, fmt.Errorf("KeePassXC did not create %s", next)
	}
	opened := d.opens(ctx, next, pw)
	if opened != nil {
		return Result{}, opened
	}
	// @ assert created.Mode&unix.S_IFMT == unix.S_IFREG && opened == nil
	// @ assert mode != VerifyOnly && (present ==> dataset == DatasetUnencrypted)
	if !present {
		if err := hostfs.PublishDatabase(next, d.Path, syspath.Abs{}); err != nil {
			return Result{}, fmt.Errorf("Unable to put the new KeePassXC database at %s: %w", d.Path, err)
		}
		return result(Created, nil), nil
	}
	aside /*@@@*/, err := syspath.NewAbs(d.Path.String() + ".replaced-" + d.stamp())
	if err != nil {
		return Result{}, err
	}
	if err := hostfs.PublishDatabase(next, d.Path, aside); err != nil {
		return Result{}, fmt.Errorf("Unable to keep the existing KeePassXC database as %s and replace it: %w", aside, err)
	}
	if d.Progress != nil {
		_, _ = fmt.Fprintf(d.Progress, "nas-setup: kept the previous KeePassXC database as %s\n", aside)
	}
	return result(Created, &aside), nil
}

// @ requires acc(d, _)
// @ decreases _
func (d *Database) stamp() string {
	now := d.Now
	if now.IsZero() {
		now = time.Now()
	}
	return now.UTC().Format("20060102T150405Z")
}

// @ requires preserved != nil ==> acc(preserved, _)
// @ ensures res.Outcome == o
func result(o Outcome, preserved *syspath.Abs) (res Result) {
	r := Result{Outcome: o, Name: o.String(), Preserved: preserved}
	if preserved != nil {
		r.Kept = preserved.String()
	}
	return r
}
