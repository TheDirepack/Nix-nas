package main

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// escalates reports whether privileged commands go through sudo.
//
// @ preserves acc(a.RunnerMem(), _)
// @ decreases
func (a *app) escalates() bool {
	// @ unfold acc(a.RunnerMem(), _)
	// @ unfold acc(a.runner.Mem(), _)
	return a.runner.Escalate
}

// nonInteractive is a whose privileged commands fail instead of prompting.
//
// @ requires acc(a.RunnerMem(), _)
// @ ensures res != nil && acc(res.RunnerMem(), _)
// @ decreases
func (a *app) nonInteractive() (res *app) {
	runner := &cmdexec.OS{Escalate: a.escalates(), NonInteractive: true}
	// @ fold runner.Mem()
	// @ unfold acc(a.RunnerMem(), _)
	res = &app{settings: a.settings, runner: runner}
	// @ fold acc(res.RunnerMem(), _)
	return res
}

// @ requires ctx != nil && acc(hardening.DumpsDisabled(), _)
// @ preserves acc(a.RunnerMem(), _)
func (a *app) create(ctx context.Context) (err error) {
	if !a.cfg().Encryption {
		return errors.New("enable nas.zfsEncryption.enable before creating the managed encryption root")
	}
	if !a.administrator(ctx) && !(os.Geteuid() == 0 && os.Getenv("NAS_SETUP_ALLOW_ROOT") == "1") {
		return errors.New("run this as the wizard-created Linux administrator or through authorized root setup")
	}
	if a.escalates() {
		result, err := a.run(ctx, cmdexec.New(cmdexec.Sudo, cmdexec.Word("-v")).Stderr(cmdexec.Inherit))
		if err := commandError(err, result); err != nil {
			return err
		}
		a = a.nonInteractive()
	}
	if err := a.root(ctx, a.cfg().Zpool, "list", "-H", a.cfg().Pool); err != nil {
		return err
	}
	result, err := a.runRoot(ctx, cmdexec.Root(a.cfg().ZFS, words([]string{"list", "-H", a.cfg().Dataset})...))
	if err != nil {
		return err
	}
	if result.OK() {
		return fmt.Errorf("%s already exists; refusing to modify or recreate it", a.cfg().Dataset)
	}
	key, err := a.readKey(ctx)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()

	// Observe mktemp and create to completion before deciding what we own.
	rollback := context.WithoutCancel(ctx)
	result, err = a.runRoot(rollback, cmdexec.Root(a.cfg().Mktemp,
		cmdexec.Word("/run/nas-zfs-create.XXXXXX")).WithTerminationGroup().Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, result); err != nil {
		return err
	}
	tmp := strings.TrimSuffix(string(result.Stdout), "\n")
	created, err := a.createFrom(ctx, rollback, tmp, key)
	return a.cleanupCreate(err, rollback, tmp, created)
}

// createFrom stages the key at tmp and creates the dataset from it. created
// reports a dataset this run owns, including when a later step failed.
//
// @ requires ctx != nil && rollback != nil
// @ preserves acc(a.RunnerMem(), _)
// @ preserves key.Inner().Mem()
// @ ensures err == nil ==> created
func (a *app) createFrom(ctx, rollback context.Context, tmp string, key secret.HexKey) (created bool, err error) {
	// @ unfold acc(a.RunnerMem(), _)
	result, err := a.runner.InstallSecret(ctx, a.cfg().Install, cmdexec.Word(tmp), key)
	// @ fold acc(a.RunnerMem(), _)
	if err := commandError(err, result); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := a.creationCommand(rollback, a.cfg().ZFS, "create", "-p",
		"-o", "encryption="+a.cfg().Algorithm, "-o", "keyformat=hex",
		"-o", "keylocation=file://"+tmp, "-o", "canmount=off",
		"-o", "atime=off", "-o", "xattr=sa", "-o", "acltype=posixacl",
		"-o", "mountpoint="+a.cfg().Mountpoint, a.cfg().Dataset); err != nil {
		return false, err
	}
	return true, a.finishCreate(ctx, key.Fingerprint())
}

// cleanupCreate destroys a dataset this run created when creation failed,
// always removes the temporary key, and turns a cleanup failure into exit
// status 125.
//
// @ requires rollback != nil
// @ preserves acc(a.RunnerMem(), _)
// @ ensures cause != nil ==> err != nil
func (a *app) cleanupCreate(cause error, rollback context.Context, tmp string, created bool) (err error) {
	var cleanup error
	if cause != nil && created {
		// A concurrent upstream ZFS writer may own descendants of this dataset.
		if destroyErr := a.creationCommand(rollback, a.cfg().ZFS, "destroy", a.cfg().Dataset); destroyErr != nil {
			cleanup = fmt.Errorf("could not destroy %s after its encrypted creation failed. Recover or destroy it before retrying setup: %w", a.cfg().Dataset, destroyErr)
		}
	}
	if rmErr := a.creationCommand(rollback, a.cfg().Remove, "-f", "--", tmp); rmErr != nil {
		cleanup = errors.Join(cleanup, fmt.Errorf("could not remove the staged key at %s: %w", tmp, rmErr))
	}
	if cleanup != nil {
		return errors.Join(exitError(125), cause, cleanup)
	}
	return cause
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) finishCreate(ctx context.Context, fingerprint string) error {
	if err := creationFault("create"); err != nil {
		return err
	}
	if err := a.setProperty(ctx, "keylocation", "file://"+a.cfg().KeyFile, "keylocation"); err != nil {
		return err
	}
	if err := a.setProperty(ctx, a.cfg().FingerprintProperty, fingerprint, "fingerprint"); err != nil {
		return err
	}
	if err := a.setProperty(ctx, "canmount", "on", "canmount"); err != nil {
		return err
	}
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	if mounted == "yes" {
		if err := a.root(ctx, a.cfg().ZFS, "unmount", a.cfg().Dataset); err != nil {
			return err
		}
	}
	if err := creationFault("unmount"); err != nil {
		return err
	}
	if err := a.root(ctx, a.cfg().ZFS, "unload-key", a.cfg().Dataset); err != nil {
		return err
	}
	return creationFault("unload-key")
}

// setProperty sets one dataset property; label names the step to fault injection.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) setProperty(ctx context.Context, property, value, label string) error {
	if err := a.root(ctx, a.cfg().ZFS, "set", property+"="+value, a.cfg().Dataset); err != nil {
		return err
	}
	return creationFault(label)
}

func creationFault(step string) error {
	if os.Getenv("NAS_TEST_FAULT_INJECTION") == "1" && os.Getenv("NAS_TEST_ZFS_CREATE_FAIL_AFTER") == step {
		return fmt.Errorf("Injected ZFS creation failure after %s: %w", step, exitError(97))
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a *app) creationCommand(ctx context.Context, program cmdexec.Program, args ...string) error {
	result, err := a.runRoot(ctx, cmdexec.Root(program, words([]string(args))...).WithTerminationGroup().Stderr(cmdexec.Inherit))
	return commandError(err, result)
}
