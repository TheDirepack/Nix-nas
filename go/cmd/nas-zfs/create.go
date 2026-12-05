package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
)

// @ requires ctx != nil && a.runner.Mem()
func (a app) create(ctx context.Context) (err error) {
	// @ share err
	if !a.Encryption {
		return errors.New("enable nas.zfsEncryption.enable before creating the managed encryption root")
	}
	if !a.administrator(ctx) && !(os.Geteuid() == 0 && os.Getenv("NAS_SETUP_ALLOW_ROOT") == "1") {
		return errors.New("run this as the wizard-created Linux administrator or through authorized root setup")
	}
	if /*@ unfolding acc(a.runner.Mem(), 1/16) in @*/ a.runner.Escalate {
		result, err := a.runner.Run(ctx, cmdexec.New(cmdexec.Sudo, cmdexec.Word("-v")).Stderr(cmdexec.Inherit))
		if err := commandError(err, result); err != nil {
			return err
		}
		// @ unfold a.runner.Mem()
		a.runner.NonInteractive = true
		// @ fold a.runner.Mem()
	}
	if err := a.root(ctx, a.Zpool, "list", "-H", a.Pool); err != nil {
		return err
	}
	result, err := a.runner.RunRoot(ctx, cmdexec.Root(a.ZFS, words([]string{"list", "-H", a.Dataset})...))
	if err != nil {
		return err
	}
	if result.OK() {
		return fmt.Errorf("%s already exists; refusing to modify or recreate it", a.Dataset)
	}
	key, err := a.readKey(ctx)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()

	// Observe mktemp and create to completion before deciding what we own.
	rollback := context.WithoutCancel(ctx)
	result, err = a.runner.RunRoot(rollback, cmdexec.Root(a.Mktemp,
		cmdexec.Word("/run/nas-zfs-bootstrap.XXXXXX")).WithTerminationGroup().Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, result); err != nil {
		return err
	}
	tmp := strings.TrimSuffix(string(result.Stdout), "\n")
	created /*@@@*/ := false
	defer a.cleanupCreate(&err, rollback, tmp, &created)

	result, err = a.runner.InstallSecret(ctx, a.Install, cmdexec.Word(tmp), key)
	if err := commandError(err, result); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.bootstrapCommand(rollback, a.ZFS, "create", "-p",
		"-o", "encryption="+a.Algorithm, "-o", "keyformat=hex",
		"-o", "keylocation=file://"+tmp, "-o", "canmount=off",
		"-o", "mountpoint="+a.Mountpoint, a.Dataset); err != nil {
		return err
	}
	created = true
	if err := a.finishCreate(ctx, key.Fingerprint()); err != nil {
		return err
	}
	return nil
}

// cleanupCreate destroys a dataset this run created when creation failed,
// always removes the temporary key, and turns a cleanup failure into exit
// status 125.
//
// @ requires rollback != nil
// @ preserves acc(a.runner.Mem(), 1/16)
// @ requires acc(err) && acc(created, _)
// @ ensures acc(err)
func (a app) cleanupCreate(err *error, rollback context.Context, tmp string, created *bool) {
	var cleanup error
	if *err != nil && *created {
		// A concurrent upstream ZFS writer may own descendants of this dataset.
		if destroyErr := a.bootstrapCommand(rollback, a.ZFS, "destroy", a.Dataset); destroyErr != nil {
			cleanup = fmt.Errorf("could not destroy %s after encrypted bootstrap failed. Recover or destroy it before retrying setup: %w", a.Dataset, destroyErr)
		}
	}
	if rmErr := a.bootstrapCommand(rollback, a.Remove, "-f", "--", tmp); rmErr != nil {
		cleanup = errors.Join(cleanup, fmt.Errorf("could not remove bootstrap key at %s: %w", tmp, rmErr))
	}
	if cleanup != nil {
		*err = errors.Join(exitError(125), *err, cleanup)
	}
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) finishCreate(ctx context.Context, fingerprint string) error {
	if err := bootstrapFault("create"); err != nil {
		return err
	}
	steps := [][2]string{
		{"keylocation", "file://" + a.KeyFile},
		{a.FingerprintProperty, fingerprint},
		{"canmount", "on"},
	}
	// @ invariant acc(a.runner.Mem(), 1/16)
	// @ invariant forall i int :: { &steps[i] } 0 <= i && i < len(steps) ==> acc(&steps[i])
	for _, step := range steps /*@ with sk @*/ {
		if err := a.root(ctx, a.ZFS, "set", step[0]+"="+step[1], a.Dataset); err != nil {
			return err
		}
		label := step[0]
		if label == a.FingerprintProperty {
			label = "fingerprint"
		}
		if err := bootstrapFault(label); err != nil {
			return err
		}
	}
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	if mounted == "yes" {
		if err := a.root(ctx, a.ZFS, "unmount", a.Dataset); err != nil {
			return err
		}
	}
	if err := bootstrapFault("unmount"); err != nil {
		return err
	}
	if err := a.root(ctx, a.ZFS, "unload-key", a.Dataset); err != nil {
		return err
	}
	return bootstrapFault("unload-key")
}

func bootstrapFault(step string) error {
	if os.Getenv("NAS_TEST_FAULT_INJECTION") == "1" && os.Getenv("NAS_TEST_ZFS_BOOTSTRAP_FAIL_AFTER") == step {
		return fmt.Errorf("Injected ZFS bootstrap failure after %s: %w", step, exitError(97))
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a app) bootstrapCommand(ctx context.Context, program cmdexec.Program, args ...string) error {
	result, err := a.runner.RunRoot(ctx, cmdexec.Root(program, words([]string(args))...).WithTerminationGroup().Stderr(cmdexec.Inherit))
	return commandError(err, result)
}
