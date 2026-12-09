package main

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
)

// @ requires r != nil && r.Mem()
// @ ensures r.Mem()
func setNonInteractive(r *cmdexec.OS) {
	// @ unfold r.Mem()
	r.NonInteractive = true
	// @ fold r.Mem()
}

// @ requires ctx != nil && acc(hardening.DumpsDisabled(), _)
// @ preserves acc(a.RunnerMem(), _)
func (a *app) create(ctx context.Context) (err error) {
	// @ share err
	// @ unfold acc(a.RunnerMem(), _)
	if !a.Encryption {
		return errors.New("enable nas.zfsEncryption.enable before creating the managed encryption root")
	}
	// @ fold acc(a.RunnerMem(), _)
	if !a.administrator(ctx) && !(os.Geteuid() == 0 && os.Getenv("NAS_SETUP_ALLOW_ROOT") == "1") {
		return errors.New("run this as the wizard-created Linux administrator or through authorized root setup")
	}
	// @ unfold acc(a.RunnerMem(), _)
	escalate := a.runner.Escalate
	// @ fold acc(a.RunnerMem(), _)
	if escalate {
		// @ unfold acc(a.RunnerMem(), _)
		result, err := a.runner.Run(ctx, cmdexec.New(cmdexec.Sudo, cmdexec.Word("-v")).Stderr(cmdexec.Inherit))
		// @ fold acc(a.RunnerMem(), _)
		if err := commandError(err, result); err != nil {
			return err
		}
		// @ unfold acc(a.RunnerMem(), _)
		setNonInteractive(a.runner)
		// @ fold acc(a.RunnerMem(), _)
	}
	// @ unfold acc(a.RunnerMem(), _)
	if err := a.root(ctx, a.Zpool, "list", "-H", a.Pool); err != nil {
		return err
	}
	// @ fold acc(a.RunnerMem(), _)
	// @ unfold acc(a.RunnerMem(), _)
	result, err := a.runner.RunRoot(ctx, cmdexec.Root(a.ZFS, words([]string{"list", "-H", a.Dataset})...))
	// @ fold acc(a.RunnerMem(), _)
	if err != nil {
		return err
	}
	if result.OK() {
		// @ unfold acc(a.RunnerMem(), _)
		return fmt.Errorf("%s already exists; refusing to modify or recreate it", a.Dataset)
		// @ fold acc(a.RunnerMem(), _)
	}
	key, err := a.readKey(ctx)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()

	// Observe mktemp and create to completion before deciding what we own.
	rollback := context.WithoutCancel(ctx)
	// @ unfold acc(a.RunnerMem(), _)
	result, err = a.runner.RunRoot(rollback, cmdexec.Root(a.Mktemp,
		cmdexec.Word("/run/nas-zfs-bootstrap.XXXXXX")).WithTerminationGroup().Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	// @ fold acc(a.RunnerMem(), _)
	if err := commandError(err, result); err != nil {
		return err
	}
	tmp := strings.TrimSuffix(string(result.Stdout), "\n")
	created /*@@@*/ := false
	defer a.cleanupCreate(&err, rollback, tmp, &created)

	// @ unfold acc(a.RunnerMem(), _)
	result, err = a.runner.InstallSecret(ctx, a.Install, cmdexec.Word(tmp), key)
	// @ fold acc(a.RunnerMem(), _)
	if err := commandError(err, result); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// @ unfold acc(a.RunnerMem(), _)
	if err := a.bootstrapCommand(rollback, a.ZFS, "create", "-p",
		"-o", "encryption="+a.Algorithm, "-o", "keyformat=hex",
		"-o", "keylocation=file://"+tmp, "-o", "canmount=off",
		"-o", "mountpoint="+a.Mountpoint, a.Dataset); err != nil {
		return err
	}
	// @ fold acc(a.RunnerMem(), _)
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
// @ preserves acc(a.RunnerMem(), _)
// @ requires acc(err) && acc(created, _)
// @ ensures acc(err)
func (a *app) cleanupCreate(err *error, rollback context.Context, tmp string, created *bool) {
	var cleanup error
	if *err != nil && *created {
		// A concurrent upstream ZFS writer may own descendants of this dataset.
		// @ unfold acc(a.RunnerMem(), _)
		if destroyErr := a.bootstrapCommand(rollback, a.ZFS, "destroy", a.Dataset); destroyErr != nil {
			cleanup = fmt.Errorf("could not destroy %s after encrypted bootstrap failed. Recover or destroy it before retrying setup: %w", a.Dataset, destroyErr)
		}
		// @ fold acc(a.RunnerMem(), _)
	}
	// @ unfold acc(a.RunnerMem(), _)
	if rmErr := a.bootstrapCommand(rollback, a.Remove, "-f", "--", tmp); rmErr != nil {
		cleanup = errors.Join(cleanup, fmt.Errorf("could not remove bootstrap key at %s: %w", tmp, rmErr))
	}
	// @ fold acc(a.RunnerMem(), _)
	if cleanup != nil {
		*err = errors.Join(exitError(125), *err, cleanup)
	}
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) finishCreate(ctx context.Context, fingerprint string) error {
	if err := bootstrapFault("create"); err != nil {
		return err
	}
	// @ unfold acc(a.RunnerMem(), _)
	steps := [][2]string{
		{"keylocation", "file://" + a.KeyFile},
		{a.FingerprintProperty, fingerprint},
		{"canmount", "on"},
	}
	// @ fold acc(a.RunnerMem(), _)
	// @ invariant acc(a.RunnerMem(), _)
	// @ invariant forall i int :: { &steps[i] } 0 <= i && i < len(steps) ==> acc(&steps[i])
	// @ invariant 0 <= sk && sk <= len(steps)
	// @ decreases len(steps) - sk
	for sk := 0; sk < len(steps); sk++ {
		step := steps[sk]
		// @ unfold acc(a.RunnerMem(), _)
		if err := a.root(ctx, a.ZFS, "set", step[0]+"="+step[1], a.Dataset); err != nil {
			return err
		}
		// @ fold acc(a.RunnerMem(), _)
		label := step[0]
		// @ unfold acc(a.RunnerMem(), _)
		if label == a.FingerprintProperty {
			label = "fingerprint"
		}
		// @ fold acc(a.RunnerMem(), _)
		if err := bootstrapFault(label); err != nil {
			return err
		}
	}
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	if mounted == "yes" {
		// @ unfold acc(a.RunnerMem(), _)
		if err := a.root(ctx, a.ZFS, "unmount", a.Dataset); err != nil {
			return err
		}
		// @ fold acc(a.RunnerMem(), _)
	}
	if err := bootstrapFault("unmount"); err != nil {
		return err
	}
	// @ unfold acc(a.RunnerMem(), _)
	if err := a.root(ctx, a.ZFS, "unload-key", a.Dataset); err != nil {
		return err
	}
	// @ fold acc(a.RunnerMem(), _)
	return bootstrapFault("unload-key")
}

func bootstrapFault(step string) error {
	if os.Getenv("NAS_TEST_FAULT_INJECTION") == "1" && os.Getenv("NAS_TEST_ZFS_BOOTSTRAP_FAIL_AFTER") == step {
		return fmt.Errorf("Injected ZFS bootstrap failure after %s: %w", step, exitError(97))
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a *app) bootstrapCommand(ctx context.Context, program cmdexec.Program, args ...string) error {
	// @ unfold acc(a.RunnerMem(), _)
	result, err := a.runner.RunRoot(ctx, cmdexec.Root(program, words([]string(args))...).WithTerminationGroup().Stderr(cmdexec.Inherit))
	// @ fold acc(a.RunnerMem(), _)
	return commandError(err, result)
}
