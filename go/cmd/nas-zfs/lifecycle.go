package main

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures len(res) == len(args)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i] != nil && res[i].ArgValid()
// @ decreases
func words(args []string) (res []cmdexec.Arg) {
	argv := make([]cmdexec.Arg, len(args))
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ invariant len(argv) == len(args)
	// @ invariant forall j int :: { &argv[j] } 0 <= j && j < len(argv) ==> acc(&argv[j])
	// @ invariant 0 <= wi && wi <= len(args)
	// @ invariant forall j int :: { argv[j] } 0 <= j && j < wi ==> argv[j] != nil && argv[j].ArgValid()
	// @ decreases len(args) - wi
	for wi := 0; wi < len(args); wi++ {
		argv[wi] = cmdexec.Word(args[wi])
	}
	return argv
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a *app) root(ctx context.Context, program cmdexec.Program, args ...string) error {
	result, err := a.runRoot(ctx, cmdexec.Root(program, words([]string(args))...).Stderr(cmdexec.Inherit))
	return commandError(err, result)
}

func commandError(err error, result cmdexec.Result) error {
	if err != nil {
		return err
	}
	if !result.OK() {
		return exitError(result.Code)
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) getProperty(ctx context.Context, property string) (string, error) {
	result, err := a.runRoot(ctx, cmdexec.Root(a.cfg().ZFS, words([]string{
		"get", "-H", "-o", "value", property, a.cfg().Dataset,
	})...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, result); err != nil {
		return "", fmt.Errorf("read ZFS property %s: %w", property, err)
	}
	return strings.TrimSuffix(string(result.Stdout), "\n"), nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) requireProperty(ctx context.Context, property, expected string) error {
	value, err := a.getProperty(ctx, property)
	if err != nil {
		return err
	}
	if value != expected {
		return fmt.Errorf("%s must have %s=%s", a.cfg().Dataset, property, expected)
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) requireEncrypted(ctx context.Context) error {
	encryption, err := a.getProperty(ctx, "encryption")
	if err != nil {
		return err
	}
	if encryption == "off" {
		return fmt.Errorf("%s is not encrypted", a.cfg().Dataset)
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) requireManagedRoot(ctx context.Context) error {
	if err := a.requireProperty(ctx, "encryptionroot", a.cfg().Dataset); err != nil {
		return err
	}
	if err := a.requireProperty(ctx, "keyformat", "hex"); err != nil {
		return err
	}
	return a.requireProperty(ctx, "keylocation", "file://"+a.cfg().KeyFile)
}

// importPool imports the configured pool without mounting anything when it is
// not imported yet. nas.zfsImportAtBoot stays off until the operator has
// verified the pool, so after a reboot unlock is the first step that needs
// it. A pool last used by another host still needs an explicit `zpool import
// -f`, because -f is never passed here. A concurrent unlock can import the
// pool between this check and the import; that race is success, not failure.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) importPool(ctx context.Context) error {
	imported, err := a.poolImported(ctx)
	if err != nil {
		return err
	}
	if imported {
		return nil
	}
	if err := a.root(ctx, a.cfg().Zpool, "import", "-N", a.cfg().Pool); err != nil {
		// Another process may have imported the pool after zpool list
		// reported it absent; re-check before reporting the failure.
		if raced, racedErr := a.poolImported(ctx); racedErr == nil && raced {
			return nil
		}
		return err
	}
	return nil
}

// poolImported reports whether zpool list currently sees the configured pool.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) poolImported(ctx context.Context) (imported bool, err error) {
	result, err := a.runRoot(ctx, cmdexec.Root(a.cfg().Zpool, words([]string{"list", "-H", "-o", "name", a.cfg().Pool})...))
	if err != nil {
		return false, err
	}
	return result.OK(), nil
}

// @ requires ctx != nil && acc(a.RunnerMem(), _)
// @ ensures acc(a.RunnerMem(), _)
func (a *app) unlock(ctx context.Context) error {
	if !a.cfg().Encryption {
		return errors.New("nas.zfsEncryption.enable is false; no managed ZFS key is configured")
	}
	if err := a.importPool(ctx); err != nil {
		return fmt.Errorf("unable to import ZFS pool %s: %w", a.cfg().Pool, err)
	}
	encryption, err := a.getProperty(ctx, "encryption")
	if err != nil {
		return err
	}
	if err := a.requireProperty(ctx, "mountpoint", a.cfg().Mountpoint); err != nil {
		return err
	}
	if encryption != "off" {
		if err := a.requireManagedRoot(ctx); err != nil {
			return err
		}
		key, err := secret.ReadStagedZFSKey(a.cfg().KeyFile)
		if err != nil {
			return err
		}
		defer key.Secret().Destroy()
		stored, err := a.getProperty(ctx, a.cfg().FingerprintProperty)
		if err != nil {
			return err
		}
		fingerprint := key.Fingerprint()
		if stored != fingerprint {
			return fmt.Errorf("%s does not match the KeePassXC-staged key fingerprint", a.cfg().Dataset)
		}
		status, err := a.getProperty(ctx, "keystatus")
		if err != nil {
			return err
		}
		if status != "available" {
			// @ assert stored == fingerprint
			if err := a.root(ctx, a.cfg().ZFS, "load-key", "-L", "file://"+a.cfg().KeyFile, a.cfg().Dataset); err != nil {
				return err
			}
		}
	}
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	if mounted != "yes" {
		if err := a.root(ctx, a.cfg().ZFS, "mount", a.cfg().Dataset); err != nil {
			return err
		}
	}
	if err := a.mountChildren(ctx); err != nil {
		return err
	}
	result, err := a.run(ctx, cmdexec.New(a.cfg().MountpointTool, words([]string{"--quiet", "--", a.cfg().Mountpoint})...))
	return commandError(err, result)
}

// mountChildren mounts the datasets below the managed one. An application that
// writes to the empty directory of an unmounted child hides its data.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) mountChildren(ctx context.Context) error {
	result, err := a.runRoot(ctx, cmdexec.Root(a.cfg().ZFS, words([]string{
		"list", "-H", "-r", "-t", "filesystem", "-o", "canmount,mounted,keystatus,mountpoint,name", a.cfg().Dataset,
	})...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, result); err != nil {
		return fmt.Errorf("list the datasets below %s: %w", a.cfg().Dataset, err)
	}
	children := unmountedChildren(string(result.Stdout))
	// @ invariant 0 <= i && i <= len(children) && acc(a.RunnerMem(), _)
	// @ invariant forall j int :: { &children[j] } 0 <= j && j < len(children) ==> acc(&children[j])
	// @ decreases len(children) - i
	for i := 0; i < len(children); i++ {
		if err := a.root(ctx, a.cfg().ZFS, "mount", children[i]); err != nil {
			return fmt.Errorf("mount %s: %w", children[i], err)
		}
	}
	return nil
}

// unmountedChildren selects the datasets that zfs mount accepts. Datasets with
// a key of their own, without a mount point or with canmount=off or noauto stay
// as their owner left them.
//
// @ ensures forall i int :: { &names[i] } 0 <= i && i < len(names) ==> acc(&names[i])
// @ decreases
func unmountedChildren(listing string) (names []string) {
	lines := strings.Split(listing, "\n")
	// @ invariant 0 <= i && i <= len(lines)
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j])
	// @ decreases len(lines) - i
	for i := 0; i < len(lines); i++ {
		fields := strings.Split(lines[i], "\t")
		if len(fields) == 5 && fields[0] == "on" && fields[1] == "no" && fields[2] != "unavailable" && strings.HasPrefix(fields[3], "/") {
			names = append( /*@ perm(1/2), @*/ names, fields[4])
		}
	}
	return names
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) lock(ctx context.Context) error {
	if err := a.requireEncrypted(ctx); err != nil {
		return err
	}
	if err := a.stopServices(ctx); err != nil {
		return err
	}
	if err := a.evictKey(ctx); err != nil {
		return err
	}
	fmt.Println("ZFS dataset unmounted and key unloaded. Run nas-secrets activate to unlock it again.")
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) stopServices(ctx context.Context) error {
	if err := a.root(ctx, a.cfg().Systemctl, "stop", "nas-managed-services-dirty.path", "nas-managed-services-reconcile.path"); err != nil {
		return err
	}
	// It also removes the staged key and brings the locked sign-in page back.
	result, err := a.run(ctx, cmdexec.New(a.cfg().NasSecrets, cmdexec.Word("stop")).Stderr(cmdexec.Inherit))
	return commandError(err, result)
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) evictKey(ctx context.Context) error {
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	switch mounted {
	case "yes":
		if err := a.retryZFS(ctx, "unmount", a.cfg().Dataset); err != nil {
			return err
		}
		if err := a.requireProperty(ctx, "mounted", "no"); err != nil {
			return err
		}
	case "no":
	default:
		return fmt.Errorf("unexpected ZFS mounted property: %q", mounted)
	}
	status, err := a.getProperty(ctx, "keystatus")
	if err != nil {
		return err
	}
	switch status {
	case "available":
		if err := a.retryZFS(ctx, "unload-key", "-r", a.cfg().Dataset); err != nil {
			return err
		}
		return a.requireProperty(ctx, "keystatus", "unavailable")
	case "unavailable":
		return nil
	default:
		return fmt.Errorf("unexpected ZFS keystatus property: %q", status)
	}
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ requires len(args) >= 1
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a *app) retryZFS(ctx context.Context, args ...string) error {
	command := cmdexec.Root(a.cfg().ZFS, words([]string(args))...).Stderr(cmdexec.Capture).Stdout(cmdexec.Capture)
	// @ invariant acc(a.RunnerMem(), _) && acc(command.Inv(), _)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ invariant 1 <= attempt && attempt <= 120
	// @ decreases 120 - attempt
	for attempt := 1; ; attempt++ {
		result, err := a.runRoot(ctx, command)
		if err != nil || result.OK() {
			return err
		}
		if attempt == 120 {
			fmt.Fprint(os.Stderr, string(result.Stdout), string(result.Stderr))
			return fmt.Errorf("timed out waiting to %s for %s after protected services stopped", args[0], a.cfg().Dataset)
		}
		if err := waitRetry(ctx); err != nil {
			return err
		}
	}
}

// waitRetry waits one second, or returns the context error once it is done.
//
// @ trusted
// @ decreases _
func waitRetry(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
	}
	return nil
}

// @ requires ctx != nil && acc(hardening.DumpsDisabled(), _)
// @ preserves acc(a.RunnerMem(), _)
func (a *app) export(ctx context.Context, output string) error {
	if !a.administrator(ctx) {
		return errors.New("run this as the wizard-created Linux administrator")
	}
	if err := a.requireEncrypted(ctx); err != nil {
		return err
	}
	if err := a.requireManagedRoot(ctx); err != nil {
		return err
	}
	stored, err := a.getProperty(ctx, a.cfg().FingerprintProperty)
	if err != nil {
		return err
	}
	if !setuprule.ValidDigest(stored) {
		return errors.New("the configured ZFS dataset has no valid managed-key fingerprint")
	}
	key, err := a.readKey(ctx)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()
	fingerprint := key.Fingerprint()
	if fingerprint != stored {
		return errors.New("the stored ZFS key does not match the configured encryption root")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// @ assert fingerprint == stored
	// @ unfold acc(a.RunnerMem(), _)
	result, err := a.runner.PublishZFSRecoveryKey(context.WithoutCancel(ctx), cmdexec.Program(self), cmdexec.Word(output), key)
	// @ fold acc(a.RunnerMem(), _)
	if err := commandError(err, result); err != nil {
		return err
	}
	fmt.Printf("Wrote a root-only recovery key to %s. Store it offline and test it before relying on encryption.\n", output)
	return nil
}

func publishRecoveryKey(path string, input io.Reader, uid, gid int) error {
	key, err := secret.ReadHexZFSKey(input)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	return secret.PublishRecoveryKey(root, filepath.Base(path), key, uid, gid)
}
