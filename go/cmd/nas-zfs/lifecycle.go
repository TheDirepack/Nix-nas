package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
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
	// @ invariant len(args) > 0 ==> 0 <= wi && wi <= len(args)
	// @ invariant len(args) > 0 ==> forall j int :: { argv[j] } 0 <= j && j < wi ==> argv[j] != nil && argv[j].ArgValid()
	// @ decreases len(args) - wi
	for i, arg := range args /*@ with wi @*/ {
		argv[i] = cmdexec.Word(arg)
	}
	return argv
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a app) root(ctx context.Context, program cmdexec.Program, args ...string) error {
	result, err := a.runner.RunRoot(ctx, cmdexec.Root(program, words([]string(args))...).Stderr(cmdexec.Inherit))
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
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) getProperty(ctx context.Context, property string) (string, error) {
	result, err := a.runner.RunRoot(ctx, cmdexec.Root(a.ZFS, words([]string{
		"get", "-H", "-o", "value", property, a.Dataset,
	})...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, result); err != nil {
		return "", fmt.Errorf("read ZFS property %s: %w", property, err)
	}
	return strings.TrimSuffix(string(result.Stdout), "\n"), nil
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) requireProperty(ctx context.Context, property, expected string) error {
	value, err := a.getProperty(ctx, property)
	if err != nil {
		return err
	}
	if value != expected {
		return fmt.Errorf("%s must have %s=%s", a.Dataset, property, expected)
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) requireEncrypted(ctx context.Context) error {
	encryption, err := a.getProperty(ctx, "encryption")
	if err != nil {
		return err
	}
	if encryption == "off" {
		return fmt.Errorf("%s is not encrypted", a.Dataset)
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) requireManagedRoot(ctx context.Context) error {
	properties := [][2]string{
		{"encryptionroot", a.Dataset},
		{"keyformat", "hex"},
		{"keylocation", "file://" + a.KeyFile},
	}
	// @ invariant acc(a.runner.Mem(), 1/16)
	// @ invariant forall i int :: { &properties[i] } 0 <= i && i < len(properties) ==> acc(&properties[i])
	for _, property := range properties /*@ with pk @*/ {
		if err := a.requireProperty(ctx, property[0], property[1]); err != nil {
			return err
		}
	}
	return nil
}

// @ requires ctx != nil
func (a app) unlock(ctx context.Context) error {
	// The oneshot runs as root. Direct invocations retain the caller's privileges.
	a.runner = &cmdexec.OS{}
	// @ fold a.runner.Mem()
	if !a.Encryption {
		return errors.New("nas.zfsEncryption.enable is false; no managed ZFS key is configured")
	}
	encryption, err := a.getProperty(ctx, "encryption")
	if err != nil {
		return err
	}
	if err := a.requireProperty(ctx, "mountpoint", a.Mountpoint); err != nil {
		return err
	}
	if encryption != "off" {
		if err := a.requireManagedRoot(ctx); err != nil {
			return err
		}
		key, err := secret.ReadStagedZFSKey(a.KeyFile)
		if err != nil {
			return err
		}
		defer key.Secret().Destroy()
		stored, err := a.getProperty(ctx, a.FingerprintProperty)
		if err != nil {
			return err
		}
		if stored != key.Fingerprint() {
			return fmt.Errorf("%s does not match the KeePassXC-staged key fingerprint", a.Dataset)
		}
		status, err := a.getProperty(ctx, "keystatus")
		if err != nil {
			return err
		}
		if status != "available" {
			if err := a.root(ctx, a.ZFS, "load-key", "-L", "file://"+a.KeyFile, a.Dataset); err != nil {
				return err
			}
		}
	}
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	if mounted != "yes" {
		if err := a.root(ctx, a.ZFS, "mount", a.Dataset); err != nil {
			return err
		}
	}
	result, err := a.runner.Run(ctx, cmdexec.New(a.MountpointTool, words([]string{"--quiet", "--", a.Mountpoint})...))
	return commandError(err, result)
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) lock(ctx context.Context) error {
	if err := a.requireEncrypted(ctx); err != nil {
		return err
	}
	if err := a.root(ctx, a.Systemctl, "stop", "nas-managed-services-dirty.path", "nas-managed-services-reconcile.path"); err != nil {
		return err
	}
	if err := a.root(ctx, a.Systemctl, "stop", "nas-protected-services.target"); err != nil {
		return err
	}
	mounted, err := a.getProperty(ctx, "mounted")
	if err != nil {
		return err
	}
	if mounted == "yes" {
		if err := a.retryZFS(ctx, "unmount", a.Dataset); err != nil {
			return err
		}
	}
	status, err := a.getProperty(ctx, "keystatus")
	if err != nil {
		return err
	}
	if status == "available" {
		if err := a.retryZFS(ctx, "unload-key", "-r", a.Dataset); err != nil {
			return err
		}
	}
	if err := a.root(ctx, a.Remove, "-f", "--", a.KeyFile); err != nil {
		return err
	}
	fmt.Println("ZFS dataset unmounted and key unloaded. Run nas-secrets activate to unlock it again.")
	return nil
}

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
// @ requires len(args) >= 1
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a app) retryZFS(ctx context.Context, args ...string) error {
	command := cmdexec.Root(a.ZFS, words([]string(args))...).Stderr(cmdexec.Capture).Stdout(cmdexec.Capture)
	// @ invariant acc(a.runner.Mem(), 1/16) && acc(command.Inv(), _)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ invariant 1 <= attempt && attempt <= 120
	// @ decreases 120 - attempt
	for attempt := 1; ; attempt++ {
		result, err := a.runner.RunRoot(ctx, command)
		if err != nil || result.OK() {
			return err
		}
		if attempt == 120 {
			fmt.Fprint(os.Stderr, string(result.Stdout), string(result.Stderr))
			return fmt.Errorf("timed out waiting to %s for %s after protected services stopped", args[0], a.Dataset)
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

var fingerprintPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// @ requires ctx != nil
// @ preserves acc(a.runner.Mem(), 1/16)
func (a app) export(ctx context.Context, output string) error {
	if !a.administrator(ctx) {
		return errors.New("run this as the wizard-created Linux administrator")
	}
	if err := a.requireEncrypted(ctx); err != nil {
		return err
	}
	if err := a.requireManagedRoot(ctx); err != nil {
		return err
	}
	stored, err := a.getProperty(ctx, a.FingerprintProperty)
	if err != nil {
		return err
	}
	if !fingerprintPattern.MatchString(stored) {
		return errors.New("the configured ZFS dataset has no valid managed-key fingerprint")
	}
	key, err := a.readKey(ctx)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()
	if key.Fingerprint() != stored {
		return errors.New("the stored ZFS key does not match the configured encryption root")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	result, err := a.runner.PublishZFSRecoveryKey(context.WithoutCancel(ctx), cmdexec.Program(self), cmdexec.Word(output), key)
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
