// Command nas-identity-sync bootstraps Authentik NAS roles and reconciles
// Authentik-owned Syncthing data. It never writes CopyParty configuration.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/identity"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

var identityClasses = []string{"identity", "runtime"}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 2 && args[0] == identity.ReadFileSubcommand {
		return identity.ReadFileChild(args[1], stdout)
	}
	cmd, usage := parseArgs(args)
	if usage != nil {
		if usage.message == "" {
			fmt.Fprint(stdout, usage.help)
			return 0
		}
		help := usage.help
		if help == "" {
			help = usageText()
		}
		fmt.Fprint(stderr, help)
		fmt.Fprintf(stderr, "%s: error: %s\n", prog, usage.message)
		return 2
	}
	result, err := runCommand(cmd, stdin, stderr)
	if err == nil {
		var encoded []byte
		if encoded, err = nascommon.MarshalIndentJSON(result); err == nil {
			_, err = stdout.Write(encoded)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s\n", prog, err)
		return 1
	}
	return 0
}

func runCommand(cmd *parsed, stdin io.Reader, stderr io.Writer) (any, error) {
	cfg, err := identity.ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.Stderr = stderr
	return execute(cmd, cfg, stdin)
}

func usageText() string { return usage() }

func commandIsMutating(name string) bool {
	for _, c := range commands {
		if c.name == name {
			return c.mutating
		}
	}
	return false
}

// acquireLock takes the local identity reconciliation flock, held until the
// returned file is closed.
func acquireLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	// #nosec G302 G304 -- the configured lock is shared by root and wheel, and never contains data.
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o660)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("Another identity reconciliation is already running")
		}
		return nil, err
	}
	return file, nil
}

func execute(cmd *parsed, cfg identity.Config, stdin io.Reader) (any, error) {
	if commandIsMutating(cmd.command) {
		operation, err := oplock.Acquire("identity-"+cmd.command, identityClasses, oplock.Options{})
		if err != nil {
			return nil, err
		}
		defer operation.Release()
		lock, err := acquireLock(cfg.LockPath.String())
		if err != nil {
			return nil, err
		}
		defer lock.Close()
	}

	client := func(file syspath.Abs, kind string) (identity.Authentik, error) {
		token, err := identity.ReadTokenFile(file.String(), kind)
		if err != nil {
			return nil, err
		}
		return identity.NewAuthentikClient(cfg.AuthentikURL, token), nil
	}
	bootstrapClient := func() (identity.Authentik, error) { return client(cfg.BootstrapTokenFile, "bootstrap") }
	runtimeClient := func() (identity.Authentik, error) { return client(cfg.TokenFile, "runtime API") }

	switch cmd.command {
	case "bootstrap":
		a, err := bootstrapClient()
		if err != nil {
			return nil, err
		}
		host, err := identity.NewPublicHost(cfg.PublicHost)
		if err != nil {
			return nil, err
		}
		return identity.BootstrapIdentity(a, host)
	case "bootstrap-runtime-token":
		a, err := bootstrapClient()
		if err != nil {
			return nil, err
		}
		return identity.ProvisionRuntimeToken(a, cfg.AutomationRoleWait)
	case "retire-bootstrap":
		a, err := bootstrapClient()
		if err != nil {
			return nil, err
		}
		return identity.RetireBootstrapAdministrator(a, cmd.positional)
	case "retire-setup-application":
		a, err := bootstrapClient()
		if err != nil {
			return nil, err
		}
		return identity.RetireSetupApplication(a)
	case "account-journal":
		return identity.AccountJournalStatus(cfg)
	case "cancel-failed-accounts":
		return identity.CancelFailedAccountPlan(cfg, cmd.values["--fingerprint"], cmd.values["--revision"], cmd.values["--note"])
	case "apply-accounts", "plan-accounts":
		a, err := runtimeClient()
		if err != nil {
			return nil, err
		}
		plan, err := identity.ReadAccountPlan(cmd.positional, stdin)
		if err != nil {
			return nil, err
		}
		if cmd.command == "plan-accounts" {
			return identity.PreviewAccountPlan(a, plan)
		}
		return identity.ApplyAccountPlan(a, cfg, plan, cmd.flags["--confirm-password-reapply"])
	case "export-account":
		a, err := runtimeClient()
		if err != nil {
			return nil, err
		}
		return identity.ExportAccount(a, cmd.positional)
	case "verify-token":
		a, err := runtimeClient()
		if err != nil {
			return nil, err
		}
		return identity.VerifyToken(a)
	}

	var model identity.IdentityModel
	if cmd.command == "status-fixture" {
		var err error
		if model, err = identity.FixtureModel(cmd.positional); err != nil {
			return nil, err
		}
	} else {
		a, err := runtimeClient()
		if err != nil {
			return nil, err
		}
		if model, err = identity.LoadModel(a); err != nil {
			return nil, err
		}
	}
	switch cmd.command {
	case "sync", "sync-syncthing":
		return identity.NewSyncthingReconciler(cfg).Reconcile(model)
	case "capabilities":
		return identity.CapabilityStatus(model), nil
	default:
		return identity.ModelStatus(model)
	}
}
