// Command nas-identity-sync bootstraps Authentik NAS roles and reconciles
// Authentik-owned Syncthing data. It never writes CopyParty configuration.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/identity"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func main() {
	if err := hardening.DisableDumps(); err != nil {
		os.Exit(report(fmt.Errorf("unable to disable process dumps: %w", err), os.Stderr))
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

var identityClasses = []string{"identity", "runtime"}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 2 && args[0] == identity.ReadKeySubcommand {
		return report(identity.PrintSyncthingKey(args[1]), stderr)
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
		err = emit(result, stdout)
	}
	return report(err, stderr)
}

func emit(result any, stdout io.Writer) error {
	if tokens, ok := result.(identity.RuntimeTokens); ok {
		defer tokens.Destroy()
		return tokens.Disclose()
	}
	encoded, err := nascommon.MarshalIndentJSON(result)
	if err != nil {
		return err
	}
	_, err = stdout.Write(encoded)
	return err
}

func report(err error, stderr io.Writer) int {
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

func execute(cmd *parsed, cfg identity.Config, stdin io.Reader) (any, error) {
	if commandIsMutating(cmd.command) {
		operation, err := oplock.Acquire("identity-"+cmd.command, identityClasses, oplock.Options{})
		if err != nil {
			return nil, err
		}
		defer operation.Release()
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
		return identity.BootstrapIdentity(a, host, cfg.AuthentikURL.Path())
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
	case "apply-accounts", "plan-accounts", "review-account-recovery":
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
		if cmd.command == "review-account-recovery" {
			return identity.ReviewAccountRecovery(a, cfg, plan)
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
		return identity.CapabilityStatus(model, cfg.AuthentikURL.Path()), nil
	default:
		return identity.ModelStatus(model)
	}
}
