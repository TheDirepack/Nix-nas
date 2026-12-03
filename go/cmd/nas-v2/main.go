package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

const maxEffectiveBytes = 64 << 20

func run(ctx context.Context, name string, args []string, input io.Reader, stdout, stderr io.Writer) int {
	switch filepath.Base(name) {
	case "nas-v2-apply-worker":
		return runApplyWorker(ctx, args, input, stdout, stderr)
	case "nas-v2":
		const usage = "usage: nas-v2 {validate|effective|plan|apply|exec-runner|readiness|platform-probe|firewalld-reconcile|nmstate-reconcile|authentik-blueprint|vm-start|vm-stop|vm-project|vm-validate|source-watches|activation-project|caddy-project|caddy-validate|portal-project|firewall-project|backup-project|backup-prepare|backup-cleanup|backup-verify|podman-networks|apply-budget|seed|session|generation|history|guard|compose-project|compose-import|quadlet-project|systemd-project|systemd-attachments|systemd-validate|systemd-reconcile|editor|control} [ARGS]"
		if len(args) > 0 {
			switch args[0] {
			case "validate", "effective", "plan", "compile-snapshot", "validate-snapshot":
				return runOffline(args[0], args[1:], input, stdout, stderr)
			case "apply":
				return runManagedApply(ctx, args[1:], stdout, stderr)
			case "exec-runner":
				return runExecRunner(args[1:], stdout, stderr)
			case "readiness":
				return runReadiness(ctx, args[1:], stdout, stderr)
			case "platform-probe":
				return runPlatformProbe(ctx, args[1:], stdout, stderr)
			case "firewalld-reconcile":
				return runFirewall(ctx, args[1:], stdout, stderr)
			case "nmstate-reconcile":
				return runNMState(ctx, args[1:], stdout, stderr)
			case "authentik-blueprint":
				return runBlueprint(args[1:], stdout, stderr)
			case "vm-start", "vm-stop":
				return runVM(ctx, args, stderr)
			case "vm-project":
				return runVMProject(args[1:], input, stdout, stderr)
			case "source-watches":
				return runSourceWatch(ctx, args[1:], input, stdout, stderr)
			case "activation-project":
				return runActivationProjection(args[1:], input, stdout, stderr)
			case "caddy-project":
				return runCaddyProject(args[1:], input, stdout, stderr)
			case "caddy-validate", "vm-validate":
				return runNativeValidation(ctx, args[0], args[1:], input, stderr)
			case "portal-project":
				return runPortal(args[1:], input, stdout, stderr)
			case "firewall-project":
				return runFirewallProject(args[1:], input, stdout, stderr)
			case "podman-networks":
				return runPodmanNetworks(args[1:], input, stdout, stderr)
			case "backup-project":
				return runBackupProjection(args[1:], input, stdout, stderr)
			case "backup-prepare", "backup-cleanup":
				return runBackupRuntime(ctx, args[0], args[1:], stdout, stderr)
			case "backup-verify":
				return runBackupVerify(ctx, args[1:], stdout, stderr)
			case "apply-budget":
				return runApplyBudget(args[1:], input, stdout, stderr)
			case "seed":
				return runSeed(args[1:], stdout, stderr)
			case "session":
				return runSession(ctx, args[1:], input, stdout, stderr)
			case "session-project":
				return runSessionProjection(args[1:], input, stdout, stderr)
			case "generation":
				return runGeneration(args[1:], input, stdout, stderr)
			case "guard":
				return runRollbackGuard(ctx, args[1:], stdout, stderr)
			case "history":
				return runHistory(ctx, args[1:], stdout, stderr)
			case "compose-project", "compose-import":
				return runComposeProjection(ctx, args[0], args[1:], input, stdout, stderr)
			case "quadlet-project":
				return runQuadletProjection(args[1:], input, stdout, stderr)
			case "systemd-project":
				return runSystemdProjection(ctx, args[1:], input, stdout, stderr)
			case "systemd-validate":
				return runSystemdValidation(ctx, args[1:], input, stderr)
			case "systemd-reconcile":
				return runSystemdReconcile(ctx, args[1:], stdout, stderr)
			case "systemd-attachments":
				return runSystemdAttachments(args[1:], input, stdout, stderr)
			case "editor":
				return runEditor(args[1:], input, stdout, stderr)
			case "control":
				return runManagedControl(ctx, args[1:], input, stdout, stderr)
			}
		}
		if len(args) == 1 && args[0] == "--help" {
			fmt.Fprintln(stdout, usage)
			return 0
		}
		fmt.Fprintln(stderr, usage)
	default:
		fmt.Fprintln(stderr, "unrecognized V2 command name")
	}
	return 2
}

func main() {
	ctx := context.Background()
	stop := func() {}
	needsCancellation := filepath.Base(os.Args[0]) == "nas-v2-apply-worker"
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "apply", "readiness", "platform-probe", "firewalld-reconcile", "nmstate-reconcile", "vm-start", "vm-stop", "source-watches", "session", "history", "guard", "control", "compose-import", "caddy-validate", "vm-validate", "systemd-project", "systemd-validate", "systemd-reconcile", "backup-prepare", "backup-cleanup", "backup-verify":
			needsCancellation = true
		}
	}
	if needsCancellation {
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	}
	status := run(ctx, os.Args[0], os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(status)
}
