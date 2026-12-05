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
	case "nas-v2":
		const usage = "usage: nas-v2 {validate|effective|plan|compile-snapshot|validate-snapshot|platform-probe|authentik-blueprint|vm-project|source-watches|activation-project|caddy-project|caddy-validate|vm-validate|portal-project|firewall-project|podman-networks|backup-project|apply-budget|session-project|compose-project|compose-import|quadlet-project|systemd-project|systemd-validate|systemd-attachments} [ARGS]"
		if len(args) > 0 {
			switch args[0] {
			case "validate", "effective", "plan", "compile-snapshot", "validate-snapshot":
				return runOffline(args[0], args[1:], input, stdout, stderr)
			case "platform-probe":
				return runPlatformProbe(ctx, args[1:], stdout, stderr)
			case "authentik-blueprint":
				return runBlueprint(args[1:], stdout, stderr)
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
			case "apply-budget":
				return runApplyBudget(args[1:], input, stdout, stderr)
			case "session-project":
				return runSessionProjection(args[1:], input, stdout, stderr)
			case "compose-project", "compose-import":
				return runComposeProjection(ctx, args[0], args[1:], input, stdout, stderr)
			case "quadlet-project":
				return runQuadletProjection(args[1:], input, stdout, stderr)
			case "systemd-project":
				return runSystemdProjection(ctx, args[1:], input, stdout, stderr)
			case "systemd-validate":
				return runSystemdValidation(ctx, args[1:], input, stderr)
			case "systemd-attachments":
				return runSystemdAttachments(args[1:], input, stdout, stderr)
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
	needsCancellation := false
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "platform-probe", "source-watches", "compose-import", "caddy-validate", "vm-validate", "systemd-project", "systemd-validate":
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
