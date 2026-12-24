package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/caddy"
	"github.com/TheDirepack/Nix-nas/go/internal/firewalld"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

// readBounded reads one input of a projection command.
func readBounded(input io.Reader, name string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = fmt.Errorf("%s exceeds its size limit", name)
	}
	return raw, err
}

// readState decodes one input into each view of it.
func readState(input io.Reader, name string, views ...any) error {
	raw, err := readBounded(input, name)
	for _, view := range views {
		if err == nil {
			err = json.Unmarshal(raw, view)
		}
	}
	return err
}

// report prints the result, or the error, and returns the exit status.
func report(stdout, stderr io.Writer, result any, err error) int {
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runActivationProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("activation-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var state systemd.ActivationInput
	if err := readState(input, "activation input", &state); err != nil {
		return report(stdout, stderr, nil, err)
	}
	units, err := systemd.ProjectActivation(state, *systemctl)
	return report(stdout, stderr, units, err)
}

func runCaddyProject(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("caddy-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	upstream := flags.String("authentik-upstream", "127.0.0.1:1022", "Authentik outpost address")
	identityPath := flags.String("authentik-path", "/identity/", "Authentik path")
	lanHost := flags.String("lan-host", "nas.local", "appliance hostname")
	identityRegistry := flags.String("identity-headers", "", "trusted identity header registry")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	policy := caddy.Policy{Upstream: *upstream}
	if !inputrule.Hostname(*lanHost) || !nativerule.SafeCaddyWord(*upstream) ||
		!strings.HasPrefix(*identityPath, "/") || !nativerule.SafeDirectiveValue(*identityPath) {
		fmt.Fprintln(stderr, "invalid appliance hostname, Authentik upstream or Authentik path")
		return 2
	}
	err := statefile.ReadDescriptor(*identityRegistry, &policy.IdentityHeaders)
	if err == nil && (!routerule.Covers(policy.IdentityHeaders) || slices.ContainsFunc(policy.IdentityHeaders, func(header string) bool {
		return !nativerule.SafeHeaderName(header)
	})) {
		err = errors.New("invalid trusted identity header registry")
	}
	var state caddy.State
	if err == nil {
		raw, readErr := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
		if readErr != nil || len(raw) > statefile.MaxBytes || json.Unmarshal(raw, &state) != nil {
			err = errors.New("invalid Caddy projection input")
		}
	}
	if err == nil {
		var output string
		output, err = policy.Render(state, *lanHost)
		if err == nil {
			_, err = io.WriteString(stdout, output)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runPortal(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("portal-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var state projection.PortalState
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err != nil || len(raw) > statefile.MaxBytes || json.Unmarshal(raw, &state) != nil {
		fmt.Fprintln(stderr, "invalid portal projection input")
		return 1
	}
	result, err := projection.ProjectPortal(state)
	if err == nil {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runFirewallProject(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("firewall-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	lan := flags.String("lan-zone", "public", "firewalld LAN zone")
	scope := flags.String("scope", "all", "output scope: all, remote, applications, or required")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	if !firewalld.SafeZone(*lan) {
		fmt.Fprintf(stderr, "unsafe firewalld LAN zone name %q\n", *lan)
		return 2
	}
	var result any
	var err error
	switch *scope {
	case "required":
		var state appmodel.Network
		state, err = appmodel.ReadNetwork(input)
		if err == nil {
			result, err = state.RequiresFirewall()
		}
	case "all", "remote", "applications":
		projection := firewalld.New()
		if *scope != "applications" {
			err = projection.AddAppliance(*lan)
		}
		if err == nil && *scope != "remote" {
			var state appmodel.Network
			state, err = appmodel.ReadNetwork(input)
			if err == nil {
				err = projection.AddApplications(state, *lan)
			}
		}
		result = projection.Manifest()
	default:
		err = errors.New("invalid firewall projection scope")
	}
	return report(stdout, stderr, result, err)
}

func runPodmanNetworks(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("podman-networks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	firewalld := flags.Bool("firewalld", true, "firewalld policy is active for this transaction")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	state, err := appmodel.ReadNetwork(input)
	var result []podman.NetworkUnit
	if err == nil {
		result, err = podman.ProjectNetworks(state, *firewalld)
	}
	return report(stdout, stderr, result, err)
}

func runQuadletProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("quadlet-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	service := flags.String("service", "", "V2 service ID")
	appRoot := flags.String("app-root", "/var/lib/nas-control/apps", "root of per-service source directories")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	root, err := syspath.NewAbs(*appRoot)
	var state podman.QuadletInput
	var network appmodel.Network
	if err == nil {
		err = readState(input, "effective Quadlet state", &state, &network)
	}
	if err == nil {
		var content string
		content, err = podman.RenderQuadlet(state, network, root.String(), *service)
		if err == nil {
			_, err = io.WriteString(stdout, content)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runSessionProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("session-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	podmanBinary := flags.String("podman", "", "pinned Podman executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var state appmodel.State
	var network appmodel.Network
	if err := readState(input, "effective session state", &state, &network); err != nil {
		return report(stdout, stderr, nil, err)
	}
	entries, err := podman.ProjectSessions(state, network, *systemctl, *podmanBinary)
	return report(stdout, stderr, entries, err)
}

func runSystemdProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options projection.Options
	flags.StringVar(&options.Output, "output-dir", "", "root for generated systemd file destinations")
	flags.StringVar(&options.AppRoot, "app-root", "/var/lib/nas-control/apps", "root of managed application sources")
	flags.StringVar(&options.Runner, "runner", "", "pinned V2 executable inside generated units")
	flags.StringVar(&options.Systemctl, "systemctl", "", "pinned systemctl executable")
	flags.StringVar(&options.Virsh, "virsh", "", "pinned virsh executable")
	flags.StringVar(&options.Podman, "podman", "", "pinned Podman executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, directory := range []*string{&options.Output, &options.AppRoot} {
		path, err := unittext.Executable(*directory, "systemd projection directory")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		*directory = path
	}
	raw, err := readBounded(input, "effective systemd state")
	if err != nil {
		return report(stdout, stderr, nil, err)
	}
	projected, err := projection.ProjectSystemd(raw, options)
	return report(stdout, stderr, projected, err)
}

func runSystemdAttachments(args []string, input io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "systemd-attachments reads one descriptor from stdin")
		return 2
	}
	var state systemd.AttachmentInput
	limited := &io.LimitedReader{R: input, N: (16 << 20) + 1}
	err := statefile.DecodeDescriptor(limited, &state)
	if limited.N == 0 {
		err = errors.New("systemd attachment descriptor exceeds 16 MiB")
	}
	var lines []string
	if err == nil {
		lines, err = state.Lines()
	}
	return report(stdout, stderr, lines, err)
}

func runSourceWatch(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("source-watches", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("app-root", "/var/lib/nas-control/apps", "managed application root")
	analyzer := flags.String("systemd-analyze", "", "verify generated watches using this analyzer")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	rootPath, err := syspath.NewAbs(*root)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	const maxInput = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	var state struct {
		Services map[string]systemd.WatchedService
	}
	if err != nil || len(raw) > maxInput || json.Unmarshal(raw, &state) != nil || state.Services == nil {
		fmt.Fprintln(stderr, "invalid source-watch input")
		return 1
	}
	units, err := systemd.SourceWatches(rootPath.String(), state.Services, nil)
	if err == nil && *analyzer != "" {
		err = systemd.VerifySourceWatches(ctx, *analyzer, units)
	}
	return report(stdout, stderr, units, err)
}

func runBackupProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	native := flags.String("native-dump", "", "resolve only the preparation job for this resource")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := readBounded(input, "effective backup state")
	var state appbackup.State
	if err == nil {
		state, err = appbackup.Decode(raw)
	}
	var result any
	switch {
	case err != nil:
	case *native != "":
		result, err = state.ResolveNativeDump(*native)
	default:
		result, err = appbackup.Project(state)
	}
	return report(stdout, stderr, result, err)
}

func runVMProject(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 vm-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	id := flags.String("service", "", "identifier in the effective V2 document on stdin")
	root := flags.String("app-root", "/var/lib/nas-control/apps", "managed application source root")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *id == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	var effective libvirt.State
	err := statefile.DecodeDescriptor(stdin, &effective)
	if err == nil {
		var result libvirt.Domain
		result, err = libvirt.Project(effective, *id, *root)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 vm-project: %v\n", err)
		return 2
	}
	return 0
}
