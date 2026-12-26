package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firewalld"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/nmstate"
	"github.com/TheDirepack/Nix-nas/go/internal/platform"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/readiness"
	"github.com/TheDirepack/Nix-nas/go/internal/reconcile"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func runPlatformProbe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 platform-probe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	base := flags.String("base", "", "path to the Nix platform inventory")
	output := flags.String("output", "", "path to the runtime platform inventory")
	drm := flags.String("sys-class-drm", "/sys/class/drm", "DRM device metadata directory")
	dev := flags.String("dev-root", "/dev", "host device directory")
	driver := flags.String("proc-nvidia-gpus", "/proc/driver/nvidia/gpus", "NVIDIA driver metadata directory")
	toolkitDefault := os.Getenv("NAS_V2_NVIDIA_CTK_BIN")
	if toolkitDefault == "" {
		toolkitDefault = "nvidia-ctk"
	}
	toolkit := flags.String("nvidia-ctk-bin", toolkitDefault, "NVIDIA container toolkit executable")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *base == "" || *output == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 platform-probe --base FILE --output FILE")
		return 2
	}
	inventory, err := platform.LoadBase(*base)
	if err == nil {
		inventory, err = platform.Probe(ctx, inventory, *drm, *dev, *driver, *toolkit)
	}
	if err == nil {
		if err = ctx.Err(); err == nil {
			err = statefile.WriteJSON(*output, inventory, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 platform-probe: %v\n", err)
		return 2
	}
	return 0
}

func runReadiness(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 readiness", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated readiness descriptor")
	systemctl := flags.String("systemctl", "systemctl", "systemctl executable")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *path == "" || *systemctl == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 readiness --config FILE [--systemctl FILE]")
		return 2
	}
	descriptor := &readiness.Descriptor{TimeoutSeconds: 60, IntervalMilliseconds: 500}
	err := statefile.ReadDescriptor(*path, &descriptor)
	switch {
	case err != nil:
		err = fmt.Errorf("unable to read readiness descriptor: %w", err)
	case descriptor == nil:
		err = errors.New("readiness descriptor must be an object")
	default:
		err = descriptor.Wait(ctx, *systemctl)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 readiness: %v\n", err)
		return 2
	}
	return 0
}

func runFirewall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 firewalld-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("manifest", "", "path to the generated firewalld manifest")
	var host firewalld.Host
	flags.StringVar(&host.Client, "firewall-cmd", "firewall-cmd", "firewall-cmd executable")
	flags.StringVar(&host.Offline, "firewall-offline-cmd", "firewall-offline-cmd", "firewall-offline-cmd executable")
	flags.StringVar(&host.Config, "config-root", "", "firewalld's system configuration directory")
	lan := flags.String("lan-zone", "", "firewalld zone of the trusted LAN that the management policy admits")
	inventory := flags.String("platform", "", "platform inventory of the appliance, which names its networks beside the LAN")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	host.Config = filepath.Clean(host.Config)
	if *path == "" || host.Client == "" || host.Offline == "" || !filepath.IsAbs(host.Config) || *lan == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 firewalld-reconcile --manifest FILE --lan-zone ZONE --config-root DIRECTORY [--platform FILE] [--firewall-cmd FILE] [--firewall-offline-cmd FILE]")
		return 2
	}
	var base platform.Inventory
	var err error
	if *inventory != "" {
		base, err = platform.LoadBase(*inventory)
	}
	var result map[string]any
	if err == nil {
		result, err = firewalld.Reconcile(ctx, *path, *lan, base.Networks, host)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 firewalld-reconcile: %v\n", err)
		return 1
	}
	return 0
}

func runNMState(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 nmstate-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("effective", "", "path to the compiled effective state")
	binary := flags.String("nmstatectl", "nmstatectl", "nmstatectl executable")
	parent := flags.String("vlan-parent", "", "host VLAN interface")
	manifest := flags.String("manifest", "", "systemd manifest that names the applications that were left out")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || *binary == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 nmstate-reconcile --effective FILE [--manifest FILE] [--nmstatectl FILE] [--vlan-parent NAME]")
		return 2
	}
	var effective nmstate.State
	err := statefile.ReadDescriptor(*path, &effective)
	if err == nil && *manifest != "" {
		var projected unitplan.Manifest
		err = statefile.ReadDescriptor(*manifest, &projected)
		for id := range projected.Skipped {
			delete(effective.Services, id)
		}
	}
	if err == nil {
		var result map[string]any
		result, err = nmstate.Reconcile(ctx, effective, *parent, *binary)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 nmstate-reconcile: %v\n", err)
		return 1
	}
	return 0
}

func runVM(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "vm-start" && args[0] != "vm-stop") {
		fmt.Fprintln(stderr, "usage: nas-v2 {vm-start|vm-stop} --config FILE")
		return 2
	}
	flags := flag.NewFlagSet("nas-v2 "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated VM descriptor")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	vm := libvirt.Descriptor{ShutdownTimeoutSeconds: 180}
	err := statefile.ReadDescriptor(*path, &vm)
	if err == nil {
		err = vm.Validate()
	}
	if err == nil {
		if args[0] == "vm-start" {
			_, err = vm.Command(ctx, "create", vm.XML)
		} else {
			err = vm.Stop(ctx)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 %s: %v\n", args[0], err)
		return 2
	}
	return 0
}

func runSession(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	const usage = "usage: nas-managed-session {start|stop-instance|restart|stop|cleanup} [ARGS]"
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 0 || !slices.Contains([]string{"start", "stop-instance", "restart", "stop", "cleanup"}, args[0]) {
		fmt.Fprintln(stderr, "invalid managed session action")
		fmt.Fprintln(stderr, usage)
		return 2
	}
	action := args[0]
	instance := podman.SessionInstance{}
	flags := flag.NewFlagSet("nas-managed-session "+action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&instance.User, "user", "", "authenticated user identifier for scoped storage")
	projection := flags.String("projection-root", cmp.Or(os.Getenv("NAS_V2_PROJECTION_ROOT"), "/run/nas-control/systemd"), "systemd projection root")
	config := flags.String("config", "", "generated session descriptor")
	explicitInstance := flags.String("instance", "", "session instance identifier")
	operands := args[1:]
	positional := action != "stop" && action != "cleanup"
	if positional && len(operands) >= 2 && !strings.HasPrefix(operands[0], "-") && !strings.HasPrefix(operands[1], "-") {
		instance.Service, instance.Instance = operands[0], operands[1]
		operands = operands[2:]
	}
	if err := flags.Parse(operands); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if positional && instance.Service == "" && flags.NArg() == 2 {
		instance.Service, instance.Instance = flags.Arg(0), flags.Arg(1)
	} else if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected session arguments")
		return 2
	}
	var explicitUser bool
	flags.Visit(func(key *flag.Flag) { explicitUser = explicitUser || key.Name == "user" })
	if explicitUser && !inputrule.Word(instance.User, inputrule.Alnum, inputrule.UserBytes, 128) {
		fmt.Fprintln(stderr, "invalid session user identifier")
		return 2
	}
	if positional {
		if *config != "" || *explicitInstance != "" || !routerule.ValidID(instance.Service) {
			fmt.Fprintln(stderr, "invalid Managed Services V2 session service identifier")
			return 2
		}
		*config = filepath.Join(*projection, "descriptors", instance.Service+".session.json")
	} else {
		instance.Instance = *explicitInstance
	}
	if !nativerule.ValidSessionInstance(instance.Instance) {
		fmt.Fprintln(stderr, "session instance identifier must match [a-z0-9][a-z0-9-]{0,47}")
		return 2
	}
	descriptor, err := podman.ReadSessionDescriptor(*config)
	if err == nil && positional && descriptor.ServiceID != instance.Service {
		err = errors.New("session descriptor owner does not match the requested service")
	}
	if err == nil {
		instance.Service = descriptor.ServiceID
		if positional && *descriptor.RequiresUser && instance.User == "" {
			err = errors.New("this session requires --user because it uses user-scoped storage")
		}
	}
	code := 2
	if err == nil {
		code, err = (podman.SessionCommand{Input: input, Output: stdout, Errors: stderr}).Perform(ctx, action, descriptor, instance)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-managed-session: %v\n", err)
	}
	return code
}

func runSystemdReconcile(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var args reconcile.Args
	flags.StringVar(&args.Manifest, "manifest", "", "generated systemd manifest")
	flags.StringVar(&args.State, "state", "/run/nas-control/systemd-reconciled.json", "reconciled state file")
	flags.StringVar(&args.Projection, "projection-root", "", "selected systemd generation")
	flags.StringVar(&args.Systemd, "systemd-runtime-dir", "/run/systemd/system", "systemd runtime directory")
	flags.StringVar(&args.Quadlet, "quadlet-runtime-dir", "/run/containers/systemd", "Quadlet runtime directory")
	flags.StringVar(&args.Systemctl, "systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, path := range []*string{&args.Manifest, &args.State, &args.Projection, &args.Systemd, &args.Quadlet, &args.Systemctl} {
		safe, err := syspath.NewAbs(*path)
		if err != nil {
			fmt.Fprintf(stderr, "systemd reconcile requires absolute safe paths: %v\n", err)
			return 2
		}
		*path = safe.String()
	}
	result, err := reconcile.Run(ctx, args, statefile.WritePrivate)
	for _, id := range slices.Sorted(maps.Keys(result.Skipped)) {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: application %q was left out: %s\n", id, result.Skipped[id])
	}
	for _, failure := range result.Failed {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: not started after the boot: %s\n", failure)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: %v\n", err)
		return 2
	}
	return 0
}
