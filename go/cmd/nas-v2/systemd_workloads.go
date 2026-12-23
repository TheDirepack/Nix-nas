package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

// sandboxProtectedPrefixes are host paths a sandbox may never make writable or
// mask with a tmpfs.
var sandboxProtectedPrefixes = []string{
	"/run/nas-control",
	"/run/nas-secrets",
	"/var/lib/nas-control",
	"/var/lib/nas-secrets",
	"/etc/nixos",
	"/nix/store",
	"/boot",
}

// validateSandboxPath rejects mount-option injection, traversal and host
// control-plane paths in a sandbox writable path or tmpfs mount.
func validateSandboxPath(label, value string) (string, error) {
	if !v2request.SafeSandboxMount(value) {
		if value == "/" {
			return "", fmt.Errorf("%s may not be the filesystem root", label)
		}
		return "", fmt.Errorf("%s must be absolute without parent traversal or colon", label)
	}
	absolute, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be absolute without parent traversal or colon", label)
	}
	path := absolute.String()
	for _, prefix := range sandboxProtectedPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return "", fmt.Errorf("%s may not include control-plane path %s", label, path)
		}
	}
	return path, nil
}

type systemdSchedule struct {
	Calendar               *string
	IntervalSeconds        json.Number
	RandomizedDelaySeconds json.Number
	Persistent             *bool
}

type systemdRuntime struct {
	Type, Unit, Image, Source string
	pythonRuntime
}

type systemdService struct {
	Name             string
	Enabled, Managed *bool
	Runtime          systemdRuntime
	Workload         struct {
		Kind, Activation string
		IdleSeconds      int
		Schedules        []systemdSchedule
	}
	Dependencies []sessionDependency
	Readiness    *readinessDescriptor
	Routes       map[string]json.RawMessage
	Resources    sessionResources
	Sandbox      sessionSandbox
}

func (service systemdService) onDemand() bool {
	return networkEnabled(service.Managed) && service.Workload.Kind == "daemon" && service.Workload.Activation == "on-demand"
}

func systemdDescription(value, label string) (string, error) {
	if !v2request.SafeDirectiveValue(value) {
		return "", fmt.Errorf("%s contains a forbidden control character", label)
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

func systemdExecutable(value, label string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be an absolute safe path", label)
	}
	return path.String(), nil
}

func resourceDirectives(resources sessionResources) []string {
	var lines []string
	if resources.CPUQuotaPercent != nil {
		lines = append(lines, "CPUQuota="+strconv.FormatFloat(*resources.CPUQuotaPercent, 'f', -1, 64)+"%")
	}
	if resources.MemoryHighBytes.String() != "" {
		lines = append(lines, "MemoryHigh="+resources.MemoryHighBytes.String())
	}
	if resources.MemoryMaxBytes.String() != "" {
		lines = append(lines, "MemoryMax="+resources.MemoryMaxBytes.String())
	}
	if resources.PidsMax.String() != "" {
		lines = append(lines, "TasksMax="+resources.PidsMax.String())
	}
	return lines
}

func sandboxDirectives(sandbox sessionSandbox) ([]string, error) {
	if sandbox.Mode == "inherit" {
		return nil, nil
	}
	privileges := "yes"
	if sandbox.NoNewPrivileges != nil && !*sandbox.NoNewPrivileges {
		privileges = "no"
	}
	lines := []string{"PrivateTmp=yes", "ProtectHome=yes", "NoNewPrivileges=" + privileges}
	if sandbox.ReadOnlyRoot == nil || *sandbox.ReadOnlyRoot {
		lines = append(lines, "ProtectSystem=strict")
	}
	for _, value := range sandbox.WritablePaths {
		path, err := validateSandboxPath("writablePaths entry", value)
		if err != nil {
			return nil, err
		}
		lines = append(lines, "ReadWritePaths="+systemdAttachmentQuote(path))
	}
	for _, mount := range sandbox.Tmpfs {
		path, err := validateSandboxPath("tmpfs path", mount.Path)
		if err != nil {
			return nil, err
		}
		value := path
		if mount.SizeBytes.String() != "" {
			value += ":size=" + mount.SizeBytes.String()
		}
		lines = append(lines, "TemporaryFileSystem="+systemdAttachmentQuote(value))
	}
	for _, capability := range slices.Concat(sandbox.AddCapabilities, sandbox.DropCapabilities) {
		if !inputrule.Capability(capability) {
			return nil, errors.New("sandbox contains an invalid capability")
		}
	}
	for _, capability := range sandbox.AddCapabilities {
		if slices.Contains(sandbox.DropCapabilities, capability) {
			return nil, errors.New("sandbox capability may not be both added and dropped")
		}
	}
	if len(sandbox.AddCapabilities) != 0 {
		caps := strings.Join(sandbox.AddCapabilities, " ")
		lines = append(lines, "CapabilityBoundingSet="+caps, "AmbientCapabilities="+caps)
	} else if len(sandbox.DropCapabilities) != 0 {
		lines = append(lines, "CapabilityBoundingSet=~"+strings.Join(sandbox.DropCapabilities, " "))
	}
	return lines, nil
}

// containerStartLimit leaves time to download an image.
var containerStartLimit = fmt.Sprintf("TimeoutStartSec=%d", containerStartSeconds)

// restartDelay keeps a daemon that fails at once below the start limit, so that
// it recovers when a dependency such as the network returns.
const restartDelay = "RestartSec=10"

// workloadRestart leaves a failed job for its next schedule, unless the
// application asks for more.
func workloadRestart(service systemdService) ([]string, error) {
	restart := service.Runtime.Restart
	if restart == "" && service.Workload.Kind != "job" {
		restart = "on-failure"
	}
	if service.onDemand() || restart == "" || restart == "no" {
		return nil, nil
	}
	if restart == "always" && service.Workload.Kind == "job" {
		return nil, errors.New("job runtime may not use restart=always")
	}
	if restart != "always" && restart != "on-failure" {
		return nil, fmt.Errorf("unsupported service restart policy %q", restart)
	}
	return []string{"Restart=" + restart, restartDelay}, nil
}

func renderSystemdSections(unit, service []string) []byte {
	var out []string
	if len(unit) != 0 {
		out = append(out, "[Unit]")
		out = append(out, unit...)
	}
	if len(service) != 0 {
		if len(out) != 0 {
			out = append(out, "")
		}
		out = append(out, "[Service]")
		out = append(out, service...)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// Generate workload owners, their managed timers, activation sockets and Compose
// runtime units are protected services: they stop with the protected target when
// secrets are swapped and are skipped while locked. A trigger outside the target
// could otherwise start its workload, and the workload's dependencies, after a
// transaction's member stops completed. The target-wanted reconcile restores the
// expected ones after activation.
var protectedStackLines = []string{
	"PartOf=nas-protected-services.target",
	"ConditionPathExists=/run/nas-secrets/ready",
}

func renderProjectionTimer(id, owner string, index int, schedule systemdSchedule, managed bool) (string, []byte, error) {
	name := fmt.Sprintf("nas-v2-timer-%s-%d.timer", id, index)
	header := []string{"[Unit]", fmt.Sprintf("Description=Managed Services V2 schedule %d for %s", index, id)}
	if managed {
		header = append(header, protectedStackLines...)
	}
	lines := append(header, "", "[Timer]", "Unit="+owner)
	if schedule.Calendar != nil {
		calendar, err := systemdDescription(*schedule.Calendar, "calendar schedule")
		if err != nil {
			return "", nil, err
		}
		persistent := "true"
		if schedule.Persistent != nil && !*schedule.Persistent {
			persistent = "false"
		}
		lines = append(lines, "OnCalendar="+calendar, "Persistent="+persistent)
	} else {
		interval := schedule.IntervalSeconds.String()
		lines = append(lines, "OnActiveSec="+interval+"s", "OnUnitActiveSec="+interval+"s")
	}
	if delay := schedule.RandomizedDelaySeconds.String(); delay != "" && delay != "0" {
		lines = append(lines, "RandomizedDelaySec="+delay+"s")
	}
	lines = append(lines, "", "[Install]", "WantedBy=timers.target", "")
	return name, []byte(strings.Join(lines, "\n")), nil
}
