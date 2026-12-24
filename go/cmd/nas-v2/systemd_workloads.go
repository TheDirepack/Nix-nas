package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/readiness"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

type systemdSchedule struct {
	Calendar               *string
	IntervalSeconds        json.Number
	RandomizedDelaySeconds json.Number
	Persistent             *bool
}

type systemdRuntime struct {
	Type, Unit, Image, Source string
	appmodel.PythonRuntime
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
	Dependencies []appmodel.Dependency
	Readiness    *readiness.Descriptor
	Routes       map[string]json.RawMessage
	Resources    appmodel.Resources
	Sandbox      appmodel.Sandbox
}

func (service systemdService) onDemand() bool {
	return appmodel.Enabled(service.Managed) && service.Workload.Kind == "daemon" && service.Workload.Activation == "on-demand"
}

func sandboxDirectives(sandbox appmodel.Sandbox) ([]string, error) {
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
		path, err := unittext.SandboxPath("writablePaths entry", value)
		if err != nil {
			return nil, err
		}
		lines = append(lines, "ReadWritePaths="+unittext.Quote(path))
	}
	for _, mount := range sandbox.Tmpfs {
		path, err := unittext.SandboxPath("tmpfs path", mount.Path)
		if err != nil {
			return nil, err
		}
		value := path
		if mount.SizeBytes.String() != "" {
			value += ":size=" + mount.SizeBytes.String()
		}
		lines = append(lines, "TemporaryFileSystem="+unittext.Quote(value))
	}
	added, err := sandbox.Capabilities(false, false)
	if err != nil {
		return nil, err
	}
	for _, capability := range sandbox.DropCapabilities {
		if !inputrule.Capability(capability) {
			return nil, errors.New("sandbox contains an invalid capability")
		}
	}
	for _, capability := range added {
		if slices.Contains(sandbox.DropCapabilities, capability) {
			return nil, errors.New("sandbox capability may not be both added and dropped")
		}
	}
	if len(added) != 0 {
		caps := strings.Join(added, " ")
		lines = append(lines, "CapabilityBoundingSet="+caps, "AmbientCapabilities="+caps)
	} else if len(sandbox.DropCapabilities) != 0 {
		lines = append(lines, "CapabilityBoundingSet=~"+strings.Join(sandbox.DropCapabilities, " "))
	}
	return lines, nil
}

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
	return []string{"Restart=" + restart, appmodel.RestartDelay}, nil
}

func renderProjectionTimer(id, owner string, index int, schedule systemdSchedule, managed bool) (string, []byte, error) {
	name := fmt.Sprintf("nas-v2-timer-%s-%d.timer", id, index)
	header := []string{"[Unit]", fmt.Sprintf("Description=Managed Services V2 schedule %d for %s", index, id)}
	if managed {
		header = append(header, unittext.ProtectedLines...)
	}
	lines := append(header, "", "[Timer]", "Unit="+owner)
	if schedule.Calendar != nil {
		calendar, err := unittext.Description(*schedule.Calendar, "calendar schedule")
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
