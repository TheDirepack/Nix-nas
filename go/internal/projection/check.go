package projection

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
)

// CheckSources applies the admission of every enabled service to its source, so
// that an update can refuse before it activates.
func CheckSources(effective map[string]any, appRoot string) error {
	faults, err := sourceFaults(effective, appRoot)
	if err != nil {
		return err
	}
	ordered := make([]error, 0, len(faults))
	for _, id := range slices.Sorted(maps.Keys(faults)) {
		ordered = append(ordered, faults[id])
	}
	return errors.Join(ordered...)
}

// CheckUnits generates the units of every application and discards them. An
// edit that no apply can carry out is then refused before it is saved. An
// application whose source is absent is skipped: the source may follow later.
func CheckUnits(effective map[string]any, appRoot string) error {
	faults, err := sourceFaults(effective, appRoot)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		return err
	}
	const tools = "/run/current-system/sw/bin/"
	_, err = ProjectSystemd(raw, Options{
		Output: "/run/nas-control/systemd", AppRoot: appRoot,
		Runner: tools + "nas-v2", Systemctl: tools + "systemctl", Virsh: tools + "virsh", Podman: tools + "podman",
		Tolerated: func(id string) bool { return faults[id] != nil },
	})
	return err
}

func sourceFaults(effective map[string]any, appRoot string) (map[string]error, error) {
	raw, err := json.Marshal(effective)
	if err != nil {
		return nil, err
	}
	var state struct {
		Services map[string]struct {
			Enabled bool
			Runtime struct {
				Type, Source, Image string
				Images              map[string]string
				appmodel.PythonRuntime
			}
			Sandbox appmodel.Sandbox
		}
	}
	var machines libvirt.State
	if err := errors.Join(json.Unmarshal(raw, &state), json.Unmarshal(raw, &machines)); err != nil {
		return nil, err
	}
	faults := map[string]error{}
	for _, id := range slices.Sorted(maps.Keys(state.Services)) {
		service := state.Services[id]
		if !service.Enabled {
			continue
		}
		var err error
		switch service.Runtime.Type {
		case "quadlet":
			var text string
			if text, err = appsource.ReadQuadlet(appRoot, id, service.Runtime.Source); err == nil {
				err = appsource.CheckQuadlet(text, service.Sandbox.Mode == "strict")
			}
		case "python":
			var source appsource.Python
			if source, err = appsource.ReadPython(appRoot, id, service.Runtime.Source); err == nil {
				_, err = source.Containerfile(service.Runtime.Image, service.Runtime.PythonRuntime)
			}
		case "compose":
			_, err = appsource.ReadCompose(appRoot, id, service.Runtime.Source, service.Runtime.Images)
		case "vm":
			_, err = libvirt.Project(machines, id, appRoot)
		}
		if err != nil {
			faults[id] = fmt.Errorf("service %q: %w", id, err)
		}
	}
	return faults, nil
}
