package podman

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

type ProjectedSession struct {
	ServiceID   string             `json:"serviceId"`
	Target      string             `json:"target"`
	Unit        string             `json:"unit,omitempty"`
	Descriptor  *SessionDescriptor `json:"descriptor,omitempty"`
	Fingerprint string             `json:"fingerprint,omitempty"`
}

type sessionFingerprintBinding struct {
	Name, Path, Template, Scope string
}

func sessionStorage(state appmodel.State, service appmodel.Service) ([]string, []SessionVolume, []sessionFingerprintBinding, bool, error) {
	var args []string
	var bindings []sessionFingerprintBinding
	volumes := []SessionVolume{}
	requiresUser := false
	for _, attachment := range service.Storage {
		resource, ok := state.StorageResources[attachment.Resource]
		if !ok || resource.Path == "" {
			return nil, nil, nil, false, fmt.Errorf("session storage resource %q is missing", attachment.Resource)
		}
		if _, err := cleanSessionPath(resource.Path); err != nil {
			return nil, nil, nil, false, err
		}
		if _, err := cleanSessionPath(attachment.MountPath); err != nil {
			return nil, nil, nil, false, err
		}
		access := "ro"
		if attachment.Access == "write" {
			access = "rw"
		}
		bindings = append(bindings, sessionFingerprintBinding{attachment.Resource, resource.Path, resource.PathTemplate, resource.Scope})
		if resource.Scope == "" || resource.Scope == "system" {
			args = append(args, "--volume", resource.Path+":"+attachment.MountPath+":"+idmapped(access, service.Sandbox))
			continue
		}
		volume := SessionVolume{
			Root: resource.Path, SourceTemplate: resource.PathTemplate, Target: attachment.MountPath,
			Access: idmapped(access, service.Sandbox), Scope: resource.Scope,
		}
		if err := volume.validate(); err != nil {
			return nil, nil, nil, false, err
		}
		volumes = append(volumes, volume)
		requiresUser = requiresUser || resource.Scope == "user"
	}
	return args, volumes, bindings, requiresUser, nil
}

func sessionCredentials(state appmodel.State, service appmodel.Service) ([]string, []sessionFingerprintBinding, error) {
	var args []string
	var bindings []sessionFingerprintBinding
	for _, attachment := range service.Credentials {
		credential, ok := state.Credentials[attachment.Credential]
		if !ok || credential.Path == "" {
			return nil, nil, fmt.Errorf("session credential %q is missing", attachment.Credential)
		}
		if credential.Required != nil && !*credential.Required {
			return nil, nil, errors.New("optional direct-OCI session credentials are not representable yet")
		}
		if _, err := cleanSessionPath(credential.Path); err != nil {
			return nil, nil, err
		}
		bindings = append(bindings, sessionFingerprintBinding{Name: attachment.Credential, Path: credential.Path})
		switch attachment.Use {
		case "environment-file":
			args = append(args, "--env-file", credential.Path)
		case "file":
			if attachment.MountPath == "" {
				return nil, nil, errors.New("session file credential requires mountPath")
			}
			if _, err := cleanSessionPath(attachment.MountPath); err != nil {
				return nil, nil, err
			}
			args = append(args, "--volume", credential.Path+":"+attachment.MountPath+":"+idmapped("ro", service.Sandbox))
		default:
			return nil, nil, errors.New("direct-OCI session native-reference credentials require Podman secret reconciliation")
		}
	}
	return args, bindings, nil
}

func sessionResourceArgs(resources appmodel.Resources) ([]string, error) {
	var args []string
	if resources.CPUQuotaPercent != nil {
		args = append(args, "--cpus", strconv.FormatFloat(*resources.CPUQuotaPercent/100, 'g', 12, 64))
	}
	for _, resourceFlag := range []struct {
		flag, suffix string
		value        json.Number
	}{
		{"--memory-reservation", "b", resources.MemoryHighBytes},
		{"--memory", "b", resources.MemoryMaxBytes},
		{"--pids-limit", "", resources.PidsMax},
	} {
		if resourceFlag.value.String() != "" {
			args = append(args, resourceFlag.flag, resourceFlag.value.String()+resourceFlag.suffix)
		}
	}
	for _, accelerator := range resources.Accelerators {
		if accelerator.Mode != "shared" || (len(accelerator.Quantity) != 0 && string(accelerator.Quantity) != "1") {
			return nil, errors.New("resolved direct-OCI session accelerators must be one shared device selector")
		}
		if appspec.IsCDISelector(accelerator.Device) {
			if accelerator.Target != nil {
				return nil, errors.New("CDI accelerator selectors may not declare a device-path target")
			}
			args = append(args, "--device", accelerator.Device)
			continue
		}
		if !strings.HasPrefix(accelerator.Device, "/dev/") {
			return nil, errors.New("direct-OCI session accelerator was not resolved to a host device node")
		}
		if _, err := cleanSessionPath(accelerator.Device); err != nil {
			return nil, err
		}
		destination := accelerator.Device
		if accelerator.Target != nil {
			if _, err := cleanSessionPath(*accelerator.Target); err != nil {
				return nil, err
			}
			destination = *accelerator.Target
		}
		args = append(args, "--device", accelerator.Device+":"+destination+":rw")
	}
	return args, nil
}

func sessionSandboxArgs(id string, sandbox appmodel.Sandbox, isolated bool) ([]string, error) {
	args := []string{"--cap-drop", "all"}
	if sandbox.OwnUsers() {
		args = append(args, "--uidmap", hostIDMap(id), "--gidmap", hostIDMap(id))
	}
	added, err := sandbox.Capabilities(true, isolated)
	if err != nil {
		return nil, err
	}
	for _, capability := range added {
		args = append(args, "--cap-add", capability)
	}
	if sandbox.Mode == "inherit" {
		return args, nil
	}
	if len(sandbox.WritablePaths) != 0 {
		return nil, errors.New("direct-OCI session sandbox.writablePaths requires explicit storage/tmpfs projection")
	}
	if appmodel.Enabled(sandbox.ReadOnlyRoot) {
		args = append(args, "--read-only")
	}
	if appmodel.Enabled(sandbox.NoNewPrivileges) {
		args = append(args, "--security-opt", "no-new-privileges")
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
		args = append(args, "--tmpfs", value)
	}
	return args, nil
}

func sessionDependencyUnits(state appmodel.State, network appmodel.Network, id, target, networkUnit string) ([]string, []string, error) {
	requiredUnits := map[string]bool{target: true}
	after := map[string]bool{target: true}
	if networkUnit != "" {
		requiredUnits[networkUnit], after[networkUnit] = true, true
	}
	for _, dependency := range state.Services[id].Dependencies {
		if state.Services[dependency.Service].Workload.Kind == "session" {
			return nil, nil, fmt.Errorf("session service %q may not depend on another session template %q", id, dependency.Service)
		}
		owner := network.Derived.Runtime[dependency.Service].OwnerUnit
		if !appmodel.ServiceOrTarget(owner) {
			return nil, nil, fmt.Errorf("invalid dependency owner for %q", dependency.Service)
		}
		requiredUnits[owner] = true
		if dependency.Condition == "ready" {
			if !routerule.ValidID(dependency.Service) {
				return nil, nil, fmt.Errorf("invalid readiness dependency for %q", id)
			}
			ready := appmodel.ReadinessUnit(dependency.Service)
			requiredUnits[ready], after[ready] = true, true
		} else {
			after[owner] = true
		}
	}
	return slices.Sorted(maps.Keys(requiredUnits)), slices.Sorted(maps.Keys(after)), nil
}

func projectSession(state appmodel.State, network appmodel.Network, projection *ProjectedSession, systemctl, podman string) error {
	id := projection.ServiceID
	service := state.Services[id]
	networkService := network.Services[id]
	if service.Runtime.Type != "oci" {
		return fmt.Errorf("session service %q currently requires direct OCI runtime; %q has no transient adapter", id, service.Runtime.Type)
	}
	if len(networkService.Routes) != 0 || len(networkService.Listeners) != 0 {
		return fmt.Errorf("session service %q cannot expose fixed routes/listeners because instances need per-instance endpoints", id)
	}
	if service.Readiness != nil {
		return fmt.Errorf("session service %q cannot use a service-global readiness probe", id)
	}
	if len(service.Workload.Schedules) != 0 {
		return fmt.Errorf("session service %q may not declare schedules", id)
	}
	for _, binary := range []string{podman, systemctl} {
		if !inputrule.Binary(binary) {
			return errors.New("session Podman and systemctl binaries must be absolute safe paths")
		}
	}
	if !inputrule.Image(service.Runtime.Image) {
		return errors.New("session container image is invalid")
	}

	policy, err := network.Policy(networkService)
	if err != nil {
		return err
	}
	vrf, err := appmodel.VRF(policy)
	if err != nil {
		return err
	}
	reference, err := podmanNetworkRef(id, networkService, policy, vrf, true)
	if err != nil {
		return err
	}
	networkName, networkUnit := reference, ""
	if strings.HasSuffix(reference, ".network") {
		networkName = "nas-v2-session-" + id
		networkUnit = strings.TrimSuffix(reference, ".network") + "-network.service"
	}

	storage, volumes, storageBindings, requiresUser, err := sessionStorage(state, service)
	if err != nil {
		return err
	}
	credentials, credentialBindings, err := sessionCredentials(state, service)
	if err != nil {
		return err
	}
	resources, err := sessionResourceArgs(service.Resources)
	if err != nil {
		return err
	}
	sandbox, err := sessionSandboxArgs(id, service.Sandbox, policy.EffectiveMode() == "isolated")
	if err != nil {
		return err
	}
	requiredUnits, after, err := sessionDependencyUnits(state, network, id, projection.Target, networkUnit)
	if err != nil {
		return err
	}
	pull := cmp.Or(service.Runtime.Pull, "missing")
	if pull != "missing" && pull != "always" && pull != "never" {
		return errors.New("session container pull policy is invalid")
	}
	description := &SessionDescriptor{
		SchemaVersion: 3, ServiceID: id, Podman: podman, Systemctl: systemctl,
		SystemdRun: filepath.Join(filepath.Dir(systemctl), "systemd-run"), TargetUnit: projection.Target,
		Image: service.Runtime.Image, RequiresUser: &requiresUser, Requires: requiredUnits, After: after,
		Command: slices.Clone(service.Runtime.Command), VolumeTemplates: volumes,
		RunArgs: slices.Concat([]string{"--pull=" + pull, "--network=" + networkName}, storage, credentials, resources, sandbox),
	}
	for _, credential := range credentialBindings {
		if description.Credentials == nil {
			description.Credentials = map[string]string{}
		}
		description.Credentials[credential.Name] = credential.Path
	}
	if description.Command == nil {
		description.Command = []string{}
	}
	fingerprint, err := json.Marshal(struct {
		Description          *SessionDescriptor
		Storage, Credentials []sessionFingerprintBinding
		Dependencies         []appmodel.Dependency
		NetworkProfile       string
		Network              appmodel.NetworkPolicy
	}{description, storageBindings, credentialBindings, service.Dependencies, networkService.NetworkProfile, policy})
	if err != nil {
		return err
	}
	projection.Descriptor = description
	projection.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(fingerprint))
	projection.Unit = fmt.Sprintf("[Unit]\nDescription=Managed Services V2 session group for %s\nStopWhenUnneeded=yes\n", id)
	return nil
}

func ProjectSessions(state appmodel.State, network appmodel.Network, systemctl, podman string) ([]ProjectedSession, error) {
	out := []ProjectedSession{}
	var serviceIDs []string
	for id := range state.Services {
		serviceIDs = append(serviceIDs, id)
	}
	slices.Sort(serviceIDs)
	for _, id := range serviceIDs {
		service := state.Services[id]
		if service.Workload.Kind != "session" {
			for _, dependency := range service.Dependencies {
				if state.Services[dependency.Service].Workload.Kind == "session" {
					return nil, fmt.Errorf("non-session service %q may not depend on session template %q", id, dependency.Service)
				}
			}
			continue
		}
		policy := network.Services[id]
		if !appmodel.Enabled(policy.Managed) {
			continue
		}
		if !routerule.ValidID(id) {
			return nil, fmt.Errorf("invalid V2 session service ID %q", id)
		}
		projection := ProjectedSession{ServiceID: id, Target: "nas-v2-session-" + id + ".target"}
		if appmodel.Enabled(policy.Enabled) {
			if err := projectSession(state, network, &projection, systemctl, podman); err != nil {
				return nil, err
			}
		}
		out = append(out, projection)
	}
	return out, nil
}
