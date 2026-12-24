package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type sessionStorageResource struct {
	Path, PathTemplate, Scope string
}

type sessionCredentialResource struct {
	Path     string
	Required *bool
}

type sessionResources struct {
	CPUQuotaPercent *float64
	MemoryHighBytes json.Number
	MemoryMaxBytes  json.Number
	PidsMax         json.Number
	Accelerators    []struct {
		Mode, Device string
		Quantity     json.RawMessage
		Target       *string
	}
}

type sessionSandbox struct {
	Mode                              string
	ReadOnlyRoot, NoNewPrivileges     *bool
	WritablePaths                     []string
	AddCapabilities, DropCapabilities []string
	Tmpfs                             []struct {
		Path      string
		SizeBytes json.Number
	}
}

type sessionService struct {
	Workload struct {
		Kind      string
		Schedules []json.RawMessage
	}
	Runtime struct {
		Type, Image, Pull, Source string
		Command                   []string
		pythonRuntime
	}
	Dependencies []sessionDependency
	Readiness    json.RawMessage
	Resources    sessionResources
	Sandbox      sessionSandbox
	Storage      []struct{ Resource, MountPath, Access, Target string }
	Credentials  []struct{ Credential, Use, MountPath, Target string }
}

type sessionDependency struct{ Service, Condition string }

type sessionProjectionInput struct {
	StorageResources map[string]sessionStorageResource
	Credentials      map[string]sessionCredentialResource
	Services         map[string]sessionService
}

type projectedSession struct {
	ServiceID   string             `json:"serviceId"`
	Target      string             `json:"target"`
	Unit        string             `json:"unit,omitempty"`
	Descriptor  *sessionDescriptor `json:"descriptor,omitempty"`
	Fingerprint string             `json:"fingerprint,omitempty"`
}

type sessionFingerprintBinding struct {
	Name, Path, Template, Scope string
}

func sessionStorage(state sessionProjectionInput, service sessionService) ([]string, []sessionVolume, []sessionFingerprintBinding, bool, error) {
	var args []string
	var bindings []sessionFingerprintBinding
	volumes := []sessionVolume{}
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
			args = append(args, "--volume", resource.Path+":"+attachment.MountPath+":"+access)
			continue
		}
		volume := sessionVolume{
			Root: resource.Path, SourceTemplate: resource.PathTemplate, Target: attachment.MountPath,
			Access: access, Scope: resource.Scope,
		}
		if err := volume.validate(); err != nil {
			return nil, nil, nil, false, err
		}
		volumes = append(volumes, volume)
		requiresUser = requiresUser || resource.Scope == "user"
	}
	return args, volumes, bindings, requiresUser, nil
}

func sessionCredentials(state sessionProjectionInput, service sessionService) ([]string, []sessionFingerprintBinding, error) {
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
			args = append(args, "--volume", credential.Path+":"+attachment.MountPath+":ro")
		default:
			return nil, nil, errors.New("direct-OCI session native-reference credentials require Podman secret reconciliation")
		}
	}
	return args, bindings, nil
}

func sessionResourceArgs(resources sessionResources) ([]string, error) {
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

// capabilities returns the Linux capabilities of the classes in
// addCapabilities. A class that the compiler would refuse is refused here too.
func (sandbox sessionSandbox) capabilities(container, isolated bool) ([]string, error) {
	var names []string
	for _, class := range sandbox.AddCapabilities {
		granted, ok := workloadrule.Grants(class, container, isolated)
		if !ok {
			return nil, fmt.Errorf("sandbox capability class %q is not available to this application", class)
		}
		names = append(names, granted...)
	}
	return names, nil
}

func sessionSandboxArgs(sandbox sessionSandbox, isolated bool) ([]string, error) {
	if sandbox.Mode == "inherit" {
		return nil, nil
	}
	if len(sandbox.WritablePaths) != 0 {
		return nil, errors.New("direct-OCI session sandbox.writablePaths requires explicit storage/tmpfs projection")
	}
	var args []string
	if sandbox.ReadOnlyRoot != nil && *sandbox.ReadOnlyRoot {
		args = append(args, "--read-only")
	}
	if sandbox.NoNewPrivileges != nil && *sandbox.NoNewPrivileges {
		args = append(args, "--security-opt", "no-new-privileges")
	}
	added, err := sandbox.capabilities(true, isolated)
	if err != nil {
		return nil, err
	}
	for _, capability := range added {
		args = append(args, "--cap-add", capability)
	}
	for _, capability := range sandbox.DropCapabilities {
		args = append(args, "--cap-drop", capability)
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
		args = append(args, "--tmpfs", value)
	}
	return args, nil
}

func sessionDependencyUnits(state sessionProjectionInput, network networkEffective, id, target, networkUnit string) ([]string, []string, error) {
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
		if !serviceOrTarget(owner) {
			return nil, nil, fmt.Errorf("invalid dependency owner for %q", dependency.Service)
		}
		requiredUnits[owner] = true
		if dependency.Condition == "ready" {
			if !routerule.ValidID(dependency.Service) {
				return nil, nil, fmt.Errorf("invalid readiness dependency for %q", id)
			}
			ready := readinessUnitName(dependency.Service)
			requiredUnits[ready], after[ready] = true, true
		} else {
			after[owner] = true
		}
	}
	return slices.Sorted(maps.Keys(requiredUnits)), slices.Sorted(maps.Keys(after)), nil
}

func projectSession(state sessionProjectionInput, network networkEffective, projection *projectedSession, systemctl, podman string) error {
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

	policy, err := network.policy(networkService)
	if err != nil {
		return err
	}
	vrf, err := networkVRF(policy)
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
	sandbox, err := sessionSandboxArgs(service.Sandbox, policy.mode() == "isolated")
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
	description := &sessionDescriptor{
		SchemaVersion: 3, ServiceID: id, Podman: podman, Systemctl: systemctl,
		SystemdRun: filepath.Join(filepath.Dir(systemctl), "systemd-run"), TargetUnit: projection.Target,
		Image: service.Runtime.Image, RequiresUser: &requiresUser, Requires: requiredUnits, After: after,
		Command: slices.Clone(service.Runtime.Command), VolumeTemplates: volumes,
		RunArgs: slices.Concat([]string{"--pull=" + pull, "--network=" + networkName}, storage, credentials, resources, sandbox),
	}
	if description.Command == nil {
		description.Command = []string{}
	}
	fingerprint, err := json.Marshal(struct {
		Description          *sessionDescriptor
		Storage, Credentials []sessionFingerprintBinding
		Dependencies         []sessionDependency
		NetworkProfile       string
		Network              networkPolicy
	}{description, storageBindings, credentialBindings, service.Dependencies, networkService.NetworkProfile, policy})
	if err != nil {
		return err
	}
	projection.Descriptor = description
	projection.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(fingerprint))
	projection.Unit = fmt.Sprintf("[Unit]\nDescription=Managed Services V2 session group for %s\nStopWhenUnneeded=yes\n", id)
	return nil
}

func projectSessions(state sessionProjectionInput, network networkEffective, systemctl, podman string) ([]projectedSession, error) {
	out := []projectedSession{}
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
		if !networkEnabled(policy.Managed) {
			continue
		}
		if !routerule.ValidID(id) {
			return nil, fmt.Errorf("invalid V2 session service ID %q", id)
		}
		projection := projectedSession{ServiceID: id, Target: "nas-v2-session-" + id + ".target"}
		if networkEnabled(policy.Enabled) {
			if err := projectSession(state, network, &projection, systemctl, podman); err != nil {
				return nil, err
			}
		}
		out = append(out, projection)
	}
	return out, nil
}

func runSessionProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("session-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	podmanBinary := flags.String("podman", "", "pinned Podman executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("effective session state exceeds its size limit")
	}
	var state sessionProjectionInput
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	var network networkEffective
	if err == nil {
		err = json.Unmarshal(raw, &network)
	}
	if err == nil {
		var entries []projectedSession
		entries, err = projectSessions(state, network, *systemctl, *podmanBinary)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(entries)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
