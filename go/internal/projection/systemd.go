package projection

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/readiness"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

type Options struct {
	Output, AppRoot, Runner, Systemctl, Virsh, Podman string
	// skipped holds applications that cannot run here. tolerated reports whether
	// an application may be skipped when its projection fails.
	Skipped   map[string]string
	Tolerated func(id string) bool
}

type Systemd struct {
	Files    map[string][]byte `json:"files"`
	Manifest unitplan.Manifest `json:"manifest"`
}

type systemdState struct {
	Services map[string]json.RawMessage
	Derived  struct {
		Runtime map[string]struct{ OwnerUnit string }
		Routes  []appmodel.Route
		// Readiness replaces the probes of an application whose container ports
		// have a publication.
		Readiness map[string]*readiness.Descriptor
	}
}

type systemdProjector struct {
	options                                      Options
	effective                                    systemdState
	files                                        map[string][]byte
	links, quadletLinks, readiness, fingerprints map[string]string
	owned, start, stop, protected                unitplan.Set
	// remembered holds the units whose last run the status reads after they ended.
	remembered  unitplan.Set
	members     map[string][]string
	vm          libvirt.State
	network     appmodel.Network
	quadlet     podman.QuadletInput
	attachments systemd.AttachmentInput
}

func (projector *systemdProjector) owner(id string) (string, error) {
	owner := projector.effective.Derived.Runtime[id].OwnerUnit
	if !inputrule.Unit(owner, ".service", ".target", ".socket") || !unitplan.Ownable(owner) {
		return "", fmt.Errorf("invalid owner unit for %q: %q", id, owner)
	}
	return owner, nil
}

func (projector *systemdProjector) store(path string, data []byte) error {
	if _, present := projector.files[path]; present {
		return fmt.Errorf("duplicate generated systemd path %s", path)
	}
	projector.files[path] = data
	return nil
}

func (projector *systemdProjector) link(target string, data []byte, quadlet bool) error {
	directory := "units"
	links := projector.links
	if quadlet {
		directory, links = "quadlet", projector.quadletLinks
	}
	path := filepath.Join(projector.options.Output, directory, target)
	if err := projector.store(path, data); err != nil {
		return err
	}
	links[target] = path
	return nil
}

func (projector *systemdProjector) descriptor(name string, value any) (string, error) {
	path := filepath.Join(projector.options.Output, "descriptors", name)
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "", err
	}
	return path, projector.store(path, append(data, '\n'))
}

func projectionFingerprint(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func (projector *systemdProjector) dependencies(service systemd.Service, entries ...string) ([]string, error) {
	requiredUnits, after := unitplan.Set{}, unitplan.Set{}
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		requiredUnits[entry], after[entry] = true, true
	}
	for _, dep := range service.Dependencies {
		owner, err := projector.owner(dep.Service)
		if err != nil {
			return nil, err
		}
		requiredUnits[owner] = true
		if service.Runtime.Type == "compose" {
			after[owner] = true
		}
		if dep.Condition == "ready" {
			if !routerule.ValidID(dep.Service) {
				return nil, errors.New("invalid dependency service identifier")
			}
			gate := appmodel.ReadinessUnit(dep.Service)
			requiredUnits[gate], after[gate] = true, true
		} else {
			after[owner] = true
		}
	}
	var result []string
	if service.OnDemand() {
		result = append(result, "StopWhenUnneeded=yes")
	}
	if len(requiredUnits) != 0 {
		result = append(result, "Requires="+strings.Join(requiredUnits.Sorted(), " "))
	}
	if len(after) != 0 {
		result = append(result, "After="+strings.Join(after.Sorted(), " "))
	}
	return result, nil
}

func (projector *systemdProjector) serviceAttachments(raw json.RawMessage) (requirements, lines []string, err error) {
	input := projector.attachments
	if err := json.Unmarshal(raw, &input.Service); err != nil {
		return nil, nil, err
	}
	if lines, err = input.Lines(); err != nil {
		return nil, nil, err
	}
	requirements, err = input.Requirements()
	return requirements, lines, err
}

func (projector *systemdProjector) vmUnit(id, owner, description string, dependencies []string) (string, error) {
	options := projector.options
	runner, err := unittext.Executable(options.Runner, "V2 VM lifecycle binary")
	if err != nil {
		return "", err
	}
	virsh, err := unittext.Executable(options.Virsh, fmt.Sprintf("VM service %q virsh binary", id))
	if err != nil {
		return "", err
	}
	vm, err := libvirt.Project(projector.vm, id, options.AppRoot)
	if err != nil {
		return "", err
	}
	xmlPath := filepath.Join(options.Output, "vm", id+".xml")
	if err := projector.store(xmlPath, vm.XML); err != nil {
		return "", err
	}
	descriptor, err := projector.descriptor(id+".vm.json", map[string]any{
		"virsh": virsh, "domain": vm.Domain, "xml": xmlPath, "shutdownTimeoutSeconds": 180,
	})
	if err != nil {
		return "", err
	}
	unit := slices.Concat([]string{description}, unittext.ProtectedLines, []string{"Requires=libvirtd.service", "After=libvirtd.service"}, dependencies)
	commands := []string{"Type=oneshot", "RemainAfterExit=yes",
		"ExecStart=" + unittext.QuoteExec(runner) + " vm-start --config " + unittext.QuoteExec(descriptor),
		"ExecStop=" + unittext.QuoteExec(runner) + " vm-stop --config " + unittext.QuoteExec(descriptor),
		"TimeoutStartSec=0", "TimeoutStopSec=240", "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes", "ProtectSystem=strict"}
	if err := projector.link(owner, unittext.Unit(unit, commands), false); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(vm.XML)), nil
}

func (projector *systemdProjector) composeFiles(id, owner string, service systemd.Service) error {
	model, err := appsource.ReadCompose(projector.options.AppRoot, id, service.Runtime.Source, service.Runtime.Images)
	if err != nil {
		return err
	}
	if service.Workload.Kind != "daemon" {
		return fmt.Errorf("Compose application %q must be a daemon", id)
	}
	project := podman.ComposeProject{ID: id, Owner: owner, Model: model, State: projector.quadlet, Network: projector.network}
	project.State.UnitLines, project.State.ServiceLines = unittext.ProtectedLines, unittext.ResourceLines(service.Resources)
	files, units, err := project.Files()
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := projector.link(name, files[name], true); err != nil {
			return err
		}
	}
	projector.members[owner] = slices.Sorted(slices.Values(units))
	for _, unit := range units {
		projector.owned[unit] = true
		switch {
		case !appmodel.Enabled(service.Enabled):
			projector.stop[unit] = true
		case appmodel.Enabled(service.Managed) && service.Workload.Activation == "persistent":
			projector.start[unit] = true
		}
	}
	name, err := unittext.Description(service.Name, "Compose service name")
	if err != nil {
		return err
	}
	dependencies, err := projector.dependencies(service, units...)
	if err != nil {
		return err
	}
	return projector.link(owner, unittext.Unit(slices.Concat([]string{"Description=" + name}, unittext.ProtectedLines, dependencies), nil), false)
}

// pythonBuild adds the image build of a Python application and returns the hash
// of its source, which restarts the application when it changes.
func (projector *systemdProjector) pythonBuild(id string, runtime systemd.Runtime) (string, error) {
	source, err := appsource.ReadPython(projector.options.AppRoot, id, runtime.Source)
	if err != nil {
		return "", err
	}
	content, err := source.Containerfile(runtime.Image, runtime.PythonRuntime)
	if err != nil {
		return "", err
	}
	path := filepath.Join(projector.options.Output, "descriptors", id+".Containerfile")
	if err := projector.store(path, []byte(content)); err != nil {
		return "", err
	}
	unit, err := podman.PythonBuildUnit(id, path, source.Path, unittext.ProtectedLines)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(source.Hash + content))
	return fmt.Sprintf("%x", hash), projector.link("nas-v2-"+id+".build", []byte(unit), true)
}

func (projector *systemdProjector) runtimeFiles(id, owner string, service systemd.Service, raw json.RawMessage) (map[string]any, error) {
	extra := map[string]any{}
	if service.Runtime.Type == "compose" {
		return extra, projector.composeFiles(id, owner, service)
	}
	dependencies, err := projector.dependencies(service)
	if err != nil {
		return nil, err
	}
	name, err := unittext.Description(service.Name, "service name")
	if err != nil {
		return nil, err
	}
	description := "Description=" + name
	header := slices.Concat([]string{description}, unittext.ProtectedLines, dependencies)
	switch service.Runtime.Type {
	case "systemd":
		requirements, attachments, err := projector.serviceAttachments(raw)
		if err != nil {
			return nil, err
		}
		dependencies = append(dependencies, requirements...)
		lines := slices.Concat(unittext.ResourceLines(service.Resources), attachments)
		if service.Sandbox.Mode == "strict" {
			sandbox, err := systemd.SandboxLines(service.Sandbox)
			if err != nil {
				return nil, err
			}
			lines = append(lines, sandbox...)
		}
		if len(dependencies) != 0 || len(lines) != 0 {
			return extra, projector.link(owner+".d/50-nas-v2.conf", unittext.Unit(dependencies, lines), false)
		}
		return extra, nil
	case "oci", "python", "quadlet":
		quadlet := projector.quadlet
		quadlet.UnitLines = header
		quadlet.ServiceLines = unittext.ResourceLines(service.Resources)
		if service.Workload.Kind == "job" {
			quadlet.ServiceLines = append([]string{"Type=oneshot"}, quadlet.ServiceLines...)
		} else if service.Runtime.Type == "oci" {
			quadlet.ServiceLines = append(quadlet.ServiceLines, appmodel.ContainerStartLimit)
		}
		if service.Runtime.Type == "python" {
			hash, err := projector.pythonBuild(id, service.Runtime)
			if err != nil {
				return nil, err
			}
			extra["runtimeSourceSha256"] = hash
		}
		if service.Runtime.Type != "quadlet" {
			restart, err := systemd.RestartLines(service)
			if err != nil {
				return nil, err
			}
			quadlet.ServiceLines = append(quadlet.ServiceLines, restart...)
		}
		content, err := podman.RenderQuadlet(quadlet, projector.network, projector.options.AppRoot, id)
		if err != nil {
			return nil, err
		}
		return extra, projector.link("nas-v2-"+id+".container", []byte(content), true)
	case "vm":
		hash, err := projector.vmUnit(id, owner, description, dependencies)
		extra["runtimeSourceSha256"], extra["runner"] = hash, projector.options.Runner
		return extra, err
	default:
		return nil, fmt.Errorf("runtime %q for service %q has no native adapter", service.Runtime.Type, id)
	}
}

func (projector *systemdProjector) readinessUnit(id, owner string, service systemd.Service) (string, error) {
	if service.Readiness == nil {
		return "", nil
	}
	options := projector.options
	timeout := service.Readiness.TimeoutSeconds
	if timeout == 0 {
		timeout = 60
	}
	if service.Workload.Kind == "daemon" && service.Workload.Activation == "persistent" && timeout > 150 {
		return "", fmt.Errorf("%s: persistent readiness timeoutSeconds must be at most 150 within the apply budget", id)
	}
	if timeout < 1 || timeout > 3600 {
		return "", errors.New("readiness timeout is outside its supported range")
	}
	probe := *service.Readiness
	if probe.Probes != nil {
		probes := make([]readiness.Probe, len(probe.Probes))
		copy(probes, probe.Probes)
		probe.Probes = probes
	}
	probe.TimeoutSeconds = timeout
	if probe.IntervalMilliseconds == 0 {
		probe.IntervalMilliseconds = 500
	}
	for i := range probe.Probes {
		if probe.Probes[i].Type == "systemd" && probe.Probes[i].Unit == "" {
			probe.Probes[i].Unit = owner
		}
	}
	runner, err := unittext.Executable(options.Runner, "V2 readiness binary")
	if err != nil {
		return "", err
	}
	control, err := unittext.Executable(options.Systemctl, "systemctl binary")
	if err != nil {
		return "", err
	}
	descriptor, err := projector.descriptor(id+".readiness.json", probe)
	if err != nil {
		return "", err
	}
	ready := appmodel.ReadinessUnit(id)
	unit := []string{"Description=Managed Services V2 readiness gate for " + id, "Requires=" + owner, "After=" + owner, "PartOf=" + owner}
	process := []string{"Type=oneshot", fmt.Sprintf("TimeoutStartSec=%d", timeout+10),
		"ExecStart=" + unittext.QuoteExec(runner) + " readiness --config " + unittext.QuoteExec(descriptor) + " --systemctl " + unittext.QuoteExec(control),
		"NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes", "ProtectSystem=strict"}
	if err := projector.link(ready, unittext.Unit(unit, process), false); err != nil {
		return "", err
	}
	projector.fingerprints[ready], err = projectionFingerprint(map[string]any{"probe": probe, "runner": runner, "systemctl": control})
	if appmodel.Enabled(service.Managed) {
		projector.owned[ready] = true
	}
	return ready, err
}

func (projector *systemdProjector) activationUnits(id, owner string, service systemd.Service, ready string) error {
	if !service.OnDemand() {
		return nil
	}
	request := systemd.ActivationInput{
		Owner: owner, Service: id, IdleSeconds: service.Workload.IdleSeconds, RouteIDs: service.Routes,
		HasReadiness: ready != "", DerivedRoutes: projector.effective.Derived.Routes,
	}
	units, err := systemd.ProjectActivation(request, projector.options.Systemctl)
	if err != nil {
		return err
	}
	for _, entry := range units {
		if err := projector.link(entry.SocketName, []byte(entry.Socket), false); err != nil {
			return err
		}
		if err := projector.link(entry.ProxyName, []byte(entry.Proxy), false); err != nil {
			return err
		}
		projector.owned[entry.SocketName], projector.owned[entry.ProxyName] = true, true
		if appmodel.Enabled(service.Enabled) {
			projector.start[entry.SocketName] = true
		} else {
			projector.stop[entry.SocketName], projector.stop[entry.ProxyName] = true, true
		}
	}
	return nil
}

func (projector *systemdProjector) addService(id string, raw json.RawMessage) error {
	if !routerule.ValidID(id) {
		return fmt.Errorf("invalid V2 systemd service identifier %q", id)
	}
	var service systemd.Service
	if err := json.Unmarshal(raw, &service); err != nil {
		return err
	}
	if published := projector.effective.Derived.Readiness[id]; published != nil {
		service.Readiness = published
	}
	owner, err := projector.owner(id)
	if err != nil {
		return err
	}
	extra, err := projector.runtimeFiles(id, owner, service, raw)
	if err != nil {
		return err
	}
	ready, err := projector.readinessUnit(id, owner, service)
	if err != nil {
		return err
	}
	if err := projector.activationUnits(id, owner, service, ready); err != nil {
		return err
	}
	managed, enabled := appmodel.Enabled(service.Managed), appmodel.Enabled(service.Enabled)
	if service.Workload.Kind == "job" {
		for index, schedule := range service.Workload.Schedules {
			name, content, err := systemd.Timer(id, owner, index, schedule, managed)
			if err != nil {
				return err
			}
			if err := projector.link(name, content, false); err != nil {
				return err
			}
			if managed {
				projector.owned[name] = true
				if enabled {
					projector.start[name] = true
				} else {
					projector.stop[name] = true
				}
			}
		}
	}
	if managed {
		projector.recordLifecycle(owner, ready, service, enabled)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for _, key := range []string{"runtime", "dependencies", "resources", "sandbox", "workload", "storage", "credentials", "network", "networkProfile"} {
		if field, present := fields[key]; present {
			extra[key] = field
		}
	}
	projector.fingerprints[owner], err = projectionFingerprint(extra)
	return err
}

func (projector *systemdProjector) recordLifecycle(owner, ready string, service systemd.Service, enabled bool) {
	projector.owned[owner] = true
	if ready != "" {
		projector.remembered[ready] = true
	}
	if service.Workload.Kind == "job" {
		projector.remembered[owner] = true
	}
	if !enabled {
		projector.stop[owner] = true
		if ready != "" {
			projector.stop[ready] = true
		}
		return
	}
	if service.Workload.Kind != "daemon" || service.Workload.Activation != "persistent" {
		return
	}
	projector.start[owner] = true
	if ready != "" {
		projector.start[ready], projector.readiness[ready] = true, owner
	}
	if service.Runtime.Type == "oci" || service.Runtime.Type == "python" || service.Runtime.Type == "quadlet" {
		projector.protected[owner] = true
		if ready != "" {
			projector.protected[ready] = true
		}
	}
}

func orderedProjectionLinks(links map[string]string) []unitplan.Link {
	out := make([]unitplan.Link, 0, len(links))
	for _, name := range slices.Sorted(maps.Keys(links)) {
		out = append(out, unitplan.Link{Target: name, Source: links[name]})
	}
	return out
}

// absent reports a disabled application whose units V2 generates itself. It gets
// no units, exactly like a removed one, so a broken source cannot stop the apply
// that turns it off.
func (projector *systemdProjector) absent(id string) bool {
	var service systemd.Service
	return json.Unmarshal(projector.effective.Services[id], &service) == nil &&
		!appmodel.Enabled(service.Enabled) && service.Runtime.Type != "systemd"
}

func (projector *systemdProjector) maps() []*map[string]string {
	return []*map[string]string{&projector.links, &projector.quadletLinks, &projector.readiness, &projector.fingerprints}
}

func (projector *systemdProjector) sets() []*unitplan.Set {
	return []*unitplan.Set{&projector.owned, &projector.start, &projector.stop, &projector.protected, &projector.remembered}
}

// snapshot returns a copy that shares no map with the projector.
func (projector systemdProjector) snapshot() systemdProjector {
	projector.files, projector.members = maps.Clone(projector.files), maps.Clone(projector.members)
	for _, field := range projector.maps() {
		*field = maps.Clone(*field)
	}
	for _, field := range projector.sets() {
		*field = maps.Clone(*field)
	}
	return projector
}

// dependents adds the applications that need one of skipped. Their units would
// name a unit that does not exist, and systemd would refuse all of them.
func (projector *systemdProjector) dependents(skipped map[string]string) (map[string]string, error) {
	all := maps.Clone(skipped)
	for _, id := range slices.Sorted(maps.Keys(projector.effective.Services)) {
		if skipped[id] != "" || projector.absent(id) {
			continue
		}
		for _, dependency := range projector.quadlet.Services[id].Dependencies {
			if skipped[dependency.Service] == "" {
				continue
			}
			if projector.options.Tolerated == nil || !projector.options.Tolerated(id) {
				return nil, fmt.Errorf("service %q needs %q, which cannot run: %s", id, dependency.Service, skipped[dependency.Service])
			}
			all[id] = "it needs " + dependency.Service + ", which is left out"
			break
		}
	}
	return all, nil
}

func ProjectSystemd(raw []byte, options Options) (Systemd, error) {
	var result Systemd
	projector := systemdProjector{
		options: options, files: map[string][]byte{}, links: map[string]string{}, quadletLinks: map[string]string{},
		readiness: map[string]string{}, fingerprints: map[string]string{},
		owned: unitplan.Set{}, start: unitplan.Set{}, stop: unitplan.Set{}, protected: unitplan.Set{}, remembered: unitplan.Set{},
		members: map[string][]string{},
	}
	skipped := map[string]string{}
	maps.Copy(skipped, options.Skipped)
	var budget struct {
		Services map[string]unitplan.BudgetService
	}
	for _, destination := range []any{
		&projector.effective, &projector.network, &projector.quadlet, &projector.vm, &projector.attachments, &budget,
	} {
		if err := json.Unmarshal(raw, destination); err != nil {
			return result, err
		}
	}
	if projector.effective.Services == nil {
		return result, errors.New("effective systemd state is missing services")
	}
	projector.network.LeaveOut(skipped)
	sessions, err := podman.ProjectSessions(projector.quadlet.State, projector.network, options.Systemctl, options.Podman)
	if err != nil {
		return result, err
	}
	for _, id := range slices.Sorted(maps.Keys(projector.effective.Services)) {
		if projector.quadlet.Services[id].Workload.Kind == "session" {
			continue
		}
		if projector.absent(id) || skipped[id] != "" {
			continue
		}
		before := projector.snapshot()
		err := projector.addService(id, projector.effective.Services[id])
		if err == nil {
			err = unitplan.CheckDefinitions(slices.Collect(maps.Keys(projector.links)), slices.Collect(maps.Keys(projector.quadletLinks)))
		}
		if err != nil {
			if options.Tolerated == nil || !options.Tolerated(id) {
				return result, fmt.Errorf("service %q: %w", id, err)
			}
			projector, skipped[id] = before, err.Error()
		}
	}
	if options.Skipped, err = projector.dependents(skipped); err != nil {
		return result, err
	}
	if len(options.Skipped) > len(skipped) {
		return ProjectSystemd(raw, options)
	}
	if len(projector.protected)+len(projector.remembered) != 0 {
		content := "[Unit]\n"
		if len(projector.protected) != 0 {
			content += "Wants=" + strings.Join(projector.protected.Sorted(), " ") + "\n"
		}
		// systemd forgets the result of a finished unit that no loaded unit names.
		// This names them and does nothing else, as a target is never reloaded.
		if len(projector.remembered) != 0 {
			content += "PropagatesReloadTo=" + strings.Join(projector.remembered.Sorted(), " ") + "\n"
		}
		if err := projector.link("nas-protected-services.target.d/50-nas-v2.conf", []byte(content), false); err != nil {
			return result, err
		}
	}
	timeout, err := unitplan.CalculateBudget(budget.Services, unitplan.PreviousBudget{})
	if err != nil {
		return result, err
	}
	seconds := int(timeout.CommandSeconds)
	ready := make([]string, 0, len(projector.readiness))
	ready = append(ready, slices.Sorted(maps.Keys(projector.readiness))...)
	manifest := unitplan.Manifest{
		Lifecycle: unitplan.Lifecycle{SchemaVersion: 1, ActivationTimeoutSeconds: &seconds,
			StartUnits: projector.start.Sorted(), StopUnits: projector.stop.Sorted(), OwnedUnits: projector.owned.Sorted(),
			ReadinessUnits: ready, ReadinessOwners: projector.readiness, Fingerprints: projector.fingerprints,
			Members: projector.members, Skipped: skipped},
		Links: orderedProjectionLinks(projector.links), QuadletLinks: orderedProjectionLinks(projector.quadletLinks),
	}
	result = Systemd{Files: projector.files, Manifest: manifest}
	if err := appendSessionProjection(&result, sessions, options.Output); err != nil {
		return result, err
	}
	return result, nil
}
