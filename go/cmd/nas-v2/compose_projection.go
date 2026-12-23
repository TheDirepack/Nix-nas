package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

// composeProject translates one Compose application to Quadlet files. Each
// container gets the same V2 policy lines as an OCI service.
type composeProject struct {
	id, owner string
	model     composeModel
	state     quadletProjectionInput
	network   networkEffective
}

func (project composeProject) unit(name string) string { return "nas-v2-" + project.id + "-" + name }

// files returns the Quadlet files and the service units of the containers.
func (project composeProject) files() (map[string][]byte, []string, error) {
	if err := project.checkTargets(); err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	var units []string
	for name, volume := range project.model.Volumes {
		lines := []string{"[Unit]", "Description=Volume " + name + " of Managed Services V2 application " + project.id, "", "[Volume]"}
		if volume != nil {
			labels, err := quadletPairs("Label", volume.Labels)
			if err != nil {
				return nil, nil, err
			}
			lines = append(lines, labels...)
		}
		files[project.unit(name)+".volume"] = []byte(strings.Join(lines, "\n") + "\n")
	}
	for _, name := range project.model.names() {
		content, err := project.container(name)
		if err != nil {
			return nil, nil, fmt.Errorf("Compose service %q of %q: %w", name, project.id, err)
		}
		files[project.unit(name)+".container"] = []byte(content)
		units = append(units, project.unit(name)+".service")
	}
	return files, units, nil
}

// checkTargets refuses a V2 setting that does not name one of the containers,
// and a host port that two containers would publish.
func (project composeProject) checkTargets() error {
	check := func(kind, target string) error {
		if _, found := project.model.Services[target]; !found {
			return fmt.Errorf("%s of Compose application %q names container %q, which its source does not define", kind, project.id, target)
		}
		return nil
	}
	service := project.state.Services[project.id]
	for _, attachment := range service.Storage {
		if err := check("storage", attachment.Target); err != nil {
			return err
		}
	}
	for _, attachment := range service.Credentials {
		if err := check("credential", attachment.Target); err != nil {
			return err
		}
	}
	for _, accelerator := range service.Resources.Accelerators {
		target := ""
		if accelerator.Target != nil {
			target = *accelerator.Target
		}
		if err := check("accelerator", target); err != nil {
			return err
		}
	}
	network := project.network.Services[project.id]
	routed := map[int]string{}
	for _, id := range network.routeIDs() {
		route := network.Routes[id]
		if err := check("route "+id, route.RuntimeTarget); err != nil {
			return err
		}
		if other := cmp.Or(routed[route.Target.Port], route.RuntimeTarget); other != route.RuntimeTarget {
			return fmt.Errorf("containers %q and %q of Compose application %q publish port %d", other, route.RuntimeTarget, project.id, route.Target.Port)
		}
		routed[route.Target.Port] = route.RuntimeTarget
	}
	for _, id := range network.listenerIDs() {
		listener := network.Listeners[id]
		if err := check("listener "+id, listener.RuntimeTarget); err != nil {
			return err
		}
		first, last := listener.Exposure.Start, listener.Exposure.End
		if listener.Exposure.Port != nil {
			first, last = listener.Exposure.Port, listener.Exposure.Port
		}
		for port, target := range routed {
			if listener.Protocol == "tcp" && first != nil && last != nil && *first <= port && port <= *last && target != listener.RuntimeTarget {
				return fmt.Errorf("containers %q and %q of Compose application %q publish port %d", target, listener.RuntimeTarget, project.id, port)
			}
		}
	}
	return nil
}

// policy returns the V2 lines of one container: those of an OCI service that
// has only the attachments, routes and listeners for this container.
func (project composeProject) policy(name string) ([]string, error) {
	service := project.state.Services[project.id]
	all := service
	service.Storage, service.Credentials, service.Resources.Accelerators = nil, nil, nil
	for _, attachment := range all.Storage {
		if attachment.Target == name {
			service.Storage = append(service.Storage, attachment)
		}
	}
	for _, attachment := range all.Credentials {
		if attachment.Target == name {
			service.Credentials = append(service.Credentials, attachment)
		}
	}
	for _, accelerator := range all.Resources.Accelerators {
		if *accelerator.Target == name {
			accelerator.Target = nil
			service.Resources.Accelerators = append(service.Resources.Accelerators, accelerator)
		}
	}
	exposed := project.network.Services[project.id]
	exposed.Routes, exposed.Listeners = maps.Clone(exposed.Routes), maps.Clone(exposed.Listeners)
	for id, route := range exposed.Routes {
		if route.RuntimeTarget != name {
			delete(exposed.Routes, id)
		}
	}
	for id, listener := range exposed.Listeners {
		if listener.RuntimeTarget != name {
			delete(exposed.Listeners, id)
		}
	}
	network := project.network
	network.Services = map[string]networkService{project.id: exposed}
	lines, err := quadletPolicyLines(project.state, network, project.id, service)
	if err != nil {
		return nil, err
	}
	policy, err := network.policy(exposed)
	if err == nil && policy.mode() == "isolated" {
		// The containers of one application find each other by name.
		lines = append(lines, "NetworkAlias="+name)
	}
	return lines, err
}

func (project composeProject) container(name string) (string, error) {
	source := project.model.Services[name]
	if project.state.Services[project.id].Sandbox.Mode == "strict" &&
		(source.ReadOnly || len(source.CapDrop) != 0 || len(source.SecurityOpt) != 0 || len(source.Tmpfs) != 0) {
		return "", errors.New("the source sets read_only, cap_drop, security_opt or tmpfs, which the strict sandbox sets itself")
	}
	unit := slices.Concat([]string{"Description=Container " + name + " of Managed Services V2 application " + project.id,
		"PartOf=" + project.owner}, project.state.UnitLines)
	for _, target := range slices.Sorted(maps.Keys(source.DependsOn)) {
		unit = append(unit, "Requires="+project.unit(target)+".service", "After="+project.unit(target)+".service")
	}
	lines, err := project.settings(name, source)
	if err != nil {
		return "", err
	}
	policy, err := project.policy(name)
	if err != nil {
		return "", err
	}
	stop, service, err := project.lifecycle(name, source)
	if err != nil {
		return "", err
	}
	return renderQuadletSections(unit, slices.Concat(lines, stop, policy), service), nil
}

func (project composeProject) awaited(name, condition string) bool {
	for _, container := range project.model.Services {
		if container.DependsOn[name] == condition {
			return true
		}
	}
	return false
}

// lifecycle returns the [Container] and [Service] lines for start and stop.
func (project composeProject) lifecycle(name string, source composeContainer) (container, service []string, err error) {
	service = slices.Clone(project.state.ServiceLines)
	restart := source.Restart
	if project.awaited(name, "service_completed_successfully") {
		service = append(service, "Type=oneshot", "RemainAfterExit=yes")
		restart = cmp.Or(restart, "no")
	}
	service = append(service, containerStartLimit)
	switch restart {
	case "no", "false": // YAML 1.1 reads no as a boolean
	case "always", "unless-stopped":
		service = append(service, "Restart=always", restartDelay)
	case "", "on-failure":
		service = append(service, "Restart=on-failure", restartDelay)
	default:
		return nil, nil, fmt.Errorf("restart policy %q is not supported", source.Restart)
	}
	if source.StopGracePeriod != "" {
		period, err := time.ParseDuration(source.StopGracePeriod)
		if err != nil || period < 0 {
			return nil, nil, fmt.Errorf("stop_grace_period %q is not a duration", source.StopGracePeriod)
		}
		seconds := int(period.Round(time.Second).Seconds())
		container = append(container, fmt.Sprintf("StopTimeout=%d", seconds))
		// systemd must not kill Podman while the container may still stop.
		service = append(service, fmt.Sprintf("TimeoutStopSec=%d", seconds+30))
	}
	return container, service, nil
}

// settings translates the fields of the source.
func (project composeProject) settings(name string, source composeContainer) ([]string, error) {
	pull := map[string]string{"": "missing", "missing": "missing", "if_not_present": "missing", "always": "always", "never": "never"}[source.PullPolicy]
	if pull == "" {
		return nil, fmt.Errorf("pull policy %q is not supported", source.PullPolicy)
	}
	lines := []string{"Image=" + systemdAttachmentQuote(source.Image), "Pull=" + pull}
	if source.Entrypoint != nil {
		entrypoint, err := quadletJSON("Entrypoint", source.Entrypoint)
		if err != nil {
			return nil, err
		}
		lines = append(lines, entrypoint)
	}
	if len(source.Command) != 0 {
		command, err := quadletCommand(source.Command)
		if err != nil {
			return nil, err
		}
		lines = append(lines, command)
	}
	for _, pairs := range []struct {
		key    string
		values composePairs
	}{{"Environment", source.Environment}, {"Label", source.Labels}} {
		values, err := quadletPairs(pairs.key, pairs.values)
		if err != nil {
			return nil, err
		}
		lines = append(lines, values...)
	}
	plain := func(key, value string) error {
		if value == "" {
			return nil
		}
		escaped, err := quadletValue(value, key)
		lines = append(lines, key+"="+escaped)
		return err
	}
	var limits []error
	for _, host := range slices.Sorted(maps.Keys(source.ExtraHosts)) {
		limits = append(limits, plain("AddHost", host+":"+source.ExtraHosts[host]))
	}
	for _, limit := range slices.Sorted(maps.Keys(source.Ulimits)) {
		limits = append(limits, plain("Ulimit", fmt.Sprintf("%s=%s:%s", limit, source.Ulimits[limit].Soft, source.Ulimits[limit].Hard)))
	}
	for _, path := range source.Tmpfs {
		limits = append(limits, plain("Tmpfs", path))
	}
	limits = append(limits, plain("HostName", source.Hostname), plain("User", string(source.User)), plain("WorkingDir", source.WorkingDir),
		plain("StopSignal", string(source.StopSignal)), plain("ShmSize", string(source.ShmSize)), plain("DropCapability", strings.Join(source.CapDrop, " ")))
	if err := errors.Join(limits...); err != nil {
		return nil, err
	}
	// The unit text is compared to find changes, so its order must be stable.
	for _, option := range []struct {
		key string
		set bool
	}{{"RunInit", source.Init}, {"ReadOnly", source.ReadOnly}, {"NoNewPrivileges", len(source.SecurityOpt) != 0}} {
		if option.set {
			lines = append(lines, option.key+"=true")
		}
	}
	volumes, err := project.volumes(source)
	if err != nil {
		return nil, err
	}
	health, err := source.health()
	if err != nil {
		return nil, err
	}
	if project.awaited(name, "service_healthy") {
		health = append(health, "Notify=healthy")
	}
	return slices.Concat(lines, volumes, health), nil
}

func (project composeProject) volumes(source composeContainer) ([]string, error) {
	var lines []string
	for _, volume := range source.Volumes {
		target, err := quadletPath(volume.target, "volume target")
		if err != nil {
			return nil, err
		}
		key, value := "Volume", target
		switch {
		case volume.tmpfs:
			key = "Tmpfs"
		case volume.name != "":
			value = project.unit(volume.name) + ".volume:" + target
		}
		if volume.options != "" {
			value += ":" + volume.options
		}
		escaped, err := quadletValue(value, "volume")
		if err != nil {
			return nil, err
		}
		lines = append(lines, key+"="+escaped)
	}
	return lines, nil
}

func (container composeContainer) health() ([]string, error) {
	check := container.Healthcheck
	if check == nil {
		return nil, nil
	}
	if check.Disable {
		return []string{"HealthCmd=none"}, nil
	}
	var lines []string
	if len(check.Test) != 0 {
		if check.Test[0] == "NONE" {
			return []string{"HealthCmd=none"}, nil
		}
		command, err := quadletJSON("HealthCmd", check.Test)
		if err != nil {
			return nil, err
		}
		lines = append(lines, command)
	}
	for _, period := range []struct{ key, value string }{
		{"HealthInterval", check.Interval}, {"HealthTimeout", check.Timeout},
		{"HealthStartPeriod", check.StartPeriod}, {"HealthStartupInterval", check.StartInterval},
	} {
		if period.value == "" {
			continue
		}
		if _, err := time.ParseDuration(period.value); err != nil {
			return nil, fmt.Errorf("healthcheck period %q is not a duration", period.value)
		}
		lines = append(lines, period.key+"="+period.value)
	}
	if check.Retries != "" {
		lines = append(lines, "HealthRetries="+check.Retries.String())
	}
	return lines, nil
}

func quadletPairs(key string, pairs map[string]string) ([]string, error) {
	lines := make([]string, 0, len(pairs))
	for _, name := range slices.Sorted(maps.Keys(pairs)) {
		if name == "" || strings.ContainsRune(name, '=') || !v2request.SafeDirectiveValue(name) {
			return nil, fmt.Errorf("invalid %s name %q", strings.ToLower(key), name)
		}
		if !v2request.SafeDirectiveValue(pairs[name]) {
			return nil, fmt.Errorf("invalid %s value for %q", strings.ToLower(key), name)
		}
		lines = append(lines, key+"="+systemdExecQuote(name+"="+pairs[name]))
	}
	return lines, nil
}

// quadletJSON writes a command as the JSON list that Podman takes in one value.
func quadletJSON(key string, words []string) (string, error) {
	raw, err := json.Marshal(words)
	if err != nil {
		return "", err
	}
	value, err := quadletValue(string(raw), key)
	return key + "=" + value, err
}
