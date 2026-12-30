// Package podman renders containers, image builds, networks and sessions for Podman.
package podman

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

// ComposeProject translates one Compose application to Quadlet files. Each
// container gets the same V2 policy lines as an OCI service.
type ComposeProject struct {
	ID, Owner string
	Model     appsource.ComposeModel
	State     QuadletInput
	Network   appmodel.Network
}

func (project ComposeProject) unit(name string) string { return "nas-v2-" + project.ID + "-" + name }

// Files returns the Quadlet files and the service units of the containers.
func (project ComposeProject) Files() (map[string][]byte, []string, error) {
	if err := project.checkTargets(); err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	var units []string
	for name, volume := range project.Model.Volumes {
		lines := []string{"[Unit]", "Description=Volume " + name + " of Managed Services V2 application " + project.ID, "", "[Volume]"}
		if volume != nil {
			labels, err := quadletPairs("Label", volume.Labels)
			if err != nil {
				return nil, nil, err
			}
			lines = append(lines, labels...)
		}
		files[project.unit(name)+".volume"] = []byte(strings.Join(lines, "\n") + "\n")
	}
	for _, name := range project.Model.Names() {
		content, err := project.container(name)
		if err != nil {
			return nil, nil, fmt.Errorf("Compose service %q of %q: %w", name, project.ID, err)
		}
		files[project.unit(name)+".container"] = []byte(content)
		units = append(units, project.unit(name)+".service")
	}
	return files, units, nil
}

// checkTargets refuses a V2 setting that does not name one of the containers.
func (project ComposeProject) checkTargets() error {
	check := func(kind, target string) error {
		if _, found := project.Model.Services[target]; !found {
			return fmt.Errorf("%s of Compose application %q names container %q, which its source does not define", kind, project.ID, target)
		}
		return nil
	}
	service := project.State.Services[project.ID]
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
	network := project.Network.Services[project.ID]
	for _, id := range network.RouteIDs() {
		if err := check("route "+id, network.Routes[id].RuntimeTarget); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(network.Interfaces)) {
		if err := check("interface "+id, network.Interfaces[id].RuntimeTarget); err != nil {
			return err
		}
	}
	for _, connection := range network.Connections {
		if err := check("connection to "+connection.Service, connection.RuntimeTarget); err != nil {
			return err
		}
	}
	if network.Grants.Any() {
		if err := check("grants", network.Grants.RuntimeTarget); err != nil {
			return err
		}
	}
	for _, id := range network.ListenerIDs() {
		if err := check("listener "+id, network.Listeners[id].RuntimeTarget); err != nil {
			return err
		}
	}
	return nil
}

// policy returns the V2 lines of one container: those of an OCI service that
// has only the attachments, routes and listeners for this container.
// requirements belong to its [Unit] section.
func (project ComposeProject) policy(name string) (requirements, lines []string, err error) {
	service := project.State.Services[project.ID]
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
	exposed := project.Network.Services[project.ID]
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
	exposed.Interfaces = maps.Clone(exposed.Interfaces)
	maps.DeleteFunc(exposed.Interfaces, func(_ string, offer appmodel.Interface) bool { return offer.RuntimeTarget != name })
	exposed.Connections = slices.DeleteFunc(slices.Clone(exposed.Connections), func(connection appmodel.Connection) bool {
		return connection.RuntimeTarget != name
	})
	if exposed.Grants.RuntimeTarget != name {
		exposed.Grants = appmodel.Grants{}
	}
	network := project.Network
	network.Services = map[string]appmodel.NetworkService{project.ID: exposed}
	if lines, err = quadletPolicyLines(project.State, network, project.ID, name, service); err != nil {
		return nil, nil, err
	}
	requirements, err = startRequirements(project.State, network, project.ID, name, service)
	return requirements, lines, err
}

func (project ComposeProject) container(name string) (string, error) {
	source := project.Model.Services[name]
	if project.State.Services[project.ID].Sandbox.Mode == "strict" {
		if source.ReadOnly || len(source.CapDrop) != 0 || len(source.SecurityOpt) != 0 || len(source.Tmpfs) != 0 {
			return "", errors.New("the source sets read_only, cap_drop, security_opt or tmpfs, which the strict sandbox sets itself")
		}
		for _, volume := range source.Volumes {
			if volume.Tmpfs {
				return "", errors.New("the source sets a tmpfs volume, which the strict sandbox sets itself")
			}
		}
	}
	if signIn, target := project.Network.ContainerSignIn(project.ID, name); target && signIn.Isolated && signIn.SSO != "ldap" {
		if host, _, err := signIn.Address(); err == nil {
			for name := range source.ExtraHosts {
				// Podman takes several names, divided by semicolons.
				if slices.Contains(strings.Split(strings.ToLower(name), ";"), strings.ToLower(host)) {
					return "", fmt.Errorf("extra_hosts of the source names %s: remove it, because the NAS leads this name to Authentik for the sign-in", host)
				}
			}
		}
	}
	unit := slices.Concat([]string{"Description=Container " + name + " of Managed Services V2 application " + project.ID,
		"PartOf=" + project.Owner}, project.State.UnitLines)
	for _, target := range slices.Sorted(maps.Keys(source.DependsOn)) {
		unit = append(unit, "Requires="+project.unit(target)+".service", "After="+project.unit(target)+".service")
	}
	lines, err := project.settings(name, source)
	if err != nil {
		return "", err
	}
	requirements, policy, err := project.policy(name)
	if err != nil {
		return "", err
	}
	stop, service, err := project.lifecycle(name, source)
	if err != nil {
		return "", err
	}
	return unittext.Quadlet(append(unit, requirements...), slices.Concat(lines, stop, policy), service), nil
}

func (project ComposeProject) awaited(name, condition string) bool {
	for _, container := range project.Model.Services {
		if container.DependsOn[name] == condition {
			return true
		}
	}
	return false
}

// lifecycle returns the [Container] and [Service] lines for start and stop.
func (project ComposeProject) lifecycle(name string, source appsource.ComposeContainer) (container, service []string, err error) {
	service = slices.Clone(project.State.ServiceLines)
	restart := source.Restart
	if project.awaited(name, "service_completed_successfully") {
		service = append(service, "Type=oneshot", "RemainAfterExit=yes")
		restart = cmp.Or(restart, "no")
	}
	service = append(service, appmodel.ContainerStartLimit)
	switch restart {
	case "no", "false": // YAML 1.1 reads no as a boolean
	case "always", "unless-stopped":
		service = append(service, "Restart=always", appmodel.RestartDelay)
	case "", "on-failure":
		service = append(service, "Restart=on-failure", appmodel.RestartDelay)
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
func (project ComposeProject) settings(name string, source appsource.ComposeContainer) ([]string, error) {
	pull := map[string]string{"": "missing", "missing": "missing", "if_not_present": "missing", "always": "always", "never": "never"}[source.PullPolicy]
	if pull == "" {
		return nil, fmt.Errorf("pull policy %q is not supported", source.PullPolicy)
	}
	lines := []string{"Image=" + unittext.Quote(source.Image), "Pull=" + pull}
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
		values appsource.ComposePairs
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
	health, err := composeHealth(source)
	if err != nil {
		return nil, err
	}
	if project.awaited(name, "service_healthy") {
		health = append(health, "Notify=healthy")
	}
	return slices.Concat(lines, volumes, health), nil
}

func (project ComposeProject) volumes(source appsource.ComposeContainer) ([]string, error) {
	var lines []string
	for _, volume := range source.Volumes {
		target, err := quadletPath(volume.Target, "volume target")
		if err != nil {
			return nil, err
		}
		key, value := "Volume", target
		switch {
		case volume.Tmpfs:
			key = "Tmpfs"
		case volume.Name != "":
			value = project.unit(volume.Name) + ".volume:" + target + ":" +
				idmapped(cmp.Or(volume.Options, "rw"), project.State.Services[project.ID].Sandbox)
		}
		if volume.Name == "" && volume.Options != "" {
			value += ":" + volume.Options
		}
		escaped, err := quadletValue(value, "volume")
		if err != nil {
			return nil, err
		}
		lines = append(lines, key+"="+escaped)
	}
	return lines, nil
}

func composeHealth(container appsource.ComposeContainer) ([]string, error) {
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
		if name == "" || strings.ContainsRune(name, '=') || !nativerule.SafeDirectiveValue(name) {
			return nil, fmt.Errorf("invalid %s name %q", strings.ToLower(key), name)
		}
		if !nativerule.SafeDirectiveValue(pairs[name]) {
			return nil, fmt.Errorf("invalid %s value for %q", strings.ToLower(key), name)
		}
		lines = append(lines, key+"="+unittext.QuoteExec(name+"="+pairs[name]))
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
