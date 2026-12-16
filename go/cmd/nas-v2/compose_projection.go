package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

const composeNetworkKey = "nas_v2"

var composeInterpolation = regexp.MustCompile(`\$(?:\{|[A-Za-z_])`)

var composeStrictFields = []string{
	"cap_add", "cap_drop", "cgroup", "cgroup_parent", "device_cgroup_rules", "devices", "ipc", "pid",
	"privileged", "read_only", "security_opt", "tmpfs", "userns_mode", "uts", "volumes_from",
}

type composeAttachment struct {
	Resource, Credential, MountPath, Access, Use, Target string
}

type composeService struct {
	Runtime              struct{ Type, Source string }
	Workload             struct{ Kind string }
	Resources            sessionResources
	Sandbox              sessionSandbox
	Storage, Credentials []composeAttachment
	Network              *networkPolicy
	NetworkProfile       string
}

type composeProjectionInput struct {
	Services         map[string]composeService
	StorageResources map[string]sessionStorageResource
	Credentials      map[string]sessionCredentialResource
}

type composeSource struct {
	path     string
	model    map[string]any
	services map[string]map[string]any
}

func readComposeSource(appRoot, id, rawPath string) (composeSource, error) {
	var result composeSource
	extension := filepath.Ext(rawPath)
	if extension != ".yaml" && extension != ".yml" {
		return result, fmt.Errorf("Compose service %q source must be a YAML file", id)
	}
	path, err := systemdExecutable(rawPath, "Compose source")
	if err != nil {
		return result, err
	}
	root, rootErr := filepath.EvalSymlinks(filepath.Join(appRoot, id))
	resolved, err := filepath.EvalSymlinks(path)
	if rootErr != nil || err != nil || !beneathPath(root, resolved) {
		return result, fmt.Errorf("Compose service %q source must exist beneath its managed app root", id)
	}
	raw, err := readReconcileFile(resolved, true)
	if err != nil {
		return result, fmt.Errorf("unable to read Compose source for %q: %w", id, err)
	}
	model, err := v2spec.ParseComposeDocument(raw)
	if err != nil {
		return result, fmt.Errorf("invalid Compose source for %q: %w", id, err)
	}
	source, err := composeSourceServices(model, id)
	if err != nil {
		return result, err
	}
	if err := validateComposeSource(id, model, source); err != nil {
		return result, err
	}
	return composeSource{path: resolved, model: model, services: source}, nil
}

func composeSourceServices(model map[string]any, id string) (map[string]map[string]any, error) {
	servicesValue := model["services"]
	raw, ok := servicesValue.(map[string]any)
	if !ok || len(raw) == 0 {
		return nil, fmt.Errorf("Compose service %q source must define a non-empty services mapping", id)
	}
	source := make(map[string]map[string]any, len(raw))
	for name, value := range raw {
		definition, ok := value.(map[string]any)
		if name == "" || !ok {
			return nil, fmt.Errorf("Compose service %q contains an invalid service definition", id)
		}
		if err := rejectInheritedEnvironment(id, name, definition["environment"]); err != nil {
			return nil, err
		}
		source[name] = definition
	}
	return source, nil
}

func rejectInheritedEnvironment(id, container string, env any) error {
	// @ share container, id
	inherit := func /*@ inheritedEntry @*/ (name string) error {
		return fmt.Errorf("Compose service %q source service %q has a valueless environment entry %q; an explicit value is required because the Compose provider would inherit it from the reconciler host environment", id, container, name)
	}
	switch env := env.(type) {
	case nil:
	case map[string]any:
		for key, value := range env {
			if value == nil {
				return inherit(key) /*@ as inheritedEntry @*/
			}
		}
	case []any:
		for _, item := range env {
			entry, ok := item.(string)
			if !ok {
				return fmt.Errorf("Compose service %q source service %q has an invalid environment entry", id, container)
			}
			name, _, explicit := strings.Cut(entry, "=")
			if !explicit || strings.TrimSpace(name) == "" {
				return inherit(entry) /*@ as inheritedEntry @*/
			}
		}
	default:
		return fmt.Errorf("Compose service %q source service %q has an invalid environment mapping", id, container)
	}
	return nil
}

func interpolationIn(value string) bool {
	return composeInterpolation.MatchString(strings.ReplaceAll(value, "$$", ""))
}

func interpolationInCompose(value any) bool {
	switch value := value.(type) {
	case string:
		return interpolationIn(value)
	case []any:
		for _, item := range value {
			if interpolationInCompose(item) {
				return true
			}
		}
	case map[string]any:
		for key, item := range value {
			if interpolationIn(key) || interpolationInCompose(item) {
				return true
			}
		}
	}
	return false
}

func inspectComposeCommand(value string) (bool, error) {
	var word /*@@@*/ strings.Builder
	var quote rune
	escaped, found := false, false
	for len(value) > 0 {
		char, size := utf8.DecodeRuneInString(value)
		value = value[size:]
		switch {
		case escaped:
			word.WriteRune(char)
			escaped = false
		case char == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if char == quote {
				quote = 0
			} else {
				word.WriteRune(char)
			}
		case char == '\'' || char == '"':
			quote = char
		case unicode.IsSpace(char):
			found = found || interpolationIn(word.String())
			word.Reset()
		default:
			word.WriteRune(char)
		}
	}
	if quote != 0 || escaped {
		return false, errors.New("unterminated command quote or escape")
	}
	return found || interpolationIn(word.String()), nil
}

func validateComposeSource(id string, model map[string]any, services map[string]map[string]any) error {
	interpolationError := fmt.Errorf("Compose service %q uses interpolation, which Podlet import does not support; use literal configuration or V2 credential/environment-file attachments", id)
	if _, includes := model["include"]; includes {
		return fmt.Errorf("Compose service %q uses include files which cannot be validated before provider invocation", id)
	}
	if interpolationInCompose(model) {
		return interpolationError
	}
	for _, definition := range services {
		if _, envFile := definition["env_file"]; envFile {
			return fmt.Errorf("Compose service %q uses an external env_file which cannot be validated before provider invocation; use V2 environment-file attachments", id)
		}
		extendsValue := definition["extends"]
		if extends, ok := extendsValue.(map[string]any); ok {
			if _, file := extends["file"]; file {
				return fmt.Errorf("Compose service %q uses an external extends file which cannot be validated before provider invocation", id)
			}
		}
		for _, field := range []string{"command", "entrypoint"} {
			definitionValue := definition[field]
			if value, ok := definitionValue.(string); ok {
				contains, err := inspectComposeCommand(value)
				if err != nil {
					return fmt.Errorf("Compose service %q has malformed %s quoting: %w", id, field, err)
				}
				if contains {
					return interpolationError
				}
			}
		}
	}
	return nil
}

type composeOverride struct {
	id        string
	source    map[string]map[string]any
	overrides map[string]map[string]any
}

func (builder composeOverride) ensure(name string) map[string]any {
	dest := builder.overrides[name]
	if dest == nil {
		dest = map[string]any{}
		builder.overrides[name] = dest
	}
	return dest
}

func (builder composeOverride) target(name string) (map[string]any, error) {
	if _, present := builder.source[name]; !present {
		return nil, fmt.Errorf("Compose attachment target %q does not exist in the Compose source", name)
	}
	return builder.ensure(name), nil
}

func composeAppend(dest map[string]any, key string, value any) {
	listValue := dest[key]
	list, _ := listValue.([]any)
	dest[key] = append( /*@ perm(1/2), @*/ list, value)
}

func composeConflict(source map[string]any, fields []string) []string {
	var conflicts []string
	for _, key := range fields {
		if _, found := source[key]; found {
			conflicts = append( /*@ perm(1/2), @*/ conflicts, key)
		}
	}
	return conflicts
}

func (builder composeOverride) resources(resources sessionResources) {
	directives := map[string]any{}
	if resources.CPUQuotaPercent != nil {
		directives["cpus"] = json.Number(strconv.FormatFloat(*resources.CPUQuotaPercent/float64(100), 'f', -1, 64))
	}
	if resources.MemoryHighBytes.String() != "" {
		directives["mem_reservation"] = resources.MemoryHighBytes.String()
	}
	if resources.MemoryMaxBytes.String() != "" {
		directives["mem_limit"] = resources.MemoryMaxBytes.String()
	}
	if resources.PidsMax.String() != "" {
		directives["pids_limit"] = resources.PidsMax
	}
	if len(directives) != 0 {
		for name := range builder.source {
			dest := builder.ensure(name)
			for key, value := range directives {
				dest[key] = value
			}
		}
	}
}

func composeVolumeTarget(value any) string {
	switch volume := value.(type) {
	case string:
		_, target, separate := strings.Cut(volume, ":")
		if !separate {
			return strings.TrimSpace(volume)
		}
		target, _, _ = strings.Cut(target, ":")
		return strings.TrimSpace(target)
	case map[string]any:
		targetValue := volume["target"]
		target, _ := targetValue.(string)
		destinationValue := volume["destination"]
		destination, _ := destinationValue.(string)
		return cmp.Or(target, destination)
	default:
		return ""
	}
}

func composeHostVolume(value any) bool {
	switch volume := value.(type) {
	case string:
		source, _, separate := strings.Cut(volume, ":")
		return separate && strings.HasPrefix(source, "/") || separate &&
			(strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../") || strings.HasPrefix(source, "~/"))
	case map[string]any:
		sourceValue := volume["source"]
		source, _ := sourceValue.(string)
		return volume["type"] == "bind" || strings.HasPrefix(source, "/")
	default:
		return false
	}
}

func (builder composeOverride) sandbox(policy sessionSandbox) error {
	if policy.Mode == "inherit" {
		return nil
	}
	if len(policy.WritablePaths) != 0 {
		return fmt.Errorf("Compose service %q strict sandbox writablePaths must use explicit storage or tmpfs attachments", builder.id)
	}
	var tmpfs []map[string]any
	for _, item := range policy.Tmpfs {
		if _, err := systemdExecutable(item.Path, "Compose tmpfs path"); err != nil {
			return err
		}
		mount := map[string]any{"type": "tmpfs", "target": item.Path}
		if item.SizeBytes.String() != "" {
			mount["tmpfs"] = map[string]any{"size": item.SizeBytes}
		}
		tmpfs = append( /*@ perm(1/2), @*/ tmpfs, mount)
	}
	for _, name := range builder.serviceNames() {
		source := builder.source[name]
		if conflicts := composeConflict(source, composeStrictFields); len(conflicts) != 0 {
			return fmt.Errorf("Compose service %q source service %q declares security fields that conflict with V2 strict sandboxing: %s", builder.id, name, strings.Join(conflicts, ", "))
		}
		volumesValue := source["volumes"]
		volumes, _ := volumesValue.([]any)
		for _, volume := range volumes {
			if composeHostVolume(volume) {
				return fmt.Errorf("Compose service %q source service %q declares host volume %v that conflicts with V2 strict sandboxing", builder.id, name, volume)
			}
		}
		dest := builder.ensure(name)
		dest["privileged"] = false
		dest["read_only"] = policy.ReadOnlyRoot == nil || *policy.ReadOnlyRoot
		if policy.NoNewPrivileges == nil || *policy.NoNewPrivileges {
			dest["security_opt"] = []string{"no-new-privileges"}
		}
		for key, caps := range map[string][]string{"cap_add": policy.AddCapabilities, "cap_drop": policy.DropCapabilities} {
			if len(caps) == 0 {
				continue
			}
			formatted := make([]string, 0, len(caps))
			for _, capability := range caps {
				formatted = append( /*@ perm(1/2), @*/ formatted, strings.TrimPrefix(capability, "CAP_"))
			}
			dest[key] = formatted
		}
		for _, item := range tmpfs {
			composeAppend(dest, "volumes", item)
		}
	}
	return nil
}

func composeBindMount(source, mount string, readonly bool) (map[string]any, error) {
	if _, err := systemdExecutable(source, "Compose bind source"); err != nil {
		return nil, err
	}
	if _, err := systemdExecutable(mount, "Compose bind target"); err != nil {
		return nil, err
	}
	return map[string]any{"type": "bind", "source": source, "target": mount, "read_only": readonly,
		"bind": map[string]bool{"create_host_path": false}}, nil
}

func (builder composeOverride) storage(state composeProjectionInput, attachments []composeAttachment) error {
	for _, attachment := range attachments {
		target, err := builder.target(attachment.Target)
		if err != nil {
			return err
		}
		resource, found := state.StorageResources[attachment.Resource]
		if !found || resource.Path == "" {
			return fmt.Errorf("compiled storage resource %q is missing", attachment.Resource)
		}
		mount, err := composeBindMount(resource.Path, attachment.MountPath, attachment.Access == "read")
		if err != nil {
			return err
		}
		composeAppend(target, "volumes", mount)
	}
	return nil
}

func (builder composeOverride) credentials(state composeProjectionInput, attachments []composeAttachment) error {
	for _, attachment := range attachments {
		target, err := builder.target(attachment.Target)
		if err != nil {
			return err
		}
		credential, found := state.Credentials[attachment.Credential]
		if !found || credential.Path == "" {
			return fmt.Errorf("compiled credential %q is missing", attachment.Credential)
		}
		if credential.Required != nil && !*credential.Required {
			return fmt.Errorf("optional Compose credential %q is not representable without provider-specific behavior", attachment.Credential)
		}
		switch attachment.Use {
		case "file":
			if attachment.MountPath == "" {
				return errors.New("Compose file credentials require mountPath")
			}
			mount, err := composeBindMount(credential.Path, attachment.MountPath, true)
			if err != nil {
				return err
			}
			composeAppend(target, "volumes", mount)
		case "environment-file":
			if _, err := systemdExecutable(credential.Path, "Compose environment-file credential"); err != nil {
				return err
			}
			composeAppend(target, "env_file", credential.Path)
		default:
			return fmt.Errorf("Compose credential use %q is not implemented", attachment.Use)
		}
	}
	return nil
}

func (builder composeOverride) requireUniqueMounts() error {
	for name, source := range builder.source {
		seen := map[string]bool{}
		for _, services := range []map[string]any{source, builder.overrides[name]} {
			volumesValue := services["volumes"]
			volumes, _ := volumesValue.([]any)
			for _, volume := range volumes {
				target := composeVolumeTarget(volume)
				if target == "" {
					continue
				}
				if seen[target] {
					return fmt.Errorf("Compose service %q has duplicate mount target %q for container %q", builder.id, target, name)
				}
				seen[target] = true
			}
		}
	}
	return nil
}

func (builder composeOverride) accelerators(resources sessionResources) error {
	for _, accelerator := range resources.Accelerators {
		id := ""
		if accelerator.Target != nil {
			id = *accelerator.Target
		}
		target, err := builder.target(id)
		if err != nil {
			return err
		}
		if accelerator.Mode != "shared" || accelerator.Device == "" {
			return fmt.Errorf("Compose service %q has an unresolved GPU request", builder.id)
		}
		if !strings.HasPrefix(accelerator.Device, "/dev/") && !v2spec.IsCDISelector(accelerator.Device) {
			return fmt.Errorf("Compose service %q accelerator selector %q is neither a device path nor CDI selector", builder.id, accelerator.Device)
		}
		composeAppend(target, "devices", accelerator.Device)
	}
	return nil
}

type composePortMapping struct {
	service string
	port    int
}

func (builder composeOverride) ingressTarget(target, kind, id string) (map[string]any, error) {
	if target == "" {
		return nil, fmt.Errorf("isolated Compose %s %q for service %q requires runtimeTarget", kind, id, builder.id)
	}
	dest, err := builder.target(target)
	if err != nil {
		return nil, fmt.Errorf("isolated Compose %s %q runtimeTarget %q does not exist in the Compose source", kind, id, target)
	}
	return dest, nil
}

func composePublishListener(id string, listener networkListener, dest map[string]any, published map[quadletPort]composePortMapping) error {
	protocol := listener.Protocol
	if protocol != "tcp" && protocol != "udp" {
		return fmt.Errorf("isolated Compose listener %q is invalid", id)
	}
	host := listener.Exposure
	if host.Port != nil {
		target := *host.Port
		if listener.TargetPort != nil {
			target = *listener.TargetPort
		}
		if *host.Port < 1 || *host.Port > 65535 || target < 1 || target > 65535 {
			return fmt.Errorf("isolated Compose listener %q has invalid ports", id)
		}
		key := quadletPort{protocol, *host.Port}
		mapping := composePortMapping{listener.RuntimeTarget, target}
		if previous, present := published[key]; present {
			if previous != mapping {
				return fmt.Errorf("isolated Compose listener %q conflicts with an existing %s/%d publication", id, protocol, key.port)
			}
			return nil
		}
		composeAppend(dest, "ports", fmt.Sprintf("%d:%d/%s", *host.Port, target, protocol))
		published[key] = mapping
		return nil
	}
	if host.Start == nil || host.End == nil || *host.Start < 1 || *host.End > 65535 || *host.Start > *host.End || listener.TargetPort != nil {
		return fmt.Errorf("isolated Compose listener %q has an invalid port range", id)
	}
	newPorts := false
	for port := *host.Start; port <= *host.End; port++ {
		key := quadletPort{protocol, port}
		mapping := composePortMapping{listener.RuntimeTarget, port}
		if previous, present := published[key]; present {
			if previous != mapping {
				return fmt.Errorf("isolated Compose listener %q conflicts with an existing %s/%d publication", id, protocol, port)
			}
		} else {
			newPorts = true
		}
		published[key] = mapping
	}
	if newPorts {
		composeAppend(dest, "ports", fmt.Sprintf("%d-%d:%d-%d/%s", *host.Start, *host.End, *host.Start, *host.End, protocol))
	}
	return nil
}

func (builder composeOverride) isolatedIngress(service networkService) error {
	published := map[quadletPort]composePortMapping{}
	for _, id := range service.listenerIDs() {
		listener := service.Listeners[id]
		dest, err := builder.ingressTarget(listener.RuntimeTarget, "listener", id)
		if err != nil {
			return err
		}
		if err := composePublishListener(id, listener, dest, published); err != nil {
			return err
		}
	}
	for _, id := range service.routeIDs() {
		route := service.Routes[id]
		dest, err := builder.ingressTarget(route.RuntimeTarget, "route", id)
		if err != nil {
			return err
		}
		if route.Target.Type == "unix-http" {
			return fmt.Errorf("isolated Compose route %q cannot target a host Unix socket; use a TCP route target", id)
		}
		bind := quadletLoopback[cmp.Or(route.Target.Host, "127.0.0.1")]
		if bind == "" {
			return fmt.Errorf("isolated Compose route %q must use a loopback host target so Caddy cannot expose an unintended bind", id)
		}
		port := route.Target.Port
		if port < 1 || port > 65535 {
			return fmt.Errorf("isolated Compose route %q is missing its TCP target port", id)
		}
		key := quadletPort{"tcp", port}
		mapping := composePortMapping{route.RuntimeTarget, port}
		if previous, present := published[key]; present {
			if previous != mapping {
				return fmt.Errorf("isolated Compose route %q conflicts with an existing tcp/%d publication", id, port)
			}
			continue
		}
		composeAppend(dest, "ports", fmt.Sprintf("%s:%d:%d/tcp", bind, port, port))
		published[key] = mapping
	}
	return nil
}

func (builder composeOverride) applyNetwork(document map[string]any, service networkService, policy networkPolicy) error {
	for _, name := range builder.serviceNames() {
		source := builder.source[name]
		if conflicts := composeConflict(source, []string{"network_mode", "networks", "ports"}); len(conflicts) != 0 {
			return fmt.Errorf("Compose service %q source service %q declares V2-owned network fields: %s", builder.id, name, strings.Join(conflicts, ", "))
		}
	}
	switch policy.mode() {
	case "isolated":
		if err := builder.isolatedIngress(service); err != nil {
			return err
		}
		for name := range builder.source {
			serviceConfig := builder.ensure(name)
			serviceConfig["networks"] = []string{composeNetworkKey}
		}
		document["networks"] = map[string]any{composeNetworkKey: map[string]any{"external": true, "name": "nas-v2-" + builder.id}}
	case "host":
		if policy.defaultEgress() != "allow" || len(policy.AllowedEgress) != 0 || !policy.LanAccess || len(policy.AllowedHostPorts) != 0 {
			return fmt.Errorf("Compose service %q host networking cannot enforce the requested restrictions", builder.id)
		}
		for name := range builder.source {
			serviceConfig := builder.ensure(name)
			serviceConfig["network_mode"] = "host"
		}
	case "none":
		if len(policy.AllowedEgress) != 0 || len(policy.AllowedHostPorts) != 0 || policy.LanAccess {
			return fmt.Errorf("Compose service %q network mode none cannot include network exceptions", builder.id)
		}
		if len(service.Routes) != 0 || len(service.Listeners) != 0 {
			return fmt.Errorf("Compose service %q network mode none cannot expose routes/listeners", builder.id)
		}
		for name := range builder.source {
			serviceConfig := builder.ensure(name)
			serviceConfig["network_mode"] = "none"
		}
	default:
		return fmt.Errorf("Compose service %q has unsupported network mode %q", builder.id, policy.mode())
	}
	return nil
}

type composeSourceProjection struct {
	Source   string `json:"source"`
	Model    []byte `json:"model"`
	Override []byte `json:"override"`
}

func projectCompose(state composeProjectionInput, network networkEffective, id, appRoot string) (composeSourceProjection, error) {
	var result composeSourceProjection
	service, found := state.Services[id]
	if !found || !v2ServiceID.MatchString(id) || service.Runtime.Type != "compose" {
		return result, fmt.Errorf("service %q is not a Compose runtime", id)
	}
	if service.Workload.Kind != "daemon" {
		return result, fmt.Errorf("Compose service %q currently supports daemon workloads only", id)
	}
	source, err := readComposeSource(appRoot, id, service.Runtime.Source)
	if err != nil {
		return result, err
	}
	builder := composeOverride{id: id, source: source.services, overrides: map[string]map[string]any{}}
	builder.resources(service.Resources)
	if err := builder.sandbox(service.Sandbox); err != nil {
		return result, err
	}
	if err := builder.storage(state, service.Storage); err != nil {
		return result, err
	}
	if err := builder.credentials(state, service.Credentials); err != nil {
		return result, err
	}
	if err := builder.requireUniqueMounts(); err != nil {
		return result, err
	}
	if err := builder.accelerators(service.Resources); err != nil {
		return result, err
	}
	document := map[string]any{"services": builder.overrides}
	if service.Network != nil || service.NetworkProfile != "" {
		networkService := network.Services[id]
		policy, err := network.policy(networkService)
		if err != nil {
			return result, err
		}
		if err := builder.applyNetwork(document, networkService, policy); err != nil {
			return result, err
		}
	}
	override, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return result, err
	}
	// JSON quotes all Compose strings, including YAML 1.1 ambiguous scalars.
	model, err := json.Marshal(source.model)
	if err != nil {
		return result, err
	}
	return composeSourceProjection{Source: source.path, Model: model, Override: append( /*@ perm(1/2), @*/ override, '\n')}, nil
}

func (builder composeOverride) serviceNames() []string {
	var names []string
	for name := range builder.source {
		names = append( /*@ perm(1/2), @*/ names, name)
	}
	slices.Sort(names)
	return names
}
