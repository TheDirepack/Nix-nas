package podman

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type QuadletInput struct {
	appmodel.State
	UnitLines, ServiceLines []string
}

func listenerPublication(id string, listener appmodel.Listener) (string, error) {
	port, err := listener.Port()
	if err != nil {
		return "", fmt.Errorf("listener %q exposure or protocol is invalid: %w", id, err)
	}
	target := port
	if listener.TargetPort != nil {
		if listener.Exposure.Port == nil {
			return "", fmt.Errorf("listener %q targetPort is valid only with a single exposed port", id)
		}
		if *listener.TargetPort < 1 || *listener.TargetPort > 65535 {
			return "", fmt.Errorf("listener %q targetPort is invalid", id)
		}
		target = strconv.Itoa(*listener.TargetPort)
	}
	return port + ":" + target + "/" + listener.Protocol, nil
}

// quadletPublishLines publishes each listener on every address of the host, and
// each container port that a route names on a loopback address of its own.
func quadletPublishLines(service string, network appmodel.NetworkService, policy appmodel.NetworkPolicy) ([]string, error) {
	if policy.EffectiveMode() != "isolated" {
		return nil, nil
	}
	var lines []string
	for _, id := range network.ListenerIDs() {
		value, err := listenerPublication(id, network.Listeners[id])
		if err != nil {
			return nil, err
		}
		lines = append(lines, "PublishPort="+value)
	}
	for _, id := range network.RouteIDs() {
		route := network.Routes[id]
		target := route.Target
		if target.Type == "unix-http" {
			return nil, fmt.Errorf("isolated container route %q cannot target a host Unix socket; use a TCP route target", id)
		}
		if target.Host != "" && !appspec.Loopback(target.Host) {
			return nil, fmt.Errorf("isolated container route %q must use a loopback host target so Caddy cannot expose an unintended bind", id)
		}
		if target.Port < 1 || target.Port > 65535 {
			return nil, fmt.Errorf("isolated container route %q is missing its TCP target port", id)
		}
		line := fmt.Sprintf("PublishPort=%s:%d:%d/tcp", appspec.Publication(service, route.RuntimeTarget, target.Port), appspec.PublicationPort, target.Port)
		if !slices.Contains(lines, line) { // two routes can lead to one port
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func quadletValue(value, field string) (string, error) {
	if !nativerule.SafeDirectiveValue(value) {
		return "", fmt.Errorf("%s contains a forbidden control character", field)
	}
	// Quadlet copies the value into ExecStart=, where systemd expands both.
	return strings.NewReplacer("%", "%%", "$", "$$").Replace(value), nil
}

func quadletPath(value, field string) (string, error) {
	if !nativerule.SafeDirectiveValue(value) {
		return "", fmt.Errorf("%s contains a forbidden control character", field)
	}
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be an absolute safe path", field)
	}
	if strings.ContainsRune(value, ':') {
		return "", fmt.Errorf("%s may not contain ':'", field)
	}
	return path.String(), nil
}

// idmapped returns the options of a mount. In a user namespace of its own, the
// files keep the IDs that the container sees. Their owners on disk then do not
// depend on the range of the application, in a backup or for another program.
func idmapped(access string, sandbox appmodel.Sandbox) string {
	if sandbox.OwnUsers() {
		return access + ",idmap"
	}
	return access
}

// hostIDMap maps the users and the groups of a container to those of its application.
func hostIDMap(id string) string {
	return fmt.Sprintf("0:%d:%d", appspec.HostIDs(id), workloadrule.HostIDCount)
}

func quadletStorageLines(state QuadletInput, service appmodel.Service) ([]string, error) {
	var lines []string
	for _, attachment := range service.Storage {
		resource, found := state.StorageResources[attachment.Resource]
		if !found || resource.Path == "" {
			return nil, fmt.Errorf("storage resource %q is missing", attachment.Resource)
		}
		source, err := quadletPath(resource.Path, fmt.Sprintf("storage resource %q path", attachment.Resource))
		if err != nil {
			return nil, err
		}
		destination, err := quadletPath(attachment.MountPath, "storage attachment mountPath")
		if err != nil {
			return nil, err
		}
		access := "ro"
		switch attachment.Access {
		case "", "read":
		case "write":
			access = "rw"
		default:
			return nil, fmt.Errorf("unsupported storage access mode %q", attachment.Access)
		}
		// These fields are passed verbatim by Quadlet, which escapes spaces itself.
		value, err := quadletValue(source+":"+destination+":"+idmapped(access, service.Sandbox), "storage volume")
		if err != nil {
			return nil, err
		}
		lines = append(lines, "Volume="+value)
	}
	return lines, nil
}

func quadletCredentialLines(state QuadletInput, service appmodel.Service) ([]string, error) {
	var lines []string
	for _, attachment := range service.Credentials {
		id := attachment.Credential
		credential, found := state.Credentials[id]
		if !found || credential.Path == "" {
			return nil, fmt.Errorf("credential %q is missing", id)
		}
		source, err := quadletPath(credential.Path, fmt.Sprintf("credential %q path", id))
		if err != nil {
			return nil, err
		}
		required := credential.Required == nil || *credential.Required
		switch attachment.Use {
		case "environment-file":
			if !required {
				return nil, fmt.Errorf("optional OCI environment credential %q is not representable yet", id)
			}
			lines = append(lines, "EnvironmentFile="+unittext.QuoteExec(source))
		case "file":
			if !required {
				return nil, fmt.Errorf("optional OCI file credential %q is not representable yet", id)
			}
			if attachment.MountPath == "" {
				return nil, fmt.Errorf("file credential %q is missing mountPath", id)
			}
			destination, err := quadletPath(attachment.MountPath, fmt.Sprintf("credential %q mountPath", id))
			if err != nil {
				return nil, err
			}
			value, err := quadletValue(source+":"+destination+":"+idmapped("ro", service.Sandbox), "credential volume")
			if err != nil {
				return nil, err
			}
			lines = append(lines, "Volume="+value)
		case "native-reference":
			return nil, fmt.Errorf("OCI native-reference credential %q requires Podman secret reconciliation", id)
		default:
			return nil, fmt.Errorf("unsupported credential use %q", attachment.Use)
		}
	}
	return lines, nil
}

// signInLines connect a container to Authentik over the sign-in network, with
// the certificate authority and host mapping when it uses OIDC.
func signInLines(network appmodel.Network, id, container string) ([]string, error) {
	signIn, needed := network.ContainerSignIn(id, container)
	if !needed {
		return nil, nil
	}
	if signIn.SSO == "ldap" {
		if !signIn.Isolated {
			return nil, nil
		}
		return []string{"Network=" + appmodel.SignInUnit}, nil
	}
	lines := []string{"Volume=" + appmodel.CABundle + ":" + appmodel.ContainerCABundle + ":ro"}
	if !signIn.Isolated {
		return lines, nil
	}
	host, _, err := signIn.Address()
	if err != nil {
		return nil, fmt.Errorf("the sign-in of %q: %w", id, err)
	}
	// The hosts file of the NAS can lead its own name to a loopback address.
	return append(lines, "Network="+appmodel.SignInUnit, "PodmanArgs=--hosts-file=none", "AddHost="+host+":"+appmodel.SignInAddress), nil
}

// startRequirements returns the [Unit] lines that keep a container from
// starting without its credentials or the certificate authority of the NAS.
func startRequirements(state QuadletInput, network appmodel.Network, id, container string, service appmodel.Service) ([]string, error) {
	var lines []string
	if signIn, needed := network.ContainerSignIn(id, container); needed && signIn.SSO != "ldap" {
		lines = append(lines, "Wants="+appmodel.CABundleUnit, "After=caddy.service "+appmodel.CABundleUnit, "AssertFileNotEmpty="+appmodel.CABundle)
	}
	if network.Services[id].Grants.Any() {
		lines = append(lines, "Wants="+appmodel.GrantSocket(id), "After="+appmodel.GrantSocket(id))
	}
	for _, attachment := range service.Credentials {
		line, err := unittext.RequireCredential(state.Credentials[attachment.Credential].Path)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func quadletResourceLines(resources appmodel.Resources) []string {
	var lines []string
	if resources.CPUQuotaPercent != nil {
		lines = append(lines, "PodmanArgs=--cpus="+strconv.FormatFloat(*resources.CPUQuotaPercent/100, 'g', 12, 64))
	}
	if resources.MemoryHighBytes.String() != "" {
		lines = append(lines, "PodmanArgs=--memory-reservation="+resources.MemoryHighBytes.String()+"b")
	}
	if resources.MemoryMaxBytes.String() != "" {
		lines = append(lines, "Memory="+resources.MemoryMaxBytes.String()+"b")
	}
	if resources.PidsMax.String() != "" {
		lines = append(lines, "PidsLimit="+resources.PidsMax.String())
	}
	return lines
}

func quadletSandboxLines(id string, sandbox appmodel.Sandbox, isolated bool) ([]string, error) {
	lines := []string{"DropCapability=all"}
	if sandbox.OwnUsers() {
		lines = append(lines, "UIDMap="+hostIDMap(id), "GIDMap="+hostIDMap(id))
	}
	added, err := sandbox.Capabilities(true, isolated)
	if err != nil {
		return nil, err
	}
	if len(added) != 0 {
		lines = append(lines, "AddCapability="+strings.Join(added, " "))
	}
	if sandbox.Mode == "inherit" {
		return lines, nil
	}
	if len(sandbox.WritablePaths) != 0 {
		return nil, errors.New("OCI sandbox.writablePaths requires explicit storage/tmpfs projection rather than implicit host access")
	}
	if appmodel.Enabled(sandbox.ReadOnlyRoot) {
		lines = append(lines, "ReadOnly=true")
	}
	if appmodel.Enabled(sandbox.NoNewPrivileges) {
		lines = append(lines, "NoNewPrivileges=true")
	}
	for _, mount := range sandbox.Tmpfs {
		path, err := unittext.SandboxPath("tmpfs path", mount.Path)
		if err != nil {
			return nil, err
		}
		if mount.SizeBytes.String() != "" {
			path += ":size=" + mount.SizeBytes.String()
		}
		value, err := quadletValue(path, "tmpfs")
		if err != nil {
			return nil, err
		}
		lines = append(lines, "Tmpfs="+value)
	}
	return lines, nil
}

func quadletDevicePath(value, field string) (string, error) {
	path, err := quadletPath(value, field)
	if err != nil {
		return "", err
	}
	if !rootedfs.Beneath("/dev", path) {
		return "", fmt.Errorf("OCI %s must be beneath /dev", field)
	}
	return path, nil
}

func quadletAcceleratorLines(resources appmodel.Resources) ([]string, error) {
	var lines []string
	for _, accelerator := range resources.Accelerators {
		if cmp.Or(accelerator.Mode, "shared") != "shared" {
			return nil, errors.New("OCI accelerators support shared mode only")
		}
		if len(accelerator.Quantity) != 0 && string(accelerator.Quantity) != "1" {
			return nil, errors.New("resolved OCI accelerator selectors must use quantity=1")
		}
		if accelerator.Device == "" {
			return nil, errors.New("OCI accelerator request was not resolved to a concrete selector")
		}
		if appspec.IsCDISelector(accelerator.Device) {
			if accelerator.Target != nil {
				return nil, errors.New("CDI accelerator selectors may not declare a device-path target")
			}
			lines = append(lines, "PodmanArgs=--device="+unittext.Quote(accelerator.Device))
			continue
		}
		source, err := quadletDevicePath(accelerator.Device, "accelerator device")
		if err != nil {
			return nil, err
		}
		value := source
		if accelerator.Target != nil {
			target, err := quadletDevicePath(*accelerator.Target, "accelerator target")
			if err != nil {
				return nil, err
			}
			value += ":" + target
		}
		value, err = quadletValue(value+":rw", "accelerator device mapping")
		if err != nil {
			return nil, err
		}
		// LookupAllStrv retains backslashes. Use adjacent quoted segments for quotes.
		lines = append(lines, `AddDevice="`+strings.ReplaceAll(value, `"`, `"'"'"`)+`"`)
	}
	return lines, nil
}

// quadletNetworkLines joins a container to the network of its application, to
// the one on which it offers interfaces, to that of each application that it
// calls, and to those that it shares with its creator and with its creations.
func quadletNetworkLines(id, container, reference string, service appmodel.NetworkService, policy appmodel.NetworkPolicy) ([]string, error) {
	isolated := policy.EffectiveMode() == "isolated"
	if service.Connected() && !isolated {
		return nil, fmt.Errorf("service %q needs an isolated network for its interfaces and connections", id)
	}
	if isolated && container != "" {
		// The containers of one application find each other by name. NetworkAlias=
		// would show the name on the other networks too.
		reference += ":alias=" + container
	}
	lines := []string{"Network=" + reference}
	join := func(network, key string, options ...string) {
		options = append([]string{"host_interface_name=" + appmodel.Endpoint(key, id, container)}, options...)
		lines = append(lines, "Network="+network+".network:"+strings.Join(options, ","))
	}
	if len(service.Interfaces) != 0 {
		var aliases []string
		for _, name := range slices.Sorted(maps.Keys(service.Interfaces)) {
			aliases = append(aliases, "alias="+appmodel.InterfaceHost(id, name))
		}
		join(appmodel.InterfaceNetwork(id), id, aliases...)
		if service.Creator != "" {
			join(appmodel.CreationNetwork(service.Creator), appmodel.CreationKey(service.Creator), aliases...)
		}
	}
	if service.Creates() {
		join(appmodel.CreationNetwork(id), appmodel.CreationKey(id))
	}
	var targets []string
	for _, connection := range service.Connections {
		targets = append(targets, connection.Service)
	}
	slices.Sort(targets)
	for _, target := range slices.Compact(targets) {
		join(appmodel.InterfaceNetwork(target), target)
	}
	return lines, nil
}

// quadletPolicyLines returns the V2 lines of a container. container is its name
// in a Compose application, and empty for any other.
func quadletPolicyLines(state QuadletInput, network appmodel.Network, id, container string, service appmodel.Service) ([]string, error) {
	networkService := network.Services[id]
	policy, err := network.Policy(networkService)
	if err != nil {
		return nil, err
	}
	vrf, err := appmodel.VRF(policy)
	if err != nil {
		return nil, err
	}
	reference, err := podmanNetworkRef(id, networkService, policy, vrf, true)
	if err != nil {
		return nil, err
	}
	networks, err := quadletNetworkLines(id, container, reference, networkService, policy)
	if err != nil {
		return nil, err
	}
	signIn, err := signInLines(network, id, container)
	if err != nil {
		return nil, err
	}
	publication, err := quadletPublishLines(id, networkService, policy)
	if err != nil {
		return nil, err
	}
	storage, err := quadletStorageLines(state, service)
	if err != nil {
		return nil, err
	}
	credentials, err := quadletCredentialLines(state, service)
	if err != nil {
		return nil, err
	}
	sandbox, err := quadletSandboxLines(id, service.Sandbox, policy.EffectiveMode() == "isolated")
	if err != nil {
		return nil, err
	}
	accelerators, err := quadletAcceleratorLines(service.Resources)
	if err != nil {
		return nil, err
	}
	if networkService.Grants.Any() {
		networks = append(networks, "Volume="+appmodel.GrantDirectory(id)+":"+appmodel.GrantMount+":ro")
	}
	return slices.Concat(networks, signIn, publication, storage, credentials, quadletResourceLines(service.Resources), sandbox, accelerators), nil
}

func quadletCommand(command []string) (string, error) {
	argv := make([]string, 0, len(command))
	for _, arg := range command {
		if !nativerule.SafeDirectiveValue(arg) {
			return "", errors.New("container command argument contains a forbidden control character")
		}
		argv = append(argv, unittext.QuoteExec(arg))
	}
	return "Exec=" + strings.Join(argv, " "), nil
}

func RenderQuadlet(state QuadletInput, network appmodel.Network, appRoot, id string) (string, error) {
	service, found := state.Services[id]
	if !found || !routerule.ValidID(id) {
		return "", fmt.Errorf("Quadlet service %q is missing or invalid", id)
	}
	policy, err := quadletPolicyLines(state, network, id, "", service)
	if err != nil {
		return "", err
	}
	requirements, err := startRequirements(state, network, id, "", service)
	if err != nil {
		return "", err
	}
	unit := slices.Concat(state.UnitLines, requirements)
	switch service.Runtime.Type {
	case "oci":
		if !inputrule.Image(service.Runtime.Image) {
			return "", errors.New("OCI image is not an image reference")
		}
		pull := cmp.Or(service.Runtime.Pull, "missing")
		if pull != "missing" && pull != "always" && pull != "never" {
			return "", errors.New("OCI pull policy is invalid")
		}
		container := []string{"Image=" + unittext.Quote(service.Runtime.Image), "Pull=" + pull}
		if len(service.Runtime.Command) != 0 {
			command, err := quadletCommand(service.Runtime.Command)
			if err != nil {
				return "", err
			}
			container = append(container, command)
		}
		return unittext.Quadlet(unit, append(container, policy...), state.ServiceLines), nil
	case "python":
		container, err := pythonContainerLines(id, service.Runtime.PythonRuntime)
		if err != nil {
			return "", err
		}
		return unittext.Quadlet(unit, append(container, policy...), state.ServiceLines), nil
	case "quadlet":
		text, err := appsource.ReadQuadlet(appRoot, id, service.Runtime.Source)
		if err != nil {
			return "", err
		}
		text, err = appsource.NamespaceQuadletVolumes(text, id, service.Sandbox.Mode == "strict")
		if err != nil {
			return "", err
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		return text + "\n" + unittext.Quadlet(unit, policy, state.ServiceLines), nil
	default:
		return "", fmt.Errorf("runtime %q is not a Quadlet runtime", service.Runtime.Type)
	}
}
