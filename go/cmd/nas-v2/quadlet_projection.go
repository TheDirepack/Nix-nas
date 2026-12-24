package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type quadletProjectionInput struct {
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

func quadletStorageLines(state quadletProjectionInput, service appmodel.Service) ([]string, error) {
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
		value, err := quadletValue(source+":"+destination+":"+access, "storage volume")
		if err != nil {
			return nil, err
		}
		lines = append(lines, "Volume="+value)
	}
	return lines, nil
}

func quadletCredentialLines(state quadletProjectionInput, service appmodel.Service) ([]string, error) {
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
			lines = append(lines, "EnvironmentFile="+systemdExecQuote(source))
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
			value, err := quadletValue(source+":"+destination+":ro", "credential volume")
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

func quadletSandboxLines(sandbox appmodel.Sandbox, isolated bool) ([]string, error) {
	if sandbox.Mode == "inherit" {
		return nil, nil
	}
	if len(sandbox.WritablePaths) != 0 {
		return nil, errors.New("OCI sandbox.writablePaths requires explicit storage/tmpfs projection rather than implicit host access")
	}
	var lines []string
	if sandbox.ReadOnlyRoot == nil || *sandbox.ReadOnlyRoot {
		lines = append(lines, "ReadOnly=true")
	}
	if sandbox.NoNewPrivileges == nil || *sandbox.NoNewPrivileges {
		lines = append(lines, "NoNewPrivileges=true")
	}
	added, err := sandbox.Capabilities(true, isolated)
	if err != nil {
		return nil, err
	}
	for _, entry := range []struct {
		key    string
		values []string
	}{{"AddCapability", added}, {"DropCapability", sandbox.DropCapabilities}} {
		if len(entry.values) == 0 {
			continue
		}
		capabilities, err := quadletValue(strings.Join(entry.values, " "), "capability")
		if err != nil {
			return nil, err
		}
		lines = append(lines, entry.key+"="+capabilities)
	}
	for _, mount := range sandbox.Tmpfs {
		path, err := validateSandboxPath("tmpfs path", mount.Path)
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
	if !beneathPath("/dev", path) {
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
			lines = append(lines, "PodmanArgs=--device="+systemdAttachmentQuote(accelerator.Device))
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

func quadletPolicyLines(state quadletProjectionInput, network appmodel.Network, id string, service appmodel.Service) ([]string, error) {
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
	sandbox, err := quadletSandboxLines(service.Sandbox, policy.EffectiveMode() == "isolated")
	if err != nil {
		return nil, err
	}
	accelerators, err := quadletAcceleratorLines(service.Resources)
	if err != nil {
		return nil, err
	}
	return slices.Concat([]string{"Network=" + reference}, publication, storage, credentials, quadletResourceLines(service.Resources), sandbox, accelerators), nil
}

func readQuadletSource(appRoot, id, source string) (string, error) {
	if filepath.Ext(source) != ".container" {
		return "", errors.New("V2 quadlet runtime currently supports .container sources only")
	}
	absolute, err := syspath.NewAbs(source)
	if err != nil {
		return "", fmt.Errorf("Quadlet source must be an absolute safe path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute.String())
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	serviceRoot := filepath.Join(appRoot, id)
	if root, rootErr := filepath.EvalSymlinks(serviceRoot); rootErr == nil &&
		(beneathPath(serviceRoot, absolute.String()) || beneathPath(root, absolute.String())) &&
		!beneathPath(root, resolved) {
		return "", fmt.Errorf("Quadlet source %s escapes its managed app root", source)
	}
	file, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- compiled source path, resolved and constrained above
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("Quadlet source %s must name a file", source)
	}
	raw, err := io.ReadAll(io.LimitReader(file, statefile.MaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	if len(raw) > statefile.MaxBytes || !utf8.Valid(raw) {
		return "", errors.New("Quadlet source must be bounded UTF-8")
	}
	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(raw)), nil
}

func renderQuadletSections(unit, container, service []string) string {
	var lines []string
	for _, section := range []struct {
		name   string
		values []string
	}{
		{"Unit", unit}, {"Container", container}, {"Service", service},
	} {
		if len(section.values) != 0 {
			lines = append(lines, "["+section.name+"]")
			lines = append(lines, section.values...)
			lines = append(lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

func quadletCommand(command []string) (string, error) {
	argv := make([]string, 0, len(command))
	for _, arg := range command {
		if !nativerule.SafeDirectiveValue(arg) {
			return "", errors.New("container command argument contains a forbidden control character")
		}
		argv = append(argv, systemdExecQuote(arg))
	}
	return "Exec=" + strings.Join(argv, " "), nil
}

func projectQuadlet(state quadletProjectionInput, network appmodel.Network, appRoot, id string) (string, error) {
	service, found := state.Services[id]
	if !found || !routerule.ValidID(id) {
		return "", fmt.Errorf("Quadlet service %q is missing or invalid", id)
	}
	policy, err := quadletPolicyLines(state, network, id, service)
	if err != nil {
		return "", err
	}
	switch service.Runtime.Type {
	case "oci":
		if !inputrule.Image(service.Runtime.Image) {
			return "", errors.New("OCI image is not an image reference")
		}
		pull := cmp.Or(service.Runtime.Pull, "missing")
		if pull != "missing" && pull != "always" && pull != "never" {
			return "", errors.New("OCI pull policy is invalid")
		}
		container := []string{"Image=" + systemdAttachmentQuote(service.Runtime.Image), "Pull=" + pull}
		if len(service.Runtime.Command) != 0 {
			command, err := quadletCommand(service.Runtime.Command)
			if err != nil {
				return "", err
			}
			container = append(container, command)
		}
		return renderQuadletSections(state.UnitLines, append(container, policy...), state.ServiceLines), nil
	case "python":
		container, err := pythonContainerLines(id, service.Runtime.PythonRuntime)
		if err != nil {
			return "", err
		}
		return renderQuadletSections(state.UnitLines, append(container, policy...), state.ServiceLines), nil
	case "quadlet":
		text, err := readQuadletSource(appRoot, id, service.Runtime.Source)
		if err != nil {
			return "", err
		}
		if err := checkQuadletSource(text, service.Sandbox.Mode == "strict"); err != nil {
			return "", err
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		return text + "\n" + renderQuadletSections(state.UnitLines, policy, state.ServiceLines), nil
	default:
		return "", fmt.Errorf("runtime %q is not a Quadlet runtime", service.Runtime.Type)
	}
}

func runQuadletProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("quadlet-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	service := flags.String("service", "", "V2 service ID")
	appRoot := flags.String("app-root", "/var/lib/nas-control/apps", "root of per-service source directories")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	root, err := syspath.NewAbs(*appRoot)
	var raw []byte
	if err == nil {
		raw, err = io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	}
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("effective Quadlet state exceeds its size limit")
	}
	var state quadletProjectionInput
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	var network appmodel.Network
	if err == nil {
		err = json.Unmarshal(raw, &network)
	}
	if err == nil {
		var content string
		content, err = projectQuadlet(state, network, root.String(), *service)
		if err == nil {
			_, err = io.WriteString(stdout, content)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
