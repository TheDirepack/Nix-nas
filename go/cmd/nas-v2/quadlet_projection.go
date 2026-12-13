package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

type quadletProjectionInput struct {
	sessionProjectionInput
	UnitLines, ServiceLines []string
}

var quadletLoopback = map[string]string{"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1", "::1": "[::1]"}

type quadletPort struct {
	protocol string
	port     int
}

type quadletPublication struct {
	lines     []string
	bindHost  map[quadletPort]string
	published map[quadletPort]bool
}

func (p *quadletPublication) addListener(id string, listener networkListener) error {
	protocol := listener.Protocol
	if protocol != "tcp" && protocol != "udp" {
		return fmt.Errorf("listener %q protocol is invalid", id)
	}
	exposure := listener.Exposure
	var value string
	if exposure.Port != nil {
		host, target := *exposure.Port, *exposure.Port
		if listener.TargetPort != nil {
			target = *listener.TargetPort
		}
		if host < 1 || host > 65535 || target < 1 || target > 65535 {
			return fmt.Errorf("listener %q targetPort or exposure port is invalid", id)
		}
		key := quadletPort{protocol, host}
		var prefix string
		if bind := p.bindHost[key]; bind != "" {
			prefix = bind + ":"
		}
		value = fmt.Sprintf("%s%d:%d/%s", prefix, host, target, protocol)
		p.published[key] = true
	} else {
		if listener.TargetPort != nil {
			return fmt.Errorf("listener %q targetPort is valid only with a single exposed port", id)
		}
		if exposure.Start == nil || exposure.End == nil || *exposure.Start < 1 || *exposure.End > 65535 || *exposure.Start > *exposure.End {
			return fmt.Errorf("listener %q exposure range is invalid", id)
		}
		first, last := *exposure.Start, *exposure.End
		for port := first; port <= last; port++ {
			p.published[quadletPort{protocol, port}] = true
		}
		value = fmt.Sprintf("%d-%d:%d-%d/%s", first, last, first, last, protocol)
	}
	p.lines = append( /*@ perm(1/2), @*/ p.lines, "PublishPort="+systemdAttachmentQuote(value))
	return nil
}

func quadletPublishLines(service networkService, policy networkPolicy) ([]string, error) {
	if policy.mode() != "isolated" {
		return nil, nil
	}
	p := quadletPublication{bindHost: map[quadletPort]string{}, published: map[quadletPort]bool{}}
	routeIDs := slices.Sorted(maps.Keys(service.Routes))
	for _, id := range routeIDs {
		target := service.Routes[id].Target
		if target.Type == "unix-http" {
			return nil, fmt.Errorf("isolated container route %q cannot target a host Unix socket; use a TCP route target", id)
		}
		bind := quadletLoopback[cmp.Or(target.Host, "127.0.0.1")]
		if bind == "" {
			return nil, fmt.Errorf("isolated container route %q must use a loopback host target so Caddy cannot expose an unintended bind", id)
		}
		if target.Port < 1 || target.Port > 65535 {
			return nil, fmt.Errorf("isolated container route %q is missing its TCP target port", id)
		}
		p.bindHost[quadletPort{"tcp", target.Port}] = bind
	}
	for _, id := range slices.Sorted(maps.Keys(service.Listeners)) {
		if err := p.addListener(id, service.Listeners[id]); err != nil {
			return nil, err
		}
	}
	for _, id := range routeIDs {
		target := service.Routes[id].Target
		key := quadletPort{"tcp", target.Port}
		if p.published[key] {
			continue
		}
		bind := quadletLoopback[cmp.Or(target.Host, "127.0.0.1")]
		p.lines = append( /*@ perm(1/2), @*/ p.lines, "PublishPort="+systemdAttachmentQuote(fmt.Sprintf("%s:%d:%d/tcp", bind, target.Port, target.Port)))
		p.published[key] = true
	}
	return p.lines, nil
}

func quadletValue(value, field string) (string, error) {
	if !v2request.SafeDirectiveValue(value) {
		return "", fmt.Errorf("%s contains a forbidden control character", field)
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

func quadletPath(value, field string) (string, error) {
	if !v2request.SafeDirectiveValue(value) {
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

func quadletStorageLines(state quadletProjectionInput, service sessionService) ([]string, error) {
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
		lines = append( /*@ perm(1/2), @*/ lines, "Volume="+value)
	}
	return lines, nil
}

func quadletCredentialLines(state quadletProjectionInput, service sessionService) ([]string, error) {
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
			lines = append( /*@ perm(1/2), @*/ lines, "EnvironmentFile="+systemdAttachmentQuote(source))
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
			lines = append( /*@ perm(1/2), @*/ lines, "Volume="+value)
		case "native-reference":
			return nil, fmt.Errorf("OCI native-reference credential %q requires Podman secret reconciliation", id)
		default:
			return nil, fmt.Errorf("unsupported credential use %q", attachment.Use)
		}
	}
	return lines, nil
}

func quadletResourceLines(resources sessionResources) []string {
	var lines []string
	if resources.CPUQuotaPercent != nil {
		lines = append( /*@ perm(1/2), @*/ lines, "PodmanArgs=--cpus="+strconv.FormatFloat(*resources.CPUQuotaPercent/100, 'g', 12, 64))
	}
	if resources.MemoryHighBytes != "" {
		lines = append( /*@ perm(1/2), @*/ lines, "PodmanArgs=--memory-reservation="+resources.MemoryHighBytes.String()+"b")
	}
	if resources.MemoryMaxBytes != "" {
		lines = append( /*@ perm(1/2), @*/ lines, "Memory="+resources.MemoryMaxBytes.String()+"b")
	}
	if resources.PidsMax != "" {
		lines = append( /*@ perm(1/2), @*/ lines, "PidsLimit="+resources.PidsMax.String())
	}
	return lines
}

func quadletSandboxLines(sandbox sessionSandbox) ([]string, error) {
	if sandbox.Mode == "inherit" {
		return nil, nil
	}
	if len(sandbox.WritablePaths) != 0 {
		return nil, errors.New("OCI sandbox.writablePaths requires explicit storage/tmpfs projection rather than implicit host access")
	}
	var lines []string
	if sandbox.ReadOnlyRoot == nil || *sandbox.ReadOnlyRoot {
		lines = append( /*@ perm(1/2), @*/ lines, "ReadOnly=true")
	}
	if sandbox.NoNewPrivileges == nil || *sandbox.NoNewPrivileges {
		lines = append( /*@ perm(1/2), @*/ lines, "NoNewPrivileges=true")
	}
	for _, entry := range []struct {
		key    string
		values []string
	}{{"AddCapability", sandbox.AddCapabilities}, {"DropCapability", sandbox.DropCapabilities}} {
		if len(entry.values) == 0 {
			continue
		}
		capabilities, err := quadletValue(strings.Join(entry.values, " "), "capability")
		if err != nil {
			return nil, err
		}
		lines = append( /*@ perm(1/2), @*/ lines, entry.key+"="+capabilities)
	}
	for _, mount := range sandbox.Tmpfs {
		path, err := validateSandboxPath("tmpfs path", mount.Path)
		if err != nil {
			return nil, err
		}
		if mount.SizeBytes != "" {
			path += ":size=" + mount.SizeBytes.String()
		}
		value, err := quadletValue(path, "tmpfs")
		if err != nil {
			return nil, err
		}
		lines = append( /*@ perm(1/2), @*/ lines, "Tmpfs="+value)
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

func quadletAcceleratorLines(resources sessionResources) ([]string, error) {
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
		if v2spec.IsCDISelector(accelerator.Device) {
			if accelerator.Target != nil {
				return nil, errors.New("CDI accelerator selectors may not declare a device-path target")
			}
			lines = append( /*@ perm(1/2), @*/ lines, "PodmanArgs=--device="+systemdAttachmentQuote(accelerator.Device))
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
		lines = append( /*@ perm(1/2), @*/ lines, `AddDevice="`+strings.ReplaceAll(value, `"`, `"'"'"`)+`"`)
	}
	return lines, nil
}

func quadletPolicyLines(state quadletProjectionInput, network networkEffective, id string, service sessionService) ([]string, error) {
	networkService := network.Services[id]
	policy, err := network.policy(networkService)
	if err != nil {
		return nil, err
	}
	vrf, err := networkVRF(policy)
	if err != nil {
		return nil, err
	}
	reference, err := podmanNetworkRef(id, networkService, policy, vrf, true)
	if err != nil {
		return nil, err
	}
	publication, err := quadletPublishLines(networkService, policy)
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
	sandbox, err := quadletSandboxLines(service.Sandbox)
	if err != nil {
		return nil, err
	}
	accelerators, err := quadletAcceleratorLines(service.Resources)
	if err != nil {
		return nil, err
	}
	return slices.Concat([]string{"Network=" + reference}, publication, storage, credentials, quadletResourceLines(service.Resources), sandbox, accelerators), nil
}

var forbiddenQuadletSource = []struct {
	pattern *regexp.Regexp
	detail  string
}{
	{regexp.MustCompile(`(?mi)^\s*\[Install\]\s*$`), "contain an [Install] section"},
	{regexp.MustCompile(`(?mi)^\s*ServiceName\s*=`), "override ServiceName"},
	{regexp.MustCompile(`(?mi)^\s*Network\s*=`), "declare Network; V2 owns network policy"},
	{regexp.MustCompile(`(?mi)^\s*PublishPort\s*=`), "declare PublishPort; V2 owns listener exposure"},
	{regexp.MustCompile(`(?mi)^\s*PodmanArgs\s*=`), "declare PodmanArgs; V2 owns generated Podman flags"},
}

var strictQuadletSourceKey = regexp.MustCompile(`(?mi)^\s*(?:ReadOnly|NoNewPrivileges|AddCapability|DropCapability|Tmpfs|AddDevice|Protect\w*|Private\w*|Restrict\w*|DeviceAllow|DevicePolicy|Privileged|SecurityOpt|UsernsMode|Rootfs|Init|Mount|Volume|SeccompProfile|LabelDisable|SecurityLabelDisable|Limit\w*)\s*=`)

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
	raw, err := io.ReadAll(io.LimitReader(file, maxEffectiveBytes+1))
	if err != nil {
		return "", fmt.Errorf("unable to read Quadlet source %s: %w", source, err)
	}
	if len(raw) > maxEffectiveBytes || !utf8.Valid(raw) {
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
			lines = append( /*@ perm(1/2), @*/ lines, "["+section.name+"]")
			lines = append( /*@ perm(1/2), @*/ lines, section.values...)
			lines = append( /*@ perm(1/2), @*/ lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

func projectQuadlet(state quadletProjectionInput, network networkEffective, appRoot, id string) (string, error) {
	service, found := state.Services[id]
	if !found || !v2ServiceID.MatchString(id) {
		return "", fmt.Errorf("Quadlet service %q is missing or invalid", id)
	}
	policy, err := quadletPolicyLines(state, network, id, service)
	if err != nil {
		return "", err
	}
	switch service.Runtime.Type {
	case "oci":
		if !v2request.SafeDirectiveValue(service.Runtime.Image) {
			return "", errors.New("OCI image contains a forbidden control character")
		}
		pull := cmp.Or(service.Runtime.Pull, "missing")
		if pull != "missing" && pull != "always" && pull != "never" {
			return "", errors.New("OCI pull policy is invalid")
		}
		container := []string{"Image=" + systemdAttachmentQuote(service.Runtime.Image), "Pull=" + pull}
		if len(service.Runtime.Command) != 0 {
			argv := make([]string, 0, len(service.Runtime.Command))
			for _, arg := range service.Runtime.Command {
				if !v2request.SafeDirectiveValue(arg) {
					return "", errors.New("OCI command argument contains a forbidden control character")
				}
				argv = append( /*@ perm(1/2), @*/ argv, systemdAttachmentQuote(arg))
			}
			container = append( /*@ perm(1/2), @*/ container, "Exec="+strings.Join(argv, " "))
		}
		return renderQuadletSections(state.UnitLines, append( /*@ perm(1/2), @*/ container, policy...), state.ServiceLines), nil
	case "quadlet":
		text, err := readQuadletSource(appRoot, id, service.Runtime.Source)
		if err != nil {
			return "", err
		}
		for _, forbidden := range forbiddenQuadletSource {
			if forbidden.pattern.MatchString(text) {
				return "", errors.New("managed Quadlet sources may not " + forbidden.detail)
			}
		}
		if service.Sandbox.Mode == "strict" && strictQuadletSourceKey.MatchString(text) {
			return "", errors.New("managed Quadlet source declares container security fields that conflict with V2 strict sandboxing")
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
		raw, err = io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	}
	if err == nil && len(raw) > maxEffectiveBytes {
		err = errors.New("effective Quadlet state exceeds its size limit")
	}
	var state /*@@@*/ quadletProjectionInput
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	var network /*@@@*/ networkEffective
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
