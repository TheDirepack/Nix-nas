package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// writeRuntimeProjectionFixture writes a service source file beneath root and
// returns the absolute path handed to the CLI.
func writeRuntimeProjectionFixture(t *testing.T, root, relative, content string) string {
	t.Helper()
	path := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runtimeProjectionPacket marshals an effective-state packet for stdin.
func runtimeProjectionPacket(t *testing.T, value map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// runtimeProjectionField decodes a base64 []byte field from a JSON projection.
func runtimeProjectionField(t *testing.T, raw, field string) []byte {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		t.Fatalf("invalid projection %q: %v", raw, err)
	}
	encoded, _ := document[field].(string)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("field %q is not base64 in %q: %v", field, raw, err)
	}
	return decoded
}

// runtimeProjectionDiagnostic asserts a failed CLI invocation returns status,
// prints nothing on stdout, and mentions the expected cause.
func runtimeProjectionDiagnostic(t *testing.T, status int, input string, want string, args ...string) string {
	t.Helper()
	diagnostic := projectionOutput(t, status, input, args...)
	if status != 0 && want != "" && !strings.Contains(diagnostic, want) {
		t.Fatalf("%v diagnostic %q does not mention %q", args, diagnostic, want)
	}
	return diagnostic
}

const vmDomainFixture = `<domain type="kvm">
  <name>demo-vm</name>
  <memory unit="MiB">512</memory>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
  </devices>
</domain>
`

// vmProjectInput writes the VM domain fixture beneath appRoot and returns the
// effective-state packet plus the written domain path.
func vmProjectInput(t *testing.T, appRoot, domainXML string, mutate func(map[string]any)) string {
	t.Helper()
	domain := writeRuntimeProjectionFixture(t, appRoot, "demo/domain.xml", domainXML)
	service := map[string]any{
		"runtime":  map[string]any{"type": "vm", "source": domain},
		"workload": map[string]any{"kind": "daemon"},
		"sandbox":  map[string]any{"mode": "inherit"},
	}
	packet := map[string]any{
		"services":         map[string]any{"demo": service},
		"storageResources": map[string]any{"data": map[string]any{"path": "/srv/nas/demo/data"}},
	}
	if mutate != nil {
		mutate(packet)
	}
	return runtimeProjectionPacket(t, packet)
}

func vmProjectArgs(appRoot string) []string {
	return []string{"vm-project", "--service", "demo", "--app-root", appRoot}
}

func TestVMProjectCLISuccess(t *testing.T) {
	appRoot := t.TempDir()
	packet := vmProjectInput(t, appRoot, vmDomainFixture, func(packet map[string]any) {
		service := packet["services"].(map[string]any)["demo"].(map[string]any)
		service["storage"] = []any{map[string]any{"resource": "data", "mountTag": "data", "access": "read"}}
		service["resources"] = map[string]any{"accelerators": []any{
			map[string]any{"mode": "passthrough", "device": "pci:0000:41:00.0"},
		}}
	})
	raw := projectionOutput(t, 0, packet, vmProjectArgs(appRoot)...)
	var result struct {
		Source string `json:"source"`
		Domain string `json:"domain"`
		XML    []byte `json:"xml"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatal(raw, err)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(appRoot, "demo/domain.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Domain != "demo-vm" || result.Source != resolved {
		t.Fatalf("unexpected header %+v", result)
	}
	xml := string(result.XML)
	for _, part := range []string{
		"<name>demo-vm</name>",
		`<memoryBacking><source type="memfd"/><access mode="shared"/></memoryBacking>`,
		`<filesystem type="mount" accessmode="passthrough"><driver type="virtiofs"/><source dir="/srv/nas/demo/data"/><target dir="data"/><readonly/></filesystem>`,
		`<hostdev mode="subsystem" type="pci" managed="yes"><source><address domain="0x0000" bus="0x41" slot="0x00" function="0x0"/></source></hostdev>`,
	} {
		if !strings.Contains(xml, part) {
			t.Errorf("domain XML is missing %q: %s", part, xml)
		}
	}
	if backing, devices := strings.Index(xml, "<memoryBacking>"), strings.Index(xml, "<devices>"); backing < 0 || backing > devices {
		t.Errorf("memoryBacking must precede the devices element: %s", xml)
	}
}

func TestVMProjectCLISynthesizesDevicesSection(t *testing.T) {
	appRoot := t.TempDir()
	const noDevices = `<domain type="kvm">
  <name>demo-vm</name>
</domain>
`
	packet := vmProjectInput(t, appRoot, noDevices, func(packet map[string]any) {
		service := packet["services"].(map[string]any)["demo"].(map[string]any)
		service["storage"] = []any{map[string]any{"resource": "data", "mountTag": "data", "access": "write"}}
	})
	raw := projectionOutput(t, 0, packet, vmProjectArgs(appRoot)...)
	xml := string(runtimeProjectionField(t, raw, "xml"))
	for _, part := range []string{
		`<memoryBacking><source type="memfd"/><access mode="shared"/></memoryBacking>` + "\n<devices>",
		`<devices><filesystem type="mount" accessmode="passthrough"><driver type="virtiofs"/><source dir="/srv/nas/demo/data"/><target dir="data"/></filesystem>` + "\n</devices></domain>",
	} {
		if !strings.Contains(xml, part) {
			t.Fatalf("unexpected synthesized devices section: %s", xml)
		}
	}
	if strings.Contains(xml, "<readonly/>") {
		t.Fatalf("unexpected synthesized devices section: %s", xml)
	}
}

func TestVMProjectCLIExtendsSelfClosingDevices(t *testing.T) {
	appRoot := t.TempDir()
	const selfClosing = `<domain type="kvm">
  <name>demo-vm</name>
  <devices/>
</domain>
`
	packet := vmProjectInput(t, appRoot, selfClosing, func(packet map[string]any) {
		service := packet["services"].(map[string]any)["demo"].(map[string]any)
		service["storage"] = []any{map[string]any{"resource": "data", "mountTag": "data"}}
	})
	raw := projectionOutput(t, 0, packet, vmProjectArgs(appRoot)...)
	xml := string(runtimeProjectionField(t, raw, "xml"))
	if !strings.Contains(xml, "<devices><filesystem") || strings.Contains(xml, "<devices/>") {
		t.Fatalf("self-closing devices element was not expanded: %s", xml)
	}
}

const vmDomainWithTag = `<domain type="kvm">
  <name>demo-vm</name>
  <devices>
    <filesystem type="mount" accessmode="passthrough"><target dir="data"/></filesystem>
  </devices>
</domain>
`

const vmDomainWithHostdev = `<domain type="kvm">
  <name>demo-vm</name>
  <devices>
    <hostdev mode="subsystem" type="pci"><source><address domain="0x0000" bus="0x41" slot="0x00" function="0x0"/></source></hostdev>
  </devices>
</domain>
`

func TestVMProjectCLIRejections(t *testing.T) {
	defaultVMArgs := func(appRoot string) []string {
		return []string{"--service", "demo", "--app-root", appRoot}
	}
	for _, tc := range []struct {
		name   string
		xml    string
		input  string
		mutate func(map[string]any)
		args   func(appRoot string) []string
		want   string
	}{
		{"missing service", vmDomainFixture, "", nil, func(appRoot string) []string { return []string{"--app-root", appRoot} },
			"Usage of nas-v2 vm-project"},
		{"trailing argument", vmDomainFixture, "", nil, func(appRoot string) []string {
			return []string{"--service", "demo", "--app-root", appRoot, "extra"}
		}, ""},
		{"unknown flag", vmDomainFixture, "", nil, func(appRoot string) []string {
			return []string{"--service", "demo", "--app-root", appRoot, "--bogus"}
		}, "flag provided but not defined"},
		{"invalid stdin", vmDomainFixture, "not-json", nil, defaultVMArgs, "invalid character"},
		{"unknown service", vmDomainFixture, "", nil, func(appRoot string) []string {
			return []string{"--service", "other", "--app-root", appRoot}
		}, "VM service must be a daemon with a VM runtime"},
		{"job workload", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["workload"] = map[string]any{"kind": "job"}
		}, defaultVMArgs, "VM service must be a daemon with a VM runtime"},
		{"credentials", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["credentials"] = []any{map[string]any{}}
		}, defaultVMArgs, "VM credential or network projection is not implemented"},
		{"network", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["network"] = map[string]any{"mode": "host"}
		}, defaultVMArgs, "VM credential or network projection is not implemented"},
		{"network profile", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["networkProfile"] = "default"
		}, defaultVMArgs, "VM credential or network projection is not implemented"},
		{"scalar resource", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["resources"] = map[string]any{"memoryMaxBytes": 268435456}
		}, defaultVMArgs, "VM scalar resource projection is not implemented"},
		{"strict sandbox", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["sandbox"] = map[string]any{"mode": "strict"}
		}, defaultVMArgs, "VM must use runtime-native sandbox inheritance"},
		{"relative source", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["runtime"].(map[string]any)["source"] = "demo/domain.xml"
		}, defaultVMArgs, "VM source must be an absolute safe XML path"},
		{"non-XML extension", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["runtime"].(map[string]any)["source"] = "/tmp/demo/domain.xml.txt"
		}, defaultVMArgs, "VM source must be an absolute safe XML path"},
		{"escape app root", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["runtime"].(map[string]any)["source"] = "/tmp/elsewhere/domain.xml"
		}, defaultVMArgs, "VM source must exist beneath its managed app root"},
		{"XML directive", `<!DOCTYPE domain><domain type="kvm"><name>demo-vm</name></domain>`, "", nil, defaultVMArgs,
			"unsafe VM domain XML: directives are forbidden"},
		{"XML root", "<machine/>", "", nil, defaultVMArgs, "VM domain XML root must be <domain>"},
		{"duplicate name", `<domain type="kvm"><name>demo-vm</name><name>demo-vm</name></domain>`, "", nil, defaultVMArgs,
			"VM domain XML must contain exactly one non-empty <name>"},
		{"unsafe name", `<domain type="kvm"><name>-demo</name></domain>`, "", nil, defaultVMArgs, "VM domain name is unsafe"},
		{"missing storage resource", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["storage"] = []any{map[string]any{"resource": "nope", "mountTag": "data"}}
		}, defaultVMArgs, "compiled VM storage resource is missing"},
		{"root storage path", vmDomainFixture, "", func(packet map[string]any) {
			packet["storageResources"] = map[string]any{"data": map[string]any{"path": "/"}}
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["storage"] = []any{map[string]any{"resource": "data", "mountTag": "data"}}
		}, defaultVMArgs, "VM storage source must be an absolute safe path"},
		{"missing mount tag", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["storage"] = []any{map[string]any{"resource": "data"}}
		}, defaultVMArgs, "VM storage attachments require mountTag"},
		{"duplicate mount tag", vmDomainWithTag, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["storage"] = []any{map[string]any{"resource": "data", "mountTag": "data"}}
		}, defaultVMArgs, `VM virtiofs mount tag "data" is already used`},
		{"incompatible memory backing", `<domain type="kvm"><name>demo-vm</name><memoryBacking><source type="file"/></memoryBacking></domain>`, "",
			func(packet map[string]any) {
				service := packet["services"].(map[string]any)["demo"].(map[string]any)
				service["storage"] = []any{map[string]any{"resource": "data", "mountTag": "data"}}
			}, defaultVMArgs, "VM virtiofs attachments require compatible memoryBacking"},
		{"accelerator mode", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["resources"] = map[string]any{"accelerators": []any{
				map[string]any{"mode": "shared", "device": "pci:0000:41:00.0"},
			}}
		}, defaultVMArgs, "VM accelerators require passthrough mode and an explicit PCI selector"},
		{"accelerator selector", vmDomainFixture, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["resources"] = map[string]any{"accelerators": []any{
				map[string]any{"mode": "passthrough", "device": "pci:zz"},
			}}
		}, defaultVMArgs, "VM accelerators require passthrough mode and an explicit PCI selector"},
		{"duplicate accelerator", vmDomainWithHostdev, "", func(packet map[string]any) {
			service := packet["services"].(map[string]any)["demo"].(map[string]any)
			service["resources"] = map[string]any{"accelerators": []any{
				map[string]any{"mode": "passthrough", "device": "pci:0000:41:00.0"},
			}}
		}, defaultVMArgs, `VM PCI device "pci:0000:41:00.0" is already present in domain XML`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appRoot := t.TempDir()
			input := tc.input
			if input == "" {
				input = vmProjectInput(t, appRoot, tc.xml, tc.mutate)
			}
			runtimeProjectionDiagnostic(t, 2, input, tc.want, append([]string{"vm-project"}, tc.args(appRoot)...)...)
		})
	}
}

// quadletPacket builds an effective-state packet for quadlet-project with a
// single "web" service.
func quadletPacket(mutate func(map[string]any)) map[string]any {
	packet := map[string]any{
		"services": map[string]any{"web": map[string]any{
			"workload": map[string]any{"kind": "daemon"},
			"runtime":  map[string]any{"type": "oci", "image": "example.invalid/web:1"},
		}},
		"unitLines":    []any{"Description=Demo web", "PartOf=nas-protected-services.target", "ConditionPathExists=/run/nas-secrets/ready"},
		"serviceLines": []any{},
	}
	if mutate != nil {
		mutate(packet)
	}
	return packet
}

func quadletInput(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	return runtimeProjectionPacket(t, quadletPacket(mutate))
}

func packetService(packet map[string]any, id string) map[string]any {
	return packet["services"].(map[string]any)[id].(map[string]any)
}

// isolatedNetworkFields builds the networkEffective fields of an isolated
// service: one TCP listener and one loopback route, both targeting the
// "web" container. The effective document carries network and session
// aspects in the same service entry.
func isolatedNetworkFields() map[string]any {
	return map[string]any{
		"enabled": true, "managed": true,
		"network": map[string]any{"mode": "isolated", "outboundDefault": "deny"},
		"listeners": map[string]any{"http": map[string]any{
			"protocol": "tcp", "runtimeTarget": "web",
			"exposure": map[string]any{"port": 8080},
		}},
		"routes": map[string]any{"ui": map[string]any{
			"runtimeTarget": "web",
			"target":        map[string]any{"type": "http", "host": "127.0.0.1", "port": 8080},
		}},
	}
}

// assertOrderedLines asserts each line appears in the rendered output in order.
func assertOrderedLines(t *testing.T, rendered string, lines []string) {
	t.Helper()
	cursor := 0
	for _, line := range lines {
		at := strings.Index(rendered[cursor:], line)
		if at < 0 {
			t.Fatalf("rendered output is missing %q or it is out of order: %s", line, rendered)
		}
		cursor += at + len(line)
	}
}

func TestQuadletProjectCLISuccess(t *testing.T) {
	basic := projectionOutput(t, 0, quadletInput(t, nil), "quadlet-project", "--service", "web")
	assertOrderedLines(t, basic, []string{
		"[Unit]\nDescription=Demo web\nPartOf=nas-protected-services.target\nConditionPathExists=/run/nas-secrets/ready\n\n",
		"[Container]\nImage=\"example.invalid/web:1\"\nPull=missing\nNetwork=host\n",
	})
	if strings.Contains(basic, "[Service]") || strings.Contains(basic, "PublishPort") {
		t.Fatalf("unexpected sections in %q", basic)
	}

	packet := quadletInput(t, func(packet map[string]any) {
		service := packetService(packet, "web")
		service["runtime"] = map[string]any{
			"type": "oci", "image": "example.invalid/web:1", "pull": "always",
			"command": []any{"/bin/web", "--listen", "8080"},
		}
		service["storage"] = []any{map[string]any{"resource": "data", "mountPath": "/srv/data", "access": "write"}}
		service["credentials"] = []any{map[string]any{"credential": "token", "use": "environment-file"}}
		service["resources"] = map[string]any{
			"cpuQuotaPercent": 50, "memoryHighBytes": 268435456, "memoryMaxBytes": 536870912, "pidsMax": 128,
			"accelerators": []any{map[string]any{"mode": "shared", "device": "/dev/dri/renderD128", "target": "/dev/dri/by-id/gpu0"}},
		}
		service["sandbox"] = map[string]any{
			"mode": "strict", "addCapabilities": []any{"CAP_NET_ADMIN"}, "dropCapabilities": []any{"CAP_SYS_ADMIN"},
			"tmpfs": []any{map[string]any{"path": "/cache", "sizeBytes": 1073741824}},
		}
		packet["serviceLines"] = []any{"MemoryMax=536870912b"}
		packet["storageResources"] = map[string]any{"data": map[string]any{"path": "/srv/nas/demo/data"}}
		packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token"}}
		for field, value := range isolatedNetworkFields() {
			service[field] = value
		}
		listeners := service["listeners"].(map[string]any)
		listeners["admin"] = map[string]any{
			"protocol": "tcp", "runtimeTarget": "web",
			"exposure": map[string]any{"port": 9090}, "targetPort": 9091,
		}
		listeners["metrics"] = map[string]any{
			"protocol": "udp", "runtimeTarget": "web",
			"exposure": map[string]any{"start": 6000, "end": 6010},
		}
		service["routes"].(map[string]any)["direct"] = map[string]any{
			"runtimeTarget": "web",
			"target":        map[string]any{"type": "http", "host": "127.0.0.1", "port": 8443},
		}
	})
	rendered := projectionOutput(t, 0, packet, "quadlet-project", "--service", "web")
	assertOrderedLines(t, rendered, []string{
		"[Unit]\n",
		"[Container]\nImage=\"example.invalid/web:1\"\nPull=always\nExec=\"/bin/web\" \"--listen\" \"8080\"\n",
		"Network=nas-v2-net-web.network\n",
		"PublishPort=\"9090:9091/tcp\"\n",
		"PublishPort=\"127.0.0.1:8080:8080/tcp\"\n",
		"PublishPort=\"6000-6010:6000-6010/udp\"\n",
		"PublishPort=\"127.0.0.1:8443:8443/tcp\"\n",
		"Volume=/srv/nas/demo/data:/srv/data:rw\n",
		"EnvironmentFile=\"/run/nas-secrets/token\"\n",
		"PodmanArgs=--cpus=0.5\n",
		"PodmanArgs=--memory-reservation=268435456b\n",
		"Memory=536870912b\n",
		"PidsLimit=128\n",
		"ReadOnly=true\n",
		"NoNewPrivileges=true\n",
		"AddCapability=CAP_NET_ADMIN\n",
		"DropCapability=CAP_SYS_ADMIN\n",
		"Tmpfs=/cache:size=1073741824\n",
		"AddDevice=\"/dev/dri/renderD128:/dev/dri/by-id/gpu0:rw\"\n",
		"[Service]\nMemoryMax=536870912b\n",
	})
	if got := strings.Count(rendered, "PublishPort="); got != 4 {
		t.Fatalf("expected four PublishPort lines (route on the exposed port deduplicated), got %d: %s", got, rendered)
	}
}

func TestQuadletProjectCLIManagedSource(t *testing.T) {
	const sourceText = "[Container]\nImage=example.invalid/custom:2\nEnvironment=FOO=bar\n"
	appRoot := t.TempDir()
	source := writeRuntimeProjectionFixture(t, appRoot, "web/app.container", sourceText)
	packet := quadletInput(t, func(packet map[string]any) {
		service := packetService(packet, "web")
		service["runtime"] = map[string]any{"type": "quadlet", "source": source}
		service["sandbox"] = map[string]any{"mode": "strict", "readOnlyRoot": false, "noNewPrivileges": false}
	})
	rendered := projectionOutput(t, 0, packet, "quadlet-project", "--service", "web", "--app-root", appRoot)
	expected := sourceText + "\n" +
		"[Unit]\nDescription=Demo web\nPartOf=nas-protected-services.target\nConditionPathExists=/run/nas-secrets/ready\n\n" +
		"[Container]\nNetwork=host\n"
	if rendered != expected {
		t.Fatalf("managed source projection = %q, want %q", rendered, expected)
	}
}

// runtimeProjectionStatus asserts only the exit status, empty failure stdout
// and an optional diagnostic substring.
func runtimeProjectionStatus(t *testing.T, status int, input, want string, args ...string) {
	t.Helper()
	var out, diag bytes.Buffer
	if got := run(t.Context(), "nas-v2", args, strings.NewReader(input), &out, &diag); got != status {
		t.Fatalf("%v returned %d, want %d", args, got, status)
	}
	if want != "" && !strings.Contains(diag.String(), want) {
		t.Fatalf("%v diagnostic %q does not mention %q", args, diag.String(), want)
	}
	if status != 0 && out.Len() != 0 {
		t.Fatalf("%v wrote %d bytes of stdout on failure", args, out.Len())
	}
}

// withIsolatedNetwork merges the isolated network fields into a packet service
// and returns it for further mutation.
func withIsolatedNetwork(packet map[string]any, id string) map[string]any {
	service := packetService(packet, id)
	for field, value := range isolatedNetworkFields() {
		service[field] = value
	}
	return service
}

func TestQuadletProjectCLIRejections(t *testing.T) {
	defaultArgs := func(extra ...string) []string {
		return append([]string{"quadlet-project", "--service", "web"}, extra...)
	}
	for _, tc := range []struct {
		name   string
		mutate func(packet map[string]any)
		args   []string
		input  string
		status int
		want   string
	}{
		{name: "unknown service", args: []string{"quadlet-project", "--service", "missing"}, want: `Quadlet service "missing" is missing or invalid`},
		{name: "invalid service ID", args: []string{"quadlet-project", "--service", "Web"}, want: `Quadlet service "Web" is missing or invalid`},
		{name: "listener protocol", mutate: func(packet map[string]any) {
			listener := withIsolatedNetwork(packet, "web")["listeners"].(map[string]any)["http"].(map[string]any)
			listener["protocol"] = "sctp"
		}, want: `listener "http" protocol is invalid`},
		{name: "listener target port with range", mutate: func(packet map[string]any) {
			listener := withIsolatedNetwork(packet, "web")["listeners"].(map[string]any)["http"].(map[string]any)
			listener["exposure"] = map[string]any{"start": 6000, "end": 6010}
			listener["targetPort"] = 6001
		}, want: `listener "http" targetPort is valid only with a single exposed port`},
		{name: "listener reversed range", mutate: func(packet map[string]any) {
			listener := withIsolatedNetwork(packet, "web")["listeners"].(map[string]any)["http"].(map[string]any)
			listener["exposure"] = map[string]any{"start": 7000, "end": 6000}
		}, want: `listener "http" exposure range is invalid`},
		{name: "listener port out of range", mutate: func(packet map[string]any) {
			listener := withIsolatedNetwork(packet, "web")["listeners"].(map[string]any)["http"].(map[string]any)
			listener["exposure"] = map[string]any{"port": 70000}
		}, want: `listener "http" targetPort or exposure port is invalid`},
		{name: "route unix socket", mutate: func(packet map[string]any) {
			route := withIsolatedNetwork(packet, "web")["routes"].(map[string]any)["ui"].(map[string]any)
			route["target"] = map[string]any{"type": "unix-http", "socket": "/run/demo.sock"}
		}, want: `isolated container route "ui" cannot target a host Unix socket`},
		{name: "route non-loopback host", mutate: func(packet map[string]any) {
			route := withIsolatedNetwork(packet, "web")["routes"].(map[string]any)["ui"].(map[string]any)
			route["target"].(map[string]any)["host"] = "0.0.0.0"
		}, want: `isolated container route "ui" must use a loopback host target`},
		{name: "route missing port", mutate: func(packet map[string]any) {
			route := withIsolatedNetwork(packet, "web")["routes"].(map[string]any)["ui"].(map[string]any)
			route["target"].(map[string]any)["port"] = 0
		}, want: `isolated container route "ui" is missing its TCP target port`},
		{name: "missing storage resource", mutate: func(packet map[string]any) {
			packetService(packet, "web")["storage"] = []any{map[string]any{"resource": "nope", "mountPath": "/srv/data"}}
		}, want: `storage resource "nope" is missing`},
		{name: "relative storage path", mutate: func(packet map[string]any) {
			packetService(packet, "web")["storage"] = []any{map[string]any{"resource": "data", "mountPath": "/srv/data"}}
			packet["storageResources"] = map[string]any{"data": map[string]any{"path": "srv/data"}}
		}, want: `storage resource "data" path must be an absolute safe path`},
		{name: "mount path with colon", mutate: func(packet map[string]any) {
			packetService(packet, "web")["storage"] = []any{map[string]any{"resource": "data", "mountPath": "/mnt/data:ro"}}
			packet["storageResources"] = map[string]any{"data": map[string]any{"path": "/srv/nas/demo/data"}}
		}, want: "storage attachment mountPath may not contain ':'"},
		{name: "unsupported storage access", mutate: func(packet map[string]any) {
			packetService(packet, "web")["storage"] = []any{map[string]any{"resource": "data", "mountPath": "/srv/data", "access": "exec"}}
			packet["storageResources"] = map[string]any{"data": map[string]any{"path": "/srv/nas/demo/data"}}
		}, want: `unsupported storage access mode "exec"`},
		{name: "missing credential", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "nope", "use": "environment-file"}}
		}, want: `credential "nope" is missing`},
		{name: "optional environment credential", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "token", "use": "environment-file"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token", "required": false}}
		}, want: `optional OCI environment credential "token" is not representable yet`},
		{name: "file credential without mount path", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "token", "use": "file"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token"}}
		}, want: `file credential "token" is missing mountPath`},
		{name: "native-reference credential", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "token", "use": "native-reference"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token"}}
		}, want: `OCI native-reference credential "token" requires Podman secret reconciliation`},
		{name: "unsupported credential use", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "token", "use": "secret"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token"}}
		}, want: `unsupported credential use "secret"`},
		{name: "sandbox writable paths", mutate: func(packet map[string]any) {
			packetService(packet, "web")["sandbox"] = map[string]any{"mode": "strict", "writablePaths": []any{"/srv/extra"}}
		}, want: "writablePaths requires explicit storage/tmpfs projection"},
		{name: "protected tmpfs path", mutate: func(packet map[string]any) {
			packetService(packet, "web")["sandbox"] = map[string]any{"mode": "strict", "tmpfs": []any{map[string]any{"path": "/etc/nixos/cache"}}}
		}, want: "tmpfs path may not include control-plane path /etc/nixos"},
		{name: "relative tmpfs path", mutate: func(packet map[string]any) {
			packetService(packet, "web")["sandbox"] = map[string]any{"mode": "strict", "tmpfs": []any{map[string]any{"path": "cache"}}}
		}, want: "tmpfs path must be absolute without parent traversal or colon"},
		{name: "accelerator passthrough", mutate: func(packet map[string]any) {
			packetService(packet, "web")["resources"] = map[string]any{"accelerators": []any{map[string]any{"mode": "passthrough", "device": "/dev/dri/card0"}}}
		}, want: "OCI accelerators support shared mode only"},
		{name: "accelerator quantity", mutate: func(packet map[string]any) {
			packetService(packet, "web")["resources"] = map[string]any{"accelerators": []any{map[string]any{"mode": "shared", "device": "/dev/dri/card0", "quantity": 2}}}
		}, want: "resolved OCI accelerator selectors must use quantity=1"},
		{name: "accelerator unresolved", mutate: func(packet map[string]any) {
			packetService(packet, "web")["resources"] = map[string]any{"accelerators": []any{map[string]any{"mode": "shared", "device": ""}}}
		}, want: "OCI accelerator request was not resolved to a concrete selector"},
		{name: "accelerator CDI target", mutate: func(packet map[string]any) {
			packetService(packet, "web")["resources"] = map[string]any{"accelerators": []any{
				map[string]any{"mode": "shared", "device": "nvidia.com/gpu=all", "target": "/dev/dri/by-id/gpu0"},
			}}
		}, want: "CDI accelerator selectors may not declare a device-path target"},
		{name: "accelerator outside dev", mutate: func(packet map[string]any) {
			packetService(packet, "web")["resources"] = map[string]any{"accelerators": []any{map[string]any{"mode": "shared", "device": "/srv/dri/card0"}}}
		}, want: "accelerator device must be beneath /dev"},
		{name: "image control character", mutate: func(packet map[string]any) {
			packetService(packet, "web")["runtime"] = map[string]any{"type": "oci", "image": "example.invalid/web:1\n"}
		}, want: "OCI image contains a forbidden control character"},
		{name: "pull policy", mutate: func(packet map[string]any) {
			packetService(packet, "web")["runtime"] = map[string]any{"type": "oci", "image": "example.invalid/web:1", "pull": "sometimes"}
		}, want: "OCI pull policy is invalid"},
		{name: "command control character", mutate: func(packet map[string]any) {
			packetService(packet, "web")["runtime"] = map[string]any{
				"type": "oci", "image": "example.invalid/web:1", "command": []any{"web\nwatch"},
			}
		}, want: "OCI command argument contains a forbidden control character"},
		{name: "unsupported runtime", mutate: func(packet map[string]any) {
			packetService(packet, "web")["runtime"] = map[string]any{"type": "exec", "command": []any{"web"}}
		}, want: `runtime "exec" is not a Quadlet runtime`},
		{name: "vlan without parent", mutate: func(packet map[string]any) {
			service := withIsolatedNetwork(packet, "web")
			service["network"] = map[string]any{"mode": "isolated", "vlanId": 100}
		}, want: "vlanId and vlanParent must be specified together"},
		{name: "invalid stdin", input: "not-json", want: "invalid character"},
		{name: "relative app root", args: []string{"quadlet-project", "--service", "web", "--app-root", "relative"}, want: "path must be absolute"},
		{name: "unknown flag", args: []string{"quadlet-project", "--bogus"}, status: 2, want: "flag provided but not defined"},
		{name: "trailing argument", args: append(defaultArgs(), "extra"), status: 2},
		{name: "missing service flag", args: []string{"quadlet-project"}, want: `Quadlet service "" is missing or invalid`},
		{name: "optional file credential", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "token", "use": "file", "mountPath": "/run/token"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token", "required": false}}
		}, want: `optional OCI file credential "token" is not representable yet`},
		{name: "credential path control character", mutate: func(packet map[string]any) {
			packetService(packet, "web")["credentials"] = []any{map[string]any{"credential": "token", "use": "environment-file"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/tok\nen"}}
		}, want: `credential "token" path contains a forbidden control character`},
		{name: "storage path control character", mutate: func(packet map[string]any) {
			packetService(packet, "web")["storage"] = []any{map[string]any{"resource": "data", "mountPath": "/srv/data"}}
			packet["storageResources"] = map[string]any{"data": map[string]any{"path": "/srv/nas/demo\n/data"}}
		}, want: `storage resource "data" path contains a forbidden control character`},
		{name: "relative quadlet source", mutate: func(packet map[string]any) {
			packetService(packet, "web")["runtime"] = map[string]any{"type": "quadlet", "source": "web/app.container"}
		}, want: "Quadlet source must be an absolute safe path"},
		{name: "missing network profile", mutate: func(packet map[string]any) {
			packetService(packet, "web")["networkProfile"] = "nope"
		}, want: "compiled network profile is missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.input
			if input == "" {
				input = quadletInput(t, tc.mutate)
			}
			args := tc.args
			if args == nil {
				args = []string{"quadlet-project", "--service", "web"}
			}
			status := tc.status
			if status == 0 && tc.want != "" {
				// Projection rejections exit 1; only flag parsing exits 2.
				status = 1
			}
			runtimeProjectionStatus(t, status, input, tc.want, args...)
		})
	}
}

func TestQuadletProjectCLISourceRejections(t *testing.T) {
	defaults := func(source string, mutate func(map[string]any)) string {
		packet := quadletPacket(mutate)
		service := packetService(packet, "web")
		service["runtime"] = map[string]any{"type": "quadlet", "source": source}
		return runtimeProjectionPacket(t, packet)
	}
	for _, tc := range []struct {
		name     string
		relative string
		content  string
		mutate   func(packet map[string]any)
		want     string
	}{
		{name: "unsupported extension", relative: "web/app.service", content: "[Unit]\n",
			want: "V2 quadlet runtime currently supports .container sources only"},
		{name: "install section", content: "[Container]\nImage=example.invalid/custom:2\n[Install]\nWantedBy=default.target\n",
			want: "managed Quadlet sources may not contain an [Install] section"},
		{name: "service name override", content: "[Container]\nImage=example.invalid/custom:2\nServiceName=custom\n",
			want: "managed Quadlet sources may not override ServiceName"},
		{name: "network declaration", content: "[Container]\nImage=example.invalid/custom:2\nNetwork=host\n",
			want: "managed Quadlet sources may not declare Network; V2 owns network policy"},
		{name: "publish port declaration", content: "[Container]\nImage=example.invalid/custom:2\nPublishPort=8080:80/tcp\n",
			want: "managed Quadlet sources may not declare PublishPort; V2 owns listener exposure"},
		{name: "podman args declaration", content: "[Container]\nImage=example.invalid/custom:2\nPodmanArgs=--rm\n",
			want: "managed Quadlet sources may not declare PodmanArgs; V2 owns generated Podman flags"},
		{name: "strict sandbox conflict", content: "[Container]\nImage=example.invalid/custom:2\nReadOnly=true\n",
			mutate: func(packet map[string]any) {
				packetService(packet, "web")["sandbox"] = map[string]any{"mode": "strict"}
			},
			want: "managed Quadlet source declares container security fields that conflict with V2 strict sandboxing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appRoot := t.TempDir()
			relative := tc.relative
			if relative == "" {
				relative = "web/app.container"
			}
			source := writeRuntimeProjectionFixture(t, appRoot, relative, tc.content)
			runtimeProjectionStatus(t, 1, defaults(source, tc.mutate), tc.want,
				"quadlet-project", "--service", "web", "--app-root", appRoot)
		})
	}
	t.Run("escape app root", func(t *testing.T) {
		appRoot := t.TempDir()
		outside := writeRuntimeProjectionFixture(t, appRoot, "outside.container", "[Container]\nImage=example.invalid/custom:2\n")
		source := filepath.Join(appRoot, "web", "app.container")
		if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, source); err != nil {
			t.Fatal(err)
		}
		runtimeProjectionStatus(t, 1, defaults(source, nil), "escapes its managed app root",
			"quadlet-project", "--service", "web", "--app-root", appRoot)
	})
	t.Run("directory source", func(t *testing.T) {
		appRoot := t.TempDir()
		source := filepath.Join(appRoot, "web", "nested.container")
		if err := os.MkdirAll(source, 0o700); err != nil {
			t.Fatal(err)
		}
		runtimeProjectionStatus(t, 1, defaults(source, nil), "must name a file",
			"quadlet-project", "--service", "web", "--app-root", appRoot)
	})
	t.Run("missing source", func(t *testing.T) {
		appRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(appRoot, "web"), 0o700); err != nil {
			t.Fatal(err)
		}
		runtimeProjectionStatus(t, 1, defaults(filepath.Join(appRoot, "web", "absent.container"), nil),
			"unable to read Quadlet source", "quadlet-project", "--service", "web", "--app-root", appRoot)
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		appRoot := t.TempDir()
		source := writeRuntimeProjectionFixture(t, appRoot, "web/app.container", "[Container]\n\xff\xfe\n")
		runtimeProjectionStatus(t, 1, defaults(source, nil), "bounded UTF-8",
			"quadlet-project", "--service", "web", "--app-root", appRoot)
	})
}

const composeYAMLFixture = `services:
  web:
    image: example.invalid/web:1
    working_dir: /srv
  worker:
    image: example.invalid/worker:1
    command: /bin/worker --queue items
`

// composeInput writes the Compose source beneath appRoot/demo and returns the
// effective-state packet for compose-project.
func composeInput(t *testing.T, appRoot, sourceYAML string, mutate func(map[string]any)) string {
	t.Helper()
	if sourceYAML == "" {
		sourceYAML = composeYAMLFixture
	}
	source := writeRuntimeProjectionFixture(t, appRoot, "demo/compose.yaml", sourceYAML)
	packet := map[string]any{
		"services": map[string]any{"demo": map[string]any{
			"runtime":  map[string]any{"type": "compose", "source": source},
			"workload": map[string]any{"kind": "daemon"},
			"sandbox": map[string]any{"mode": "strict", "tmpfs": []any{
				map[string]any{"path": "/cache", "sizeBytes": 1073741824},
			}},
			"storage": []any{map[string]any{"resource": "data", "mountPath": "/srv/data", "access": "read", "target": "web"}},
			"credentials": []any{
				map[string]any{"credential": "token", "use": "environment-file", "target": "web"},
				map[string]any{"credential": "key", "use": "file", "mountPath": "/run/token", "target": "web"},
			},
			"resources": map[string]any{
				"pidsMax": 100, "cpuQuotaPercent": 50, "memoryHighBytes": 268435456, "memoryMaxBytes": 536870912,
				"accelerators": []any{map[string]any{"mode": "shared", "device": "nvidia.com/gpu=all", "target": "web"}},
			},
		}},
		"storageResources": map[string]any{"data": map[string]any{"path": "/srv/nas/demo/data"}},
		"credentials": map[string]any{
			"token": map[string]any{"path": "/run/nas-secrets/token"},
			"key":   map[string]any{"path": "/run/nas-secrets/key"},
		},
	}
	service := packetService(packet, "demo")
	for field, value := range isolatedNetworkFields() {
		service[field] = value
	}
	service["listeners"].(map[string]any)["http2"] = map[string]any{
		"protocol": "tcp", "runtimeTarget": "web",
		"exposure": map[string]any{"port": 8080},
	}
	service["listeners"].(map[string]any)["metrics"] = map[string]any{
		"protocol": "udp", "runtimeTarget": "web",
		"exposure": map[string]any{"start": 6000, "end": 6010},
	}
	if mutate != nil {
		mutate(packet)
	}
	return runtimeProjectionPacket(t, packet)
}

func TestComposeProjectCLISuccess(t *testing.T) {
	appRoot := t.TempDir()
	raw := projectionOutput(t, 0, composeInput(t, appRoot, "", nil), "compose-project", "--service", "demo", "--app-root", appRoot)
	source, err := filepath.EvalSymlinks(filepath.Join(appRoot, "demo/compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var projected struct {
		Source   string `json:"source"`
		Model    []byte `json:"model"`
		Override []byte `json:"override"`
	}
	if err := json.Unmarshal([]byte(raw), &projected); err != nil {
		t.Fatal(raw, err)
	}
	if projected.Source != source {
		t.Fatalf("source = %q, want %q", projected.Source, source)
	}
	var model, override map[string]any
	if err := json.Unmarshal(projected.Model, &model); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(projected.Override, &override); err != nil {
		t.Fatal(err)
	}
	modelServices := model["services"].(map[string]any)
	if modelServices["web"].(map[string]any)["image"] != "example.invalid/web:1" ||
		modelServices["worker"].(map[string]any)["command"] != "/bin/worker --queue items" {
		t.Fatalf("unexpected provider model: %s", projected.Model)
	}
	networks, ok := override["networks"].(map[string]any)["nas_v2"].(map[string]any)
	if !ok || networks["external"] != true || networks["name"] != "nas-v2-demo" {
		t.Fatalf("unexpected external network declaration: %s", projected.Override)
	}
	services := override["services"].(map[string]any)
	web := services["web"].(map[string]any)
	worker := services["worker"].(map[string]any)
	for service, volumes := range map[string]map[string]any{"web": web, "worker": worker} {
		if volumes["privileged"] != false || volumes["read_only"] != true {
			t.Errorf("%s sandbox flags = %v", service, volumes)
		}
		if slices.ContainsFunc(volumes["networks"].([]any), func(value any) bool { return value != "nas_v2" }) {
			t.Errorf("%s joined unexpected networks: %v", service, volumes["networks"])
		}
		if volumes["pids_limit"] != float64(100) {
			t.Errorf("%s pids_limit = %v", service, volumes["pids_limit"])
		}
	}
	var tmpfsMounts, bindMounts int
	volumes, _ := web["volumes"].([]any)
	for _, volume := range volumes {
		mount := volume.(map[string]any)
		switch mount["type"] {
		case "bind":
			bindMounts++
			readonly := mount["read_only"] == true
			if mount["bind"].(map[string]any)["create_host_path"] != false {
				t.Fatalf("web bind mount = %v", mount)
			}
			if mount["target"] == "/srv/data" &&
				(mount["source"] != "/srv/nas/demo/data" || !readonly) {
				t.Fatalf("web storage bind mount = %v", mount)
			}
			if mount["target"] == "/run/token" &&
				(mount["source"] != "/run/nas-secrets/key" || !readonly) {
				t.Fatalf("web credential bind mount = %v", mount)
			}
		case "tmpfs":
			tmpfsMounts++
			if mount["target"] != "/cache" || mount["tmpfs"].(map[string]any)["size"] != float64(1073741824) {
				t.Fatalf("web tmpfs mount = %v", mount)
			}
		}
	}
	if bindMounts != 2 || tmpfsMounts != 1 {
		t.Fatalf("web volumes = %v", volumes)
	}
	for key, want := range map[string]any{"cpus": 0.5, "mem_reservation": "268435456", "mem_limit": "536870912", "pids_limit": float64(100)} {
		if web[key] != want {
			t.Fatalf("web %s = %v, want %v", key, web[key], want)
		}
	}
	if !slices.Contains(web["env_file"].([]any), "/run/nas-secrets/token") {
		t.Fatalf("web env_file = %v", web["env_file"])
	}
	if !slices.Contains(web["devices"].([]any), "nvidia.com/gpu=all") {
		t.Fatalf("web devices = %v", web["devices"])
	}
	if !slices.Contains(web["ports"].([]any), "8080:8080/tcp") || !slices.Contains(web["ports"].([]any), "6000-6010:6000-6010/udp") ||
		len(web["ports"].([]any)) != 2 {
		t.Fatalf("web ports = %v (identical listener must merge)", web["ports"])
	}
	if _, exposed := worker["ports"]; exposed {
		t.Fatalf("worker unexpectedly publishes ports: %v", worker["ports"])
	}
	if workerVolumes := len(worker["volumes"].([]any)); workerVolumes != 1 {
		t.Fatalf("worker volumes = %v", worker["volumes"])
	}
}

func TestComposeProjectCLIHostAndNoneNetworks(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        string
		networkMode any
	}{
		{name: "host", mode: "host", networkMode: "host"},
		{name: "none", mode: "none", networkMode: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appRoot := t.TempDir()
			packet := composeInput(t, appRoot, "", func(packet map[string]any) {
				service := packetService(packet, "demo")
				network := map[string]any{"mode": tc.mode}
				if tc.mode == "host" {
					// Host networking is the LAN: lanAccess must be asserted.
					network["lanAccess"] = true
				}
				service["network"] = network
				service["listeners"] = nil
				service["routes"] = nil
				service["storage"] = nil
				service["sandbox"] = nil
			})
			raw := projectionOutput(t, 0, packet, "compose-project", "--service", "demo", "--app-root", appRoot)
			var override struct {
				Override []byte `json:"override"`
			}
			if err := json.Unmarshal([]byte(raw), &override); err != nil {
				t.Fatal(raw, err)
			}
			var document map[string]any
			if err := json.Unmarshal(override.Override, &document); err != nil {
				t.Fatal(err)
			}
			if _, declared := document["networks"]; declared {
				t.Fatalf("unexpected networks key: %s", override.Override)
			}
			services := document["services"].(map[string]any)
			for name, value := range services {
				if value.(map[string]any)["network_mode"] != tc.networkMode {
					t.Fatalf("%s network_mode = %v", name, value.(map[string]any)["network_mode"])
				}
			}
		})
	}
}

func TestComposeProjectCLIRejections(t *testing.T) {
	defaultArgs := func(appRoot string) []string {
		return []string{"compose-project", "--service", "demo", "--app-root", appRoot}
	}
	for _, tc := range []struct {
		name     string
		relative string
		yaml     string
		mutate   func(packet map[string]any)
		args     func(appRoot string) []string
		input    string
		status   int
		want     string
	}{
		{name: "unknown service", args: func(appRoot string) []string {
			return []string{"compose-project", "--service", "other", "--app-root", appRoot}
		}, want: `service "other" is not a Compose runtime`},
		{name: "missing service flag", args: func(appRoot string) []string {
			return []string{"compose-project", "--app-root", appRoot}
		}, want: `service "" is not a Compose runtime`},
		{name: "job workload", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["workload"] = map[string]any{"kind": "job"}
		}, want: `Compose service "demo" currently supports daemon workloads only`},
		{name: "unsupported extension", relative: "demo/compose.json", yaml: "{}",
			want: `Compose service "demo" source must be a YAML file`},
		{name: "escape app root", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["runtime"].(map[string]any)["source"] = "/tmp/elsewhere/compose.yaml"
		}, want: `Compose service "demo" source must exist beneath its managed app root`},
		{name: "empty services", yaml: "services: {}\n", want: `must define a non-empty services mapping`},
		{name: "invalid service definition", yaml: "services:\n  web: notamap\n", want: `contains an invalid service definition`},
		{name: "valueless environment list", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    environment: [FOO]\n",
			want: `has a valueless environment entry "FOO"`},
		{name: "valueless environment mapping", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    environment:\n      FOO:\n",
			want: `has a valueless environment entry "FOO"`},
		{name: "include", yaml: "include: [other.yaml]\nservices:\n  web:\n    image: example.invalid/web:1\n",
			want: `uses include files which cannot be validated before provider invocation`},
		{name: "interpolation", yaml: "services:\n  web:\n    image: ${TAG}\n",
			want: "uses interpolation, which Podlet import does not support"},
		{name: "env file", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    env_file: secrets.env\n",
			want: "uses an external env_file which cannot be validated before provider invocation"},
		{name: "extends file", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    extends:\n      file: base.yaml\n      service: base\n",
			want: "uses an external extends file which cannot be validated before provider invocation"},
		{name: "command interpolation", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    command: echo $HOME\n",
			want: "uses interpolation, which Podlet import does not support"},
		{name: "malformed command quoting", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    command: \"echo 'x\"\n",
			want: `malformed command quoting`},
		{name: "strict writable paths", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["sandbox"] = map[string]any{"mode": "strict", "writablePaths": []any{"/srv/extra"}}
		}, want: "strict sandbox writablePaths must use explicit storage or tmpfs attachments"},
		{name: "strict conflicting field", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    privileged: true\n  worker:\n    image: example.invalid/worker:1\n",
			want: "declares security fields that conflict with V2 strict sandboxing: privileged"},
		{name: "strict host volume", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    volumes: [\"/host/data:/data\"]\n  worker:\n    image: example.invalid/worker:1\n",
			want: "declares host volume"},
		{name: "relative tmpfs", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["sandbox"] = map[string]any{"mode": "strict", "tmpfs": []any{map[string]any{"path": "cache"}}}
		}, want: "Compose tmpfs path must be an absolute safe path"},
		{name: "missing storage resource", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["storage"] = []any{map[string]any{"resource": "nope", "mountPath": "/srv/data", "target": "web"}}
		}, want: `compiled storage resource "nope" is missing`},
		{name: "missing storage target", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["storage"] = []any{map[string]any{"resource": "data", "mountPath": "/srv/data", "target": "worker2"}}
		}, want: `Compose attachment target "worker2" does not exist in the Compose source`},
		{name: "relative mount path", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["storage"] = []any{map[string]any{"resource": "data", "mountPath": "srv/data", "target": "web"}}
		}, want: "Compose bind target must be an absolute safe path"},
		{name: "duplicate mount target", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["storage"] = []any{
				map[string]any{"resource": "data", "mountPath": "/srv/data", "target": "web"},
				map[string]any{"resource": "data", "mountPath": "/srv/data", "target": "web"},
			}
		}, want: `duplicate mount target "/srv/data" for container "web"`},
		{name: "missing credential", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["credentials"] = []any{map[string]any{"credential": "nope", "use": "environment-file", "target": "web"}}
		}, want: `compiled credential "nope" is missing`},
		{name: "optional credential", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["credentials"] = []any{map[string]any{"credential": "token", "use": "environment-file", "target": "web"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token", "required": false}}
		}, want: `optional Compose credential "token" is not representable`},
		{name: "native-reference credential", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["credentials"] = []any{map[string]any{"credential": "token", "use": "native-reference", "target": "web"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token"}}
		}, want: `Compose credential use "native-reference" is not implemented`},
		{name: "file credential without mount path", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["credentials"] = []any{map[string]any{"credential": "token", "use": "file", "target": "web"}}
			packet["credentials"] = map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token"}}
		}, want: "Compose file credentials require mountPath"},
		{name: "accelerator unresolved", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["resources"] = map[string]any{
				"accelerators": []any{map[string]any{"mode": "passthrough", "device": "/dev/dri/card0", "target": "web"}},
			}
		}, want: `has an unresolved GPU request`},
		{name: "accelerator selector", mutate: func(packet map[string]any) {
			packetService(packet, "demo")["resources"] = map[string]any{
				"accelerators": []any{map[string]any{"mode": "shared", "device": "gpu0", "target": "web"}},
			}
		}, want: "neither a device path nor CDI selector"},
		{name: "listener without runtime target", mutate: func(packet map[string]any) {
			withIsolatedNetwork(packet, "demo")["listeners"].(map[string]any)["http"].(map[string]any)["runtimeTarget"] = nil
		}, want: `isolated Compose listener "http" for service "demo" requires runtimeTarget`},
		{name: "listener protocol", mutate: func(packet map[string]any) {
			withIsolatedNetwork(packet, "demo")["listeners"].(map[string]any)["http"].(map[string]any)["protocol"] = "sctp"
		}, want: `isolated Compose listener "http" is invalid`},
		{name: "conflicting publications", mutate: func(packet map[string]any) {
			service := withIsolatedNetwork(packet, "demo")
			service["listeners"].(map[string]any)["admin"] = map[string]any{
				"protocol": "tcp", "runtimeTarget": "worker",
				"exposure": map[string]any{"port": 8080},
			}
		}, want: `conflicts with an existing tcp/8080 publication`},
		{name: "route unix socket", mutate: func(packet map[string]any) {
			route := withIsolatedNetwork(packet, "demo")["routes"].(map[string]any)["ui"].(map[string]any)
			route["target"] = map[string]any{"type": "unix-http", "socket": "/run/demo.sock"}
		}, want: `isolated Compose route "ui" cannot target a host Unix socket`},
		{name: "route non-loopback host", mutate: func(packet map[string]any) {
			route := withIsolatedNetwork(packet, "demo")["routes"].(map[string]any)["ui"].(map[string]any)
			route["target"].(map[string]any)["host"] = "0.0.0.0"
		}, want: `isolated Compose route "ui" must use a loopback host target`},
		{name: "source declares ports", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    ports: [\"80:80\"]\n  worker:\n    image: example.invalid/worker:1\n",
			want: "declares V2-owned network fields: ports"},
		{name: "host with restrictions", mutate: func(packet map[string]any) {
			service := withIsolatedNetwork(packet, "demo")
			service["network"] = map[string]any{"mode": "host", "outboundDefault": "deny"}
			service["listeners"] = nil
			service["routes"] = nil
		}, want: `host networking cannot enforce the requested restrictions`},
		{name: "none with listeners", mutate: func(packet map[string]any) {
			service := withIsolatedNetwork(packet, "demo")
			service["network"] = map[string]any{"mode": "none"}
		}, want: "network mode none cannot expose routes/listeners"},
		{name: "unsupported network mode", mutate: func(packet map[string]any) {
			service := withIsolatedNetwork(packet, "demo")
			service["network"] = map[string]any{"mode": "bridged"}
			service["listeners"] = nil
			service["routes"] = nil
		}, want: `unsupported network mode "bridged"`},
		{name: "invalid stdin", input: "not-json", want: "invalid character"},
		{name: "relative app root", args: func(appRoot string) []string {
			return []string{"compose-project", "--service", "demo", "--app-root", "relative"}
		}, want: "managed application root must be an absolute safe path"},
		{name: "invalid environment entry", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    environment:\n      - [1, 2]\n",
			want: "has an invalid environment entry"},
		{name: "invalid environment mapping", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    environment: 5\n",
			want: "has an invalid environment mapping"},
		{name: "quoted command interpolation", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    command: 'run \"$TAG\"'\n",
			want: "uses interpolation, which Podlet import does not support"},
		{name: "relative storage resource", mutate: func(packet map[string]any) {
			packet["storageResources"] = map[string]any{"data": map[string]any{"path": "srv/data"}}
		}, want: "Compose bind source must be an absolute safe path"},
		{name: "listener range with target port", mutate: func(packet map[string]any) {
			listener := withIsolatedNetwork(packet, "demo")["listeners"].(map[string]any)["http"].(map[string]any)
			listener["exposure"] = map[string]any{"start": 6000, "end": 6010}
			listener["targetPort"] = 6001
		}, want: `isolated Compose listener "http" has an invalid port range`},
		{name: "route missing runtime target", mutate: func(packet map[string]any) {
			route := withIsolatedNetwork(packet, "demo")["routes"].(map[string]any)["ui"].(map[string]any)
			route["runtimeTarget"] = "nope"
		}, want: `isolated Compose route "ui" runtimeTarget "nope" does not exist in the Compose source`},
		{name: "route publication conflict", mutate: func(packet map[string]any) {
			routes := withIsolatedNetwork(packet, "demo")["routes"].(map[string]any)
			routes["alt"] = map[string]any{
				"runtimeTarget": "worker",
				"target":        map[string]any{"type": "http", "host": "127.0.0.1", "port": 8443},
			}
			routes["direct"] = map[string]any{
				"runtimeTarget": "web",
				"target":        map[string]any{"type": "http", "host": "127.0.0.1", "port": 8443},
			}
		}, want: `conflicts with an existing tcp/8443 publication`},
		{name: "strict host volume mapping", yaml: "services:\n  web:\n    image: example.invalid/web:1\n    volumes:\n      - {type: bind, source: /host/x, target: /data}\n  worker:\n    image: example.invalid/worker:1\n",
			want: "declares host volume map[source:/host/x"},
		{name: "unknown flag", args: func(appRoot string) []string {
			return []string{"compose-project", "--bogus"}
		}, status: 2, want: "flag provided but not defined"},
		{name: "trailing argument", args: func(appRoot string) []string {
			return []string{"compose-project", "--service", "demo", "--app-root", appRoot, "extra"}
		}, status: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appRoot := t.TempDir()
			input := tc.input
			if input == "" {
				input = composeInput(t, appRoot, tc.yaml, tc.mutate)
			}
			args := tc.args
			if args == nil {
				args = defaultArgs
			}
			status := tc.status
			if status == 0 && tc.want != "" {
				// Projection rejections exit 1; only flag parsing exits 2.
				status = 1
			}
			if tc.relative != "" {
				// Point the runtime at the alternative fixture path.
				input = composeInput(t, appRoot, tc.yaml, func(packet map[string]any) {
					packetService(packet, "demo")["runtime"].(map[string]any)["source"] = filepath.Join(appRoot, tc.relative)
					if tc.mutate != nil {
						tc.mutate(packet)
					}
				})
			}
			runtimeProjectionStatus(t, status, input, tc.want, args(appRoot)...)
		})
	}
}

func TestCPUQuotaProjections(t *testing.T) {
	for _, percent := range []float64{0.0000123, 0.1, 33.33333333333333, 50, 125, 800} {
		resources := sessionResources{CPUQuotaPercent: &percent}
		want := strconv.FormatFloat(percent/100, 'g', 12, 64)
		args, err := resources.args()
		if err != nil || !slices.Equal(args, []string{"--cpus", want}) {
			t.Fatalf("session quota %v: %v, %v", percent, args, err)
		}
		if lines := quadletResourceLines(resources); !slices.Equal(lines, []string{"PodmanArgs=--cpus=" + want}) {
			t.Fatalf("quadlet quota %v: %v", percent, lines)
		}
		builder := composeOverride{source: map[string]map[string]any{"web": {}}, overrides: map[string]map[string]any{}}
		builder.resources(resources)
		raw, err := json.Marshal(builder.overrides["web"]["cpus"])
		var cpus float64
		if err != nil || json.Unmarshal(raw, &cpus) != nil || cpus != percent/100 {
			t.Fatalf("compose quota %v: %s, %v", percent, raw, err)
		}
	}
}
