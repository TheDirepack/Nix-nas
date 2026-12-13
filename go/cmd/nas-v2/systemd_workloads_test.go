package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

func TestManagedTimersCarryTheProtectedScope(t *testing.T) {
	var schedule systemdSchedule
	schedule.Calendar = sp("daily")
	managed, content, err := renderProjectionTimer("job", "nas-v2-job.service", 0, schedule, true)
	if err != nil {
		t.Fatal(err)
	}
	if managed != "nas-v2-timer-job-0.timer" {
		t.Fatalf("timer name = %q", managed)
	}
	rendered := strings.SplitN(string(content), "[Timer]", 2)[0]
	for _, line := range protectedStackLines {
		if !slices.Contains(strings.Split(rendered, "\n"), line) {
			t.Errorf("managed timer omitted %q:\n%s", line, rendered)
		}
	}
	// No V2 owner restores an unmanaged timer after unlock, so it keeps its
	// NixOS lifecycle.
	_, content, err = renderProjectionTimer("job", "nas-v2-job.service", 0, schedule, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.SplitN(string(content), "[Timer]", 2)[0]; strings.Contains(got, "PartOf=") ||
		strings.Contains(got, "ConditionPathExists=") {
		t.Errorf("unmanaged timer gained the protected scope:\n%s", content)
	}
}

func TestActivationSocketsCarryTheProtectedScope(t *testing.T) {
	var input activationInput
	input.Service, input.Owner = "demo-web", "nas-v2-demo.service"
	input.IdleSeconds = 90
	input.RouteIDs = map[string]json.RawMessage{"root": nil}
	var route caddyRoute
	route.Service, route.Route = "demo-web", "root"
	route.Target.Type, route.Target.Host, route.Target.Port = "http", "127.0.0.1", 8080
	input.DerivedRoutes = []caddyRoute{route}
	units, err := projectActivation(input, "/usr/bin/systemctl")
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != 1 {
		t.Fatalf("units = %+v", units)
	}
	// A listening socket would otherwise accept requests and start the owner's
	// dependencies while locked; it stops and gates like its owner.
	socket := strings.SplitN(units[0].Socket, "[Socket]", 2)[0]
	for _, line := range protectedStackLines {
		if !slices.Contains(strings.Split(socket, "\n"), line) {
			t.Errorf("activation socket omitted %q:\n%s", line, units[0].Socket)
		}
	}
}

func TestExecDescriptorLoadsAsACredential(t *testing.T) {
	var service systemdService
	service.Workload.Kind = "daemon"
	service.Runtime.Type = "exec"
	service.Runtime.Command = []string{"/bin/sh", "-c"}
	service.Runtime.Identity.Mode = "dynamic"
	var unit []string
	rendered, _, err := renderProcessUnit("demo", service, unit, nil,
		systemdProjectionOptions{runner: "/run/nas-v2/bin/nas-v2"},
		"/run/nas-control/systemd/descriptors/demo.exec.json")
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered)
	// Sealed generations are unreadable to the workload identity, so systemd
	// loads the descriptor as root; LoadCredential= does not unquote its value.
	credential := "LoadCredential=" + execDescriptorCredential + ":/run/nas-control/systemd/descriptors/demo.exec.json"
	if !slices.Contains(strings.Split(text, "\n"), credential) {
		t.Errorf("exec unit omitted %q:\n%s", credential, text)
	}
	var execStart string
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(line, "ExecStart=") {
			execStart = line
		}
	}
	if !strings.HasSuffix(execStart, " --config %d/"+execDescriptorCredential) {
		t.Errorf("ExecStart did not point at the credential: %q", execStart)
	}
	if strings.Contains(execStart, "descriptors/demo.exec.json") {
		t.Errorf("ExecStart still names the generation path: %q", execStart)
	}
}

func sp(value string) *string { return &value }

// protectedScopeFixture compiles a desired document covering every generated
// workload adapter, so the protected stop and unlock scope can be checked where
// each unit is actually rendered.
func protectedScopeFixture(t *testing.T) (string, systemdProjection) {
	t.Helper()
	schema, err := loadOfflineSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	appRoot := filepath.Join(root, "apps")
	if err := os.MkdirAll(filepath.Join(appRoot, "agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appRoot, "script"), 0o700); err != nil {
		t.Fatal(err)
	}
	document, err := v2spec.Parse(fmt.Appendf(nil, `
schemaVersion: 3
storageResources:
  workspace:
    path: %[1]s/apps
    pathTemplate: %[1]s/apps/{instance}
    scope: instance
    stateClass: authoritative
services:
  agent:
    name: Exec daemon
    workload: {kind: daemon, activation: persistent}
    runtime: {type: exec, command: ["/bin/true"]}
  script:
    name: Python daemon
    workload: {kind: daemon, activation: persistent}
    runtime: {type: python, entrypoint: {module: "http.server"}}
  native:
    name: Native daemon
    workload: {kind: daemon, activation: persistent}
    runtime: {type: systemd, unit: native.service}
    resources: {memoryHighBytes: 4096}
  box:
    name: OCI daemon
    workload: {kind: daemon, activation: persistent}
    runtime: {type: oci, image: example.invalid/box:1}
  job:
    name: Scheduled job
    workload: {kind: job, schedules: [{calendar: daily}]}
    runtime: {type: exec, command: ["/bin/true"]}
`, root))
	if err != nil {
		t.Fatal(err)
	}
	effective, err := schema.Compile(document, nil)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "systemd")
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := projectSystemd(t.Context(), raw, systemdProjectionOptions{
		output: output, appRoot: appRoot, runner: "/run/nas-v2/bin/nas-v2",
		systemctl: "/usr/bin/systemctl", uv: "/run/current-system/sw/bin/uv",
		virsh: "/run/current-system/sw/bin/virsh",
	})
	if err != nil {
		t.Fatal(err)
	}
	return output, projection
}

func unitSection(text, section string) string {
	head, _, _ := strings.Cut(text, section)
	return strings.Join(strings.Split(head, "\n")[1:], "\n")
}

func assertProtectedScope(t *testing.T, label, text string) {
	t.Helper()
	for _, line := range protectedStackLines {
		if !slices.Contains(strings.Split(text, "\n"), line) {
			t.Errorf("%s omitted %q:\n%s", label, line, text)
		}
	}
}

func TestGeneratedOwnersTimersAndQuadletCarryTheProtectedScope(t *testing.T) {
	output, projection := protectedScopeFixture(t)
	for _, unit := range []string{"nas-v2-agent.service", "nas-v2-script.service"} {
		text := string(projection.Files[filepath.Join(output, "units", unit)])
		assertProtectedScope(t, unit, unitSection(text, "[Service]"))
	}
	timer := string(projection.Files[filepath.Join(output, "units", "nas-v2-timer-job-0.timer")])
	assertProtectedScope(t, "managed timer", unitSection(timer, "[Timer]"))
	container := string(projection.Files[filepath.Join(output, "quadlet", "nas-v2-box.container")])
	assertProtectedScope(t, "quadlet workload", unitSection(container, "[Container]"))
}

func TestNativeUnitsKeepTheirNixOSLifecycleDeclarations(t *testing.T) {
	output, projection := protectedScopeFixture(t)
	// NixOS owns native units' lifecycle declarations; V2 adds only explicit
	// drop-in policy, so a protected start or stop must never be grafted on.
	dropin := string(projection.Files[filepath.Join(output, "units", "native.service.d/50-nas-v2.conf")])
	if strings.Contains(dropin, "PartOf=") || strings.Contains(dropin, "ConditionPathExists=") {
		t.Fatalf("native drop-in gained the protected scope:\n%s", dropin)
	}
	if !strings.Contains(dropin, "MemoryHigh=4096") {
		t.Fatalf("native drop-in lost its resource policy:\n%s", dropin)
	}
}

func TestVMUnitCarriesTheProtectedScope(t *testing.T) {
	root := t.TempDir()
	appRoot := filepath.Join(root, "apps")
	serviceRoot := filepath.Join(appRoot, "demo")
	if err := os.MkdirAll(serviceRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(serviceRoot, "domain.xml")
	if err := os.WriteFile(source, []byte(`<domain type="kvm">
  <name>demo-vm</name>
  <memory unit="MiB">1024</memory>
  <vcpu>2</vcpu>
  <os><type arch="x86_64">hvm</type></os>
  <devices><disk type="file" device="disk"/></devices>
</domain>
`), 0o600); err != nil {
		t.Fatal(err)
	}
	projector := systemdProjector{
		options: systemdProjectionOptions{
			output: filepath.Join(root, "systemd"), appRoot: appRoot,
			runner: "/run/nas-v2/bin/nas-v2", virsh: "/run/current-system/sw/bin/virsh",
		},
		files: map[string][]byte{}, links: map[string]string{}, quadletLinks: map[string]string{},
		readiness: map[string]string{}, fingerprints: map[string]string{},
		owned: reconcileSet{}, start: reconcileSet{}, stop: reconcileSet{}, protected: reconcileSet{},
	}
	projector.vm.Services = map[string]vmProjectService{
		"demo": {
			Runtime:  struct{ Type, Source string }{Type: "vm", Source: source},
			Workload: struct{ Kind string }{Kind: "daemon"},
			Sandbox:  struct{ Mode string }{Mode: "inherit"},
		},
	}
	if _, err := projector.vmUnit("demo", "nas-v2-demo.service", "Description=Demo VM", nil); err != nil {
		t.Fatal(err)
	}
	rendered := string(projector.files[filepath.Join(projector.options.output, "units", "nas-v2-demo.service")])
	assertProtectedScope(t, "VM workload", unitSection(rendered, "[Service]"))
}
