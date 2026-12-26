package projection

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

// pythonFixture writes files below the source directory of service "demo".
func pythonFixture(t *testing.T, files ...string) (appRoot, directory string) {
	t.Helper()
	appRoot = t.TempDir()
	directory = filepath.Join(appRoot, "demo", "src")
	for _, name := range append([]string{"demo.py"}, files...) {
		path := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return appRoot, directory
}

func TestApplicationsCannotDefineOneUnitTwice(t *testing.T) {
	appRoot, directory := pythonFixture(t)
	builds := strings.NewReplacer("SOURCE", directory).Replace(`{"services":{
		"demo":{"name":"Demo","runtime":{"type":"python","image":"python:3-slim","source":"SOURCE","uid":1500,"gid":1500,"entrypoint":{"module":"demo"}},"workload":{"kind":"daemon"}},
		"demo-build":{"name":"Other","runtime":{"type":"oci","image":"example"},"workload":{"kind":"daemon"}}},
		"derived":{"runtime":{"demo":{"ownerUnit":"nas-v2-demo.service"},"demo-build":{"ownerUnit":"nas-v2-demo-build.service"}}}}`)
	// The gate would stand before the container and take its name.
	gates := `{"services":{
		"demo":{"name":"Demo","runtime":{"type":"oci","image":"example"},"workload":{"kind":"daemon","activation":"persistent"},"readiness":{"probes":[{"type":"systemd"}]}},
		"ready-demo":{"name":"Other","runtime":{"type":"oci","image":"example"},"workload":{"kind":"daemon"}}},
		"derived":{"runtime":{"demo":{"ownerUnit":"nas-v2-demo.service"},"ready-demo":{"ownerUnit":"nas-v2-ready-demo.service"}}}}`
	for unit, input := range map[string]string{"nas-v2-demo-build.service": builds, "nas-v2-ready-demo.service": gates} {
		options := Options{Output: t.TempDir(), AppRoot: appRoot, Runner: "/bin/nas-v2", Systemctl: "/bin/systemctl"}
		if _, err := ProjectSystemd([]byte(input), options); err == nil || !strings.Contains(err.Error(), "define the unit "+unit) {
			t.Errorf("%s: error = %v", unit, err)
		}
		skipped := ""
		options.Output = t.TempDir()
		options.Tolerated = func(id string) bool { skipped = id; return true }
		if _, err := ProjectSystemd([]byte(input), options); err != nil || skipped == "demo" {
			t.Errorf("%s: tolerant projection skipped %q: %v", unit, skipped, err)
		}
	}
}

func TestReconcileRefusesApplianceUnits(t *testing.T) {
	for unit, want := range map[string]bool{
		"demo.service": true, "authentik.service": false, "nas-v2-demo.service": true,
		"sshd.service": false, "caddy.service": false, "nas-protected-services.target": false, "systemd-logind.service": false,
	} {
		if unitplan.Ownable(unit) != want {
			t.Errorf("reconcileOwnable(%q) = %v", unit, !want)
		}
	}
	for _, field := range []string{"ownedUnits", "startUnits", "stopUnits", "readinessUnits"} {
		lifecycle := unitplan.Lifecycle{}
		switch field {
		case "ownedUnits":
			lifecycle.OwnedUnits = []string{"sshd.service"}
		case "startUnits":
			lifecycle.StartUnits = []string{"caddy.service"}
		case "stopUnits":
			lifecycle.StopUnits = []string{"nas-unlock-api.service"}
		default:
			lifecycle.ReadinessUnits = []string{"firewalld.service"}
		}
		if _, err := lifecycle.Sets(); err == nil {
			t.Errorf("%s named an appliance unit", field)
		}
	}
	if _, err := (unitplan.Lifecycle{Fingerprints: map[string]string{"sshd.service": "x"}}).Sets(); err == nil {
		t.Error("fingerprint named an appliance unit")
	}
	if _, err := (unitplan.Lifecycle{ReadinessOwners: map[string]string{"nas-v2-ready-demo.service": "sshd.service"}}).Sets(); err == nil {
		t.Error("readiness owner named an appliance unit")
	}
	projector := systemdProjector{}
	projector.effective.Derived.Runtime = map[string]struct{ OwnerUnit string }{"demo": {"sshd.service"}, "ok": {"demo.service"}}
	if _, err := projector.owner("demo"); err == nil {
		t.Error("projection owner was an appliance unit")
	}
	if owner, err := projector.owner("ok"); err != nil || owner != "demo.service" {
		t.Errorf("owner = %q, %v", owner, err)
	}
}

func TestProjectionRejectsDuplicateSystemdAndQuadletDestinations(t *testing.T) {
	for _, target := range []string{"example.service", "example.container"} {
		t.Run(target, func(t *testing.T) {
			projector := systemdProjector{
				files:        map[string][]byte{},
				links:        map[string]string{},
				quadletLinks: map[string]string{},
			}
			quadlet := strings.HasSuffix(target, ".container")
			if err := projector.link(target, []byte("first projection"), quadlet); err != nil {
				t.Fatal(err)
			}
			if err := projector.link(target, []byte("second projection"), quadlet); err == nil {
				t.Fatal("duplicate generated destination was accepted")
			}
			for _, contents := range projector.files {
				if string(contents) != "first projection" {
					t.Fatalf("duplicate replaced original output: %s", contents)
				}
			}
		})
	}
}

// protectedScopeFixture compiles a desired document covering every generated
// workload adapter, so the protected stop and unlock scope can be checked where
// each unit is actually rendered.
func protectedScopeFixture(t *testing.T) (string, Systemd) {
	t.Helper()
	schema, err := compiler.LoadSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	appRoot := filepath.Join(root, "apps")
	document, err := appspec.Parse(fmt.Appendf(nil, `
schemaVersion: 3
storageResources:
  workspace:
    path: %[1]s/apps
    pathTemplate: %[1]s/apps/{instance}
    scope: instance
    stateClass: authoritative
services:
  native:
    name: Native daemon
    workload: {kind: daemon, activation: persistent}
    runtime: {type: systemd, unit: native.service}
    resources: {memoryHighBytes: 4096}
    readiness: {probes: [{type: systemd}]}
  box:
    name: OCI daemon
    workload: {kind: daemon, activation: persistent}
    runtime: {type: oci, image: example.invalid/box:1}
  job:
    name: Scheduled job
    workload: {kind: job, schedules: [{calendar: daily}]}
    runtime: {type: oci, image: example.invalid/job:1}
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
	projection, err := ProjectSystemd(raw, Options{
		Output: output, AppRoot: appRoot, Runner: "/run/nas-v2/bin/nas-v2",
		Systemctl: "/usr/bin/systemctl",
		Virsh:     "/run/current-system/sw/bin/virsh",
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

func TestGeneratedTimersAndQuadletCarryTheProtectedScope(t *testing.T) {
	output, projection := protectedScopeFixture(t)
	timer := string(projection.Files[filepath.Join(output, "units", "nas-v2-timer-job-0.timer")])
	assertProtectedScope(t, "managed timer", unitSection(timer, "[Timer]"))
	container := string(projection.Files[filepath.Join(output, "quadlet", "nas-v2-box.container")])
	assertProtectedScope(t, "quadlet workload", unitSection(container, "[Container]"))
}

// The status reads the last run of a gate and of a job, which systemd forgets
// unless a loaded unit names them. A native gate has no other unit that does.
func TestSystemdRemembersTheRunsThatTheStatusReads(t *testing.T) {
	output, projection := protectedScopeFixture(t)
	dropin := string(projection.Files[filepath.Join(output, "units", "nas-protected-services.target.d/50-nas-v2.conf")])
	if !strings.Contains(dropin, "\nPropagatesReloadTo=nas-v2-job.service nas-v2-ready-native.service\n") {
		t.Fatalf("the results are lost:\n%s", dropin)
	}
	if !strings.Contains(dropin, "\nWants=nas-v2-box.service\n") {
		t.Fatalf("a job or a native application starts with the target:\n%s", dropin)
	}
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
  <name>demo</name>
  <memory unit="MiB">1024</memory>
  <vcpu>2</vcpu>
  <os><type arch="x86_64">hvm</type></os>
  <devices><disk type="file" device="disk"/></devices>
</domain>
`), 0o600); err != nil {
		t.Fatal(err)
	}
	projector := systemdProjector{
		options: Options{
			Output: filepath.Join(root, "systemd"), AppRoot: appRoot,
			Runner: "/run/nas-v2/bin/nas-v2", Virsh: "/run/current-system/sw/bin/virsh",
		},
		files: map[string][]byte{}, links: map[string]string{}, quadletLinks: map[string]string{},
		readiness: map[string]string{}, fingerprints: map[string]string{},
		owned: unitplan.Set{}, start: unitplan.Set{}, stop: unitplan.Set{}, protected: unitplan.Set{}, remembered: unitplan.Set{},
	}
	if err := json.Unmarshal([]byte(`{"services":{"demo":{"runtime":{"type":"vm","source":`+strconv.Quote(source)+`},
		"workload":{"kind":"daemon"},"sandbox":{"mode":"inherit"}}}}`), &projector.vm); err != nil {
		t.Fatal(err)
	}
	if _, err := projector.vmUnit("demo", "nas-v2-demo.service", "Description=Demo VM", nil); err != nil {
		t.Fatal(err)
	}
	rendered := string(projector.files[filepath.Join(projector.options.Output, "units", "nas-v2-demo.service")])
	assertProtectedScope(t, "VM workload", unitSection(rendered, "[Service]"))
}

func assertProtectedScope(t *testing.T, label, text string) {
	t.Helper()
	for _, line := range unittext.ProtectedLines {
		if !slices.Contains(strings.Split(text, "\n"), line) {
			t.Errorf("%s omitted %q:\n%s", label, line, text)
		}
	}
}
