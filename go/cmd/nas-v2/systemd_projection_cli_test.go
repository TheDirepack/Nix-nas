package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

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

// systemdProjectionSpec exercises every runtime family the compiler emits:
// exec and python daemons, a disabled systemd unit, an on-demand OCI service
// with readiness and a route, a scheduled job with two timers, and a session.
const systemdProjectionSpec = `
schemaVersion: 3
storageResources:
  media:
    path: /srv/media
    stateClass: authoritative
    capabilities: [read, write]
    backup: {enabled: true}
  cache:
    path: /srv/cache
    stateClass: cache
    capabilities: [read, write]
credentials:
  api-key:
    path: /run/nas-secrets/api-key
    required: true
  optional-token:
    path: /run/nas-secrets/optional-token
    required: false
networkProfiles:
  isolated-deny:
    mode: isolated
    outboundDefault: deny
services:
  heartbeat:
    name: Heartbeat
    workload: {kind: daemon}
    runtime:
      type: exec
      command: [/usr/local/bin/heartbeat, "--fast"]
      environment: {LOG_LEVEL: debug}
      identity: {mode: existing, user: heartbeat, group: heartbeat}
      restart: on-failure
    readiness:
      timeoutSeconds: 30
      probes: [{type: tcp, host: 127.0.0.1, port: 8080}]
    storage:
      - {resource: media, mountPath: /media, access: read}
    credentials:
      - {credential: api-key, use: environment-file}
    sandbox:
      mode: strict
      writablePaths: [/var/lib/heartbeat]
    dependencies:
      - {service: report, condition: completed}
  report:
    name: Nightly report
    workload:
      kind: job
      schedules:
        - {calendar: "Mon..Fri 06:30", randomizedDelaySeconds: 300, persistent: false}
        - {intervalSeconds: 900}
    runtime:
      type: python
      entrypoint: {module: report.main, args: [--fast]}
      interpreter: /usr/bin/python3
    dependencies:
      - {service: web, condition: ready}
  legacy-proxy:
    name: Legacy proxy
    enabled: false
    workload: {kind: daemon}
    runtime: {type: systemd, unit: legacy-proxy.service}
    readiness:
      timeoutSeconds: 45
      probes: [{type: systemd}]
  web:
    name: Web
    workload: {kind: daemon, activation: on-demand, idleSeconds: 300}
    runtime: {type: oci, image: example.invalid/web:1, pull: missing}
    network:
      mode: isolated
      outboundDefault: deny
    storage:
      - {resource: cache, mountPath: /cache, access: write}
    readiness:
      timeoutSeconds: 25
      probes: [{type: http, url: "http://127.0.0.1:8080/healthz"}]
    routes:
      main:
        target: {type: http, port: 8080}
        exposure: {type: path, paths: ["/web"]}
        auth: {mode: identity, capability: access}
        portal: {visible: true, title: Web, order: 1}
  agent:
    name: Agent session
    workload: {kind: session}
    runtime: {type: oci, image: example.invalid/agent:1}
    storage:
      - {resource: media, mountPath: /workspace, access: write}
`

func compiledSystemdEffective(t *testing.T) []byte {
	t.Helper()
	schema, err := loadOfflineSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := v2spec.Parse([]byte(systemdProjectionSpec))
	if err != nil {
		t.Fatal(err)
	}
	effective, err := schema.Compile(document, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// runSystemdProjectionFixture compiles fixture and runs the CLI against a
// fresh output root and application root. The python job requires its app
// directory to exist.
func runSystemdProjectionFixture(t *testing.T, input []byte) (systemdProjection, string, string) {
	t.Helper()
	root := t.TempDir()
	appRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(appRoot, "report"), 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"systemd-project", "--output-dir", root, "--app-root", appRoot,
		"--runner", "/usr/bin/nas-v2", "--systemctl", "/usr/bin/systemctl",
		"--uv", "/usr/bin/uv", "--virsh", "/usr/bin/virsh", "--podman", "/usr/bin/podman"}
	raw := projectionOutput(t, 0, string(input), args...)
	var projection systemdProjection
	if err := json.Unmarshal([]byte(raw), &projection); err != nil {
		t.Fatal(err)
	}
	return projection, root, appRoot
}

func requireFileContains(t *testing.T, files map[string][]byte, root, relative string, parts ...string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	data, ok := files[path]
	if !ok {
		t.Fatalf("projection is missing %s; files: %v", path, slices.Sorted(maps.Keys(files)))
	}
	for _, part := range parts {
		if !strings.Contains(string(data), part) {
			t.Errorf("%s does not contain %q:\n%s", path, part, data)
		}
	}
	return string(data)
}

func linkTargets(links []reconcileLink) []string {
	targets := make([]string, 0, len(links))
	for _, link := range links {
		targets = append(targets, link.Target)
	}
	return targets
}

func TestSystemdProjectionCLI(t *testing.T) {
	projection, root, appRoot := runSystemdProjectionFixture(t, compiledSystemdEffective(t))
	files := projection.Files

	// Exec runtime: resolved argv, existing-identity directives, environment,
	// strict sandbox, attachments, and Requires on the dependency owner.
	requireFileContains(t, files, root, "units/nas-v2-heartbeat.service",
		"Type=simple",
		"ExecStart=\"/usr/bin/nas-v2\" exec-runner --config ",
		"User=heartbeat", "Group=heartbeat",
		"Environment=\"LOG_LEVEL=debug\"",
		"PrivateTmp=yes", "ProtectHome=yes", "NoNewPrivileges=yes", "ProtectSystem=strict",
		"ReadWritePaths=\"/var/lib/heartbeat\"",
		"BindReadOnlyPaths=\"/srv/media\":\"/media\"",
		"EnvironmentFile=/run/nas-secrets/api-key",
		"Requires=nas-v2-report.service", "After=nas-v2-report.service",
		"Restart=on-failure")
	requireFileContains(t, files, root, "descriptors/heartbeat.exec.json", `"/usr/local/bin/heartbeat"`, `"--fast"`)

	// Exec readiness gate: owner reference, TimeoutStartSec = timeout+10.
	requireFileContains(t, files, root, "units/nas-v2-ready-heartbeat.service",
		"Description=Managed Services V2 readiness gate for heartbeat",
		"Requires=nas-v2-heartbeat.service", "After=nas-v2-heartbeat.service", "PartOf=nas-v2-heartbeat.service",
		"TimeoutStartSec=40",
		"--systemctl \"/usr/bin/systemctl\"")

	// Python job: module entrypoint, resolved no-project uv invocation,
	// readiness-gated dependency on the on-demand web service.
	requireFileContains(t, files, root, "units/nas-v2-report.service",
		"Type=oneshot",
		"\"--python\" \"/usr/bin/python3\" \"--no-project\" \"/usr/bin/python3\" \"-m\" \"report.main\" \"--fast\"",
		"WorkingDirectory="+filepath.Join(appRoot, "report"),
		"CacheDirectory=nas-v2-uv/report",
		"Environment=UV_REQUIRE_HASHES=1",
		"Requires=nas-v2-ready-web.service nas-v2-web.service",
		"After=nas-v2-ready-web.service")

	// Timers: calendar schedule keeps persistent=false and the delay, the
	// interval schedule uses boot/active monotonic timers.
	requireFileContains(t, files, root, "units/nas-v2-timer-report-0.timer",
		"Description=Managed Services V2 schedule 0 for report",
		"Unit=nas-v2-report.service",
		"OnCalendar=Mon..Fri 06:30", "Persistent=false", "RandomizedDelaySec=300s",
		"WantedBy=timers.target")
	requireFileContains(t, files, root, "units/nas-v2-timer-report-1.timer",
		"Unit=nas-v2-report.service",
		"OnBootSec=900s", "OnUnitActiveSec=900s")

	// Disabled systemd service: drop-in would be empty, so nothing is
	// generated for the unit itself, and both the unit and its readiness gate
	// are stopped instead of started.
	if path := filepath.Join(root, "units", "legacy-proxy.service"); files[path] != nil {
		t.Errorf("disabled legacy-proxy.service unexpectedly rendered:\n%s", files[path])
	}
	requireFileContains(t, files, root, "units/nas-v2-ready-legacy-proxy.service",
		"Requires=legacy-proxy.service", "TimeoutStartSec=55")
	// A systemd probe without an explicit unit targets the owner unit.
	requireFileContains(t, files, root, "descriptors/legacy-proxy.readiness.json",
		`"type": "systemd"`, `"unit": "legacy-proxy.service"`)

	// On-demand OCI service: quadlet links, activation socket + proxy,
	// publish on the isolated bridge, and no ready-gate start at boot.
	requireFileContains(t, files, root, "quadlet/nas-v2-web.container",
		"PartOf=nas-protected-services.target",
		"ConditionPathExists=/run/nas-secrets/ready",
		"StopWhenUnneeded=yes",
		"Image=\"example.invalid/web:1\"",
		"Pull=missing",
		"Network=nas-v2-net-web.network",
		"PublishPort=127.0.0.1:8080:8080/tcp",
		"Volume=/srv/cache:/cache:rw",
		"ReadOnly=true", "NoNewPrivileges=true")
	requireFileContains(t, files, root, "units/nas-v2-activate-web-main.socket",
		"ListenStream=/run/nas-control/activate/web-main.sock",
		"SocketUser=caddy", "SocketMode=0600",
		"Service=nas-v2-activate-web-main.service",
		"WantedBy=sockets.target")
	requireFileContains(t, files, root, "units/nas-v2-activate-web-main.service",
		"Requires=nas-v2-web.service nas-v2-activate-web-main.socket nas-v2-ready-web.service",
		"--exit-idle-time=300s \"127.0.0.1:8080\"")

	// Session workloads are projected by session-project, not systemd-project,
	// but the session target still shows up in the links and ownership.
	requireFileContains(t, files, root, "units/nas-v2-session-agent.target",
		"Description=Managed Services V2 session group for agent")

	manifest := projection.Manifest
	owned := slices.Clone(manifest.OwnedUnits)
	for _, want := range []string{
		"legacy-proxy.service",
		"nas-v2-activate-web-main.service", "nas-v2-activate-web-main.socket",
		"nas-v2-heartbeat.service", "nas-v2-ready-heartbeat.service", "nas-v2-ready-legacy-proxy.service",
		"nas-v2-ready-web.service", "nas-v2-report.service", "nas-v2-web.service",
		"nas-v2-session-agent.target",
		"nas-v2-timer-report-0.timer", "nas-v2-timer-report-1.timer",
	} {
		if !slices.Contains(owned, want) {
			t.Errorf("owned units missing %q: %v", want, owned)
		}
	}
	for _, unwanted := range []string{"nas-v2-ready-web.service", "nas-v2-activate-web-main.service", "nas-v2-session-agent.target"} {
		if slices.Contains(manifest.StartUnits, unwanted) {
			t.Errorf("on-demand unit %q must not start at boot: %v", unwanted, manifest.StartUnits)
		}
	}
	for _, want := range []string{"nas-v2-heartbeat.service", "nas-v2-ready-heartbeat.service", "nas-v2-timer-report-0.timer", "nas-v2-timer-report-1.timer", "nas-v2-activate-web-main.socket"} {
		if !slices.Contains(manifest.StartUnits, want) {
			t.Errorf("start units missing %q: %v", want, manifest.StartUnits)
		}
	}
	for _, want := range []string{"legacy-proxy.service", "nas-v2-ready-legacy-proxy.service"} {
		if !slices.Contains(manifest.StopUnits, want) {
			t.Errorf("stop units missing %q: %v", want, manifest.StopUnits)
		}
	}
	if !slices.Equal(manifest.ReadinessUnits, []string{"nas-v2-ready-heartbeat.service"}) {
		t.Errorf("readiness units = %v", manifest.ReadinessUnits)
	}
	if manifest.ReadinessOwners["nas-v2-ready-heartbeat.service"] != "nas-v2-heartbeat.service" {
		t.Errorf("readiness owners = %v", manifest.ReadinessOwners)
	}

	// Every generated file is linked exactly once; quadlet links stay separate.
	unitTargets := linkTargets(manifest.Links)
	quadletTargets := linkTargets(manifest.QuadletLinks)
	if !slices.IsSorted(unitTargets) || !slices.IsSorted(quadletTargets) {
		t.Errorf("links not sorted: %v / %v", unitTargets, quadletTargets)
	}
	for _, target := range []string{
		"nas-v2-activate-web-main.service", "nas-v2-activate-web-main.socket",
		"nas-v2-heartbeat.service", "nas-v2-ready-heartbeat.service", "nas-v2-ready-legacy-proxy.service",
		"nas-v2-ready-web.service", "nas-v2-report.service", "nas-v2-session-agent.target",
		"nas-v2-timer-report-0.timer", "nas-v2-timer-report-1.timer",
	} {
		if !slices.Contains(unitTargets, target) {
			t.Errorf("unit links missing %q: %v", target, unitTargets)
		}
	}
	if !slices.Equal(quadletTargets, []string{"nas-v2-web.container"}) {
		t.Errorf("quadlet links = %v", quadletTargets)
	}
	for _, link := range append(manifest.Links, manifest.QuadletLinks...) {
		if _, ok := files[link.Source]; !ok {
			t.Errorf("link %q points at missing file %q", link.Target, link.Source)
		}
		if filepath.Base(filepath.FromSlash(link.Source)) != link.Target {
			t.Errorf("link %q does not resolve to its source %q", link.Target, link.Source)
		}
	}
	for target, sum := range manifest.Fingerprints {
		if len(sum) != 64 {
			t.Errorf("fingerprint for %q is not sha256: %q", target, sum)
		}
	}
	for _, target := range []string{"nas-v2-heartbeat.service", "nas-v2-report.service", "nas-v2-web.service", "nas-v2-ready-heartbeat.service"} {
		if _, ok := manifest.Fingerprints[target]; !ok {
			t.Errorf("fingerprints missing %q: %v", target, manifest.Fingerprints)
		}
	}
	if slices.Contains(quadletTargets, "nas-protected-services.target") {
		t.Error("no persistent OCI/quadlet daemon exists, yet the protected target was linked")
	}
}

func TestSystemdProjectionCLIRejectsInvalidInput(t *testing.T) {
	base := compiledSystemdEffective(t)
	mutate := func(old, new string) []byte {
		raw := strings.Replace(string(base), old, new, 1)
		if raw == string(base) {
			t.Fatalf("fixture does not contain %q", old)
		}
		return []byte(raw)
	}

	for _, test := range []struct {
		name    string
		input   []byte
		wantErr string
	}{
		{"malformed JSON", []byte("{"), ""},
		{"trailing document", append(append([]byte{}, base...), []byte(" {}")...), ""},
		{"missing services", []byte(`{"derived":{"runtime":{}}}`), "effective systemd state is missing services"},
		{"invalid derived owner unit", mutate(`"ownerUnit":"nas-v2-web.service"`, `"ownerUnit":"nas v2-web.service"`), "invalid owner unit"},
		{"persistent readiness above 150s budget", mutate(`"timeoutSeconds":30`, `"timeoutSeconds":200`), "at most 150 within the apply budget"},
		{"readiness above supported range", mutate(`"timeoutSeconds":25`, `"timeoutSeconds":3601`), "readiness timeout is outside its supported range"},
		{"invalid service identifier", []byte(`{"services":{"BadID":{"runtime":{"type":"exec","command":["/bin/true"]},"workload":{"kind":"daemon"}}},"derived":{"runtime":{"BadID":{"ownerUnit":"nas-v2-bad.service"}}}}`), "invalid V2 systemd service identifier"},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []string{"systemd-project", "--output-dir", t.TempDir(), "--app-root", t.TempDir(),
				"--runner", "/usr/bin/nas-v2", "--systemctl", "/usr/bin/systemctl", "--uv", "/usr/bin/uv",
				"--podman", "/usr/bin/podman"}
			diag := projectionOutput(t, 1, string(test.input), args...)
			if test.wantErr != "" && !strings.Contains(diag, test.wantErr) {
				t.Fatalf("stderr %q does not contain %q", diag, test.wantErr)
			}
		})
	}

	for _, test := range []struct {
		name string
		args []string
	}{
		{"missing output directory", []string{"systemd-project"}},
		{"relative output directory", []string{"systemd-project", "--output-dir", "relative-output"}},
		{"relative app root", []string{"systemd-project", "--output-dir", t.TempDir(), "--app-root", "relative-root"}},
		{"unknown flag", []string{"systemd-project", "--output-dir", t.TempDir(), "--bogus"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			projectionOutput(t, 2, `{}`, test.args...)
		})
	}
	// A positional argument leaves stdout empty with an error on stderr.
	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), "nas-v2", []string{"systemd-project", "--output-dir", t.TempDir(), "extra"}, strings.NewReader(`{}`), &stdout, &stderr); status != 2 || stdout.Len() != 0 {
		t.Fatalf("positional argument: status=%d stdout=%q stderr=%q", status, &stdout, &stderr)
	}
}

const attachmentsFixture = `{
  "storageResources": {
    "media": {"path": "/srv/media"}
  },
  "credentials": {
    "env": {"path": "/run/nas-secrets/env", "required": false},
    "token": {"path": "/run/nas-secrets/token", "required": true},
    "cache": {"path": "/run/nas-secrets/cache%25bin", "required": true}
  },
  "service": {
    "runtime": {"type": "exec", "identity": {"mode": "existing", "user": "svc"}},
    "sandbox": {"mode": "strict"},
    "storage": [
      {"resource": "media", "mountPath": "/media", "access": "read"}
    ],
    "credentials": [
      {"credential": "env", "use": "environment-file"},
      {"credential": "token", "use": "native-reference"},
      {"credential": "cache", "use": "native-reference"}
    ],
    "resources": {"accelerators": [{"mode": "shared", "device": "/dev/dri/renderD128"}]}
  }
}`

func TestSystemdAttachmentsCLI(t *testing.T) {
	raw := projectionOutput(t, 0, attachmentsFixture, "systemd-attachments")
	var lines []string
	if err := json.Unmarshal([]byte(raw), &lines); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`BindReadOnlyPaths="/srv/media":"/media"`,
		`EnvironmentFile=-/run/nas-secrets/env`,
		`LoadCredential=token:/run/nas-secrets/token`,
		`LoadCredential=cache:/run/nas-secrets/cache%%25bin`,
		`DevicePolicy=closed`,
		`DeviceAllow="/dev/dri/renderD128" rw`,
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("directives = %v, want %v", lines, want)
	}

	// Writable storage requires an existing identity and renders BindPaths.
	writable := strings.NewReplacer(`"access": "read"`, `"access": "write"`).Replace(attachmentsFixture)
	raw = projectionOutput(t, 0, writable, "systemd-attachments")
	var writableLines []string
	if err := json.Unmarshal([]byte(raw), &writableLines); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(writableLines, `BindPaths="/srv/media":"/media"`) {
		t.Fatalf("writable storage did not render BindPaths: %v", writableLines)
	}

	// An optional file credential renders a leading dash on the path.
	fileCredential := `{
  "credentials": {"token": {"path": "/run/nas-secrets/token", "required": false}},
  "service": {"credentials": [{"credential": "token", "use": "file", "mountPath": "/run/token"}]}
}`
	raw = projectionOutput(t, 0, fileCredential, "systemd-attachments")
	var fileLines []string
	if err := json.Unmarshal([]byte(raw), &fileLines); err != nil {
		t.Fatal(err)
	}
	if want := []string{`BindReadOnlyPaths="-/run/nas-secrets/token":"/run/token"`}; !slices.Equal(fileLines, want) {
		t.Fatalf("file credential directives = %v, want %v", fileLines, want)
	}

	// An empty descriptor produces an empty directive set.
	if raw := projectionOutput(t, 0, `{}`, "systemd-attachments"); strings.TrimSpace(raw) != "[]" {
		t.Fatalf("empty descriptor rendered %q", raw)
	}

	// A required file credential has no optional dash prefix.
	requiredFile := `{"credentials": {"token": {"path": "/run/nas-secrets/token"}},
  "service": {"credentials": [{"credential": "token", "use": "file", "mountPath": "/run/cred/token"}]}}`
	raw = projectionOutput(t, 0, requiredFile, "systemd-attachments")
	var requiredLines []string
	if err := json.Unmarshal([]byte(raw), &requiredLines); err != nil {
		t.Fatal(err)
	}
	if want := []string{`BindReadOnlyPaths="/run/nas-secrets/token":"/run/cred/token"`}; !slices.Equal(requiredLines, want) {
		t.Fatalf("file credential directives = %v, want %v", requiredLines, want)
	}

	projectionOutput(t, 2, `{}`, "systemd-attachments", "extra")
}

func TestSystemdAttachmentsCLIRejectsInvalidInput(t *testing.T) {
	base := map[string]any{
		"storageResources": map[string]any{"media": map[string]any{"path": "/srv/media"}},
		"credentials": map[string]any{
			"token": map[string]any{"path": "/run/nas-secrets/token", "required": true},
		},
		"service": map[string]any{
			"runtime":     map[string]any{"type": "exec", "identity": map[string]any{"mode": "existing", "user": "svc"}},
			"sandbox":     map[string]any{"mode": "strict"},
			"storage":     []any{},
			"credentials": []any{},
			"resources":   map[string]any{},
		},
	}
	mutate := func(edit func(service map[string]any)) string {
		raw, err := json.Marshal(base)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		service, ok := doc["service"].(map[string]any)
		if !ok {
			t.Fatal("base fixture is malformed")
		}
		edit(service)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	only := func(key string, value any) func(map[string]any) {
		return func(service map[string]any) { service[key] = value }
	}

	for _, test := range []struct {
		name    string
		input   string
		wantErr string
	}{
		{"storage resource missing", mutate(only("storage", []any{map[string]any{"resource": "nope", "mountPath": "/media", "access": "read"}})), `storage resource "nope" is missing`},
		{"storage path with colon", func() string {
			raw, _ := json.Marshal(map[string]any{
				"storageResources": map[string]any{"media": map[string]any{"path": "/srv/media:ro"}},
				"service":          map[string]any{"storage": []any{map[string]any{"resource": "media", "mountPath": "/media", "access": "read"}}},
			})
			return string(raw)
		}(), "may not contain ':'"},
		{"relative storage path", func() string {
			raw, _ := json.Marshal(map[string]any{
				"storageResources": map[string]any{"media": map[string]any{"path": "srv/media"}},
				"service":          map[string]any{"storage": []any{map[string]any{"resource": "media", "mountPath": "/media", "access": "read"}}},
			})
			return string(raw)
		}(), "must be an absolute safe path"},
		{"storage mount with control character", mutate(only("storage", []any{map[string]any{"resource": "media", "mountPath": "/media\ninjected", "access": "read"}})), "control character"},
		{"storage mount under protected home", mutate(only("storage", []any{map[string]any{"resource": "media", "mountPath": "/home/user/data", "access": "read"}})), "ProtectHome=yes"},
		{"unsupported storage access", mutate(only("storage", []any{map[string]any{"resource": "media", "mountPath": "/media", "access": "execute"}})), `unsupported storage access mode "execute"`},
		{"writable storage with dynamic identity", mutate(func(service map[string]any) {
			service["runtime"] = map[string]any{"type": "exec", "identity": map[string]any{"mode": "dynamic"}}
			service["storage"] = []any{map[string]any{"resource": "media", "mountPath": "/media", "access": "write"}}
		}), "writable host storage requires runtime.identity.mode=existing"},
		{"credential missing from state", mutate(only("credentials", []any{map[string]any{"credential": "missing", "use": "file", "mountPath": "/run/x"}})), `credential "missing" is missing from effective state`},
		{"unsupported credential use", mutate(only("credentials", []any{map[string]any{"credential": "token", "use": "bogus"}})), `unsupported credential use "bogus"`},
		{"optional native reference", func() string {
			raw, _ := json.Marshal(map[string]any{
				"credentials": map[string]any{"token": map[string]any{"path": "/run/nas-secrets/token", "required": false}},
				"service":     map[string]any{"credentials": []any{map[string]any{"credential": "token", "use": "native-reference"}}},
			})
			return string(raw)
		}(), "not safely representable yet"},
		{"duplicate native reference", mutate(only("credentials", []any{
			map[string]any{"credential": "token", "use": "native-reference"},
			map[string]any{"credential": "token", "use": "native-reference"},
		})), `invalid or duplicate native credential identifier "token"`},
		{"native reference with invalid id", func() string {
			raw, _ := json.Marshal(map[string]any{
				"credentials": map[string]any{"bad id": map[string]any{"path": "/run/nas-secrets/token"}},
				"service":     map[string]any{"credentials": []any{map[string]any{"credential": "bad id", "use": "native-reference"}}},
			})
			return string(raw)
		}(), `invalid or duplicate native credential identifier "bad id"`},
		{"duplicate file credential mount", func() string {
			raw, _ := json.Marshal(map[string]any{
				"credentials": map[string]any{
					"one": map[string]any{"path": "/run/nas-secrets/one"},
					"two": map[string]any{"path": "/run/nas-secrets/two"},
				},
				"service": map[string]any{"credentials": []any{
					map[string]any{"credential": "one", "use": "file", "mountPath": "/run/cred/x"},
					map[string]any{"credential": "two", "use": "file", "mountPath": "/run/cred/x"},
				}},
			})
			return string(raw)
		}(), `duplicate file credential mount target "/run/cred/x"`},
		{"environment file with whitespace path", func() string {
			raw, _ := json.Marshal(map[string]any{
				"credentials": map[string]any{"env": map[string]any{"path": "/run/nas secrets/env"}},
				"service":     map[string]any{"credentials": []any{map[string]any{"credential": "env", "use": "environment-file"}}},
			})
			return string(raw)
		}(), "whitespace"},
		{"native reference with whitespace path", func() string {
			raw, _ := json.Marshal(map[string]any{
				"credentials": map[string]any{"token": map[string]any{"path": "/run/nas secrets/token"}},
				"service":     map[string]any{"credentials": []any{map[string]any{"credential": "token", "use": "native-reference"}}},
			})
			return string(raw)
		}(), "whitespace"},
		{"accelerator not shared", mutate(only("resources", map[string]any{"accelerators": []any{map[string]any{"mode": "exclusive", "device": "/dev/dri/renderD128"}}})), "not resolved to shared device access"},
		{"accelerator outside /dev", mutate(only("resources", map[string]any{"accelerators": []any{map[string]any{"mode": "shared", "device": "/run/dri/renderD128"}}})), "beneath /dev"},
		{"accelerator with dynamic identity", func() string {
			raw, _ := json.Marshal(map[string]any{
				"service": map[string]any{
					"runtime":   map[string]any{"type": "exec", "identity": map[string]any{"mode": "dynamic"}},
					"resources": map[string]any{"accelerators": []any{map[string]any{"mode": "shared", "device": "/dev/dri/renderD128"}}},
				},
			})
			return string(raw)
		}(), "runtime.identity.mode=existing"},
		{"malformed JSON", `{`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			diag := projectionOutput(t, 1, test.input, "systemd-attachments")
			if test.wantErr != "" && !strings.Contains(diag, test.wantErr) {
				t.Fatalf("stderr %q does not contain %q", diag, test.wantErr)
			}
		})
	}
}

const vmDomainXML = `<domain type="kvm">
  <name>guest</name>
  <memory unit="MiB">512</memory>
  <devices>
    <disk type="file" device="disk">
      <source file="/srv/vm-disks/guest-base.qcow2"/>
      <target dev="vda" bus="virtio"/>
    </disk>
  </devices>
</domain>
`

// Hand-authored effective state for the Compose and VM runtimes: both source
// paths must live beneath the managed app root, which the schema pins to the
// host default, so these cases cannot reuse the compiled fixture.
func TestSystemdProjectionCLIComposeAndVM(t *testing.T) {
	appRoot := t.TempDir()
	composeDir := filepath.Join(appRoot, "storefront")
	vmDir := filepath.Join(appRoot, "guest")
	for _, dir := range []string{composeDir, vmDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(composeDir, "compose.yaml"),
		[]byte("services:\n  web:\n    image: example.invalid/web:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vmDir, "domain.xml"), []byte(vmDomainXML), 0o600); err != nil {
		t.Fatal(err)
	}

	podman := writeProjectionTestTool(t, "cat\n")
	provider := writeProjectionTestTool(t, "cat\n")
	podlet := writeProjectionTestTool(t, `set -eu
test "$1" = "--file"
test "$3" = "compose"
printf '[Network]\nNetworkName=default.network\n' > "$2/default.network"
printf '[Volume]\nVolumeName=data.volume\n' > "$2/data.volume"
printf '[Container]\nImage=example.invalid/web:1\nNetwork=default.network\nVolume=data.volume:/cache\n' > "$2/web.container"
`)

	document := map[string]any{
		"schemaVersion": 3,
		"services": map[string]any{
			"storefront": map[string]any{
				"name":     "Storefront",
				"enabled":  true,
				"managed":  true,
				"workload": map[string]any{"kind": "daemon", "activation": "persistent"},
				"runtime":  map[string]any{"type": "compose", "source": filepath.Join(composeDir, "compose.yaml")},
				"sandbox":  map[string]any{"mode": "strict"},
			},
			"guest": map[string]any{
				"name":      "Guest",
				"enabled":   true,
				"managed":   true,
				"workload":  map[string]any{"kind": "daemon", "activation": "persistent"},
				"runtime":   map[string]any{"type": "vm", "source": filepath.Join(vmDir, "domain.xml")},
				"sandbox":   map[string]any{"mode": "inherit"},
				"storage":   []any{map[string]any{"resource": "disk", "mountTag": "data", "access": "read"}},
				"resources": map[string]any{},
			},
		},
		"storageResources": map[string]any{
			"disk": map[string]any{"path": "/srv/vm-disks/guest"},
		},
		"credentials": map[string]any{},
		"derived": map[string]any{
			"runtime": map[string]any{
				"storefront": map[string]any{"type": "compose", "ownerUnit": "nas-v2-storefront.target", "managed": true},
				"guest":      map[string]any{"type": "vm", "ownerUnit": "nas-v2-guest.service", "managed": true},
			},
			"routes": []any{},
		},
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	args := []string{"systemd-project", "--output-dir", root, "--app-root", appRoot,
		"--runner", "/usr/bin/nas-v2", "--systemctl", "/usr/bin/systemctl", "--uv", "/usr/bin/uv",
		"--virsh", "/usr/bin/virsh", "--podman", podman, "--compose-provider", provider, "--podlet", podlet}
	output := projectionOutput(t, 0, string(raw), args...)
	var projection systemdProjection
	if err := json.Unmarshal([]byte(output), &projection); err != nil {
		t.Fatal(err)
	}
	files := projection.Files

	// Compose import: Podlet output is namespaced, relationship references are
	// rewritten, and the bundle files land in the quadlet links.
	requireFileContains(t, files, root, "quadlet/nas-v2-storefront-web.container",
		"PartOf=nas-v2-storefront.target",
		"Network=nas-v2-storefront-default.network",
		"Volume=nas-v2-storefront-data.volume:/cache")
	requireFileContains(t, files, root, "quadlet/nas-v2-storefront-default.network", "NetworkName=default.network")
	requireFileContains(t, files, root, "quadlet/nas-v2-storefront-data.volume", "VolumeName=data.volume")
	requireFileContains(t, files, root, "units/nas-v2-storefront.target",
		"Description=Storefront", "Requires=nas-v2-storefront-web.service")
	if got := linkTargets(projection.Manifest.QuadletLinks); !slices.Equal(got,
		[]string{"nas-v2-storefront-data.volume", "nas-v2-storefront-default.network", "nas-v2-storefront-web.container"}) {
		t.Errorf("quadlet links = %v", got)
	}
	if !slices.Contains(linkTargets(projection.Manifest.Links), "nas-v2-storefront.target") {
		t.Errorf("unit links missing compose owner: %v", linkTargets(projection.Manifest.Links))
	}
	for _, unit := range []string{"nas-v2-storefront.target", "nas-v2-storefront-web.service"} {
		if !slices.Contains(projection.Manifest.OwnedUnits, unit) {
			t.Errorf("owned units missing %q: %v", unit, projection.Manifest.OwnedUnits)
		}
	}
	if !slices.Contains(projection.Manifest.StartUnits, "nas-v2-storefront.target") {
		t.Errorf("compose target not started: %v", projection.Manifest.StartUnits)
	}
	if _, ok := projection.Manifest.Fingerprints["nas-v2-storefront.target"]; !ok {
		t.Errorf("compose target fingerprint missing: %v", projection.Manifest.Fingerprints)
	}

	// VM runtime: the domain XML gains virtiofs storage plus memfd backing,
	// and the unit points at virsh via the runner.
	domain := requireFileContains(t, files, root, "vm/guest.xml",
		`<name>guest</name>`,
		`<driver type="virtiofs"/>`, `<target dir="data"/>`, `<readonly/>`,
		`<memoryBacking><source type="memfd"/><access mode="shared"/></memoryBacking>`)
	_ = domain
	requireFileContains(t, files, root, "units/nas-v2-guest.service",
		"Requires=libvirtd.service",
		"vm-start --config ",
		"Type=oneshot")
	requireFileContains(t, files, root, "descriptors/guest.vm.json",
		`"domain": "guest"`, `"virsh": "/usr/bin/virsh"`, `"shutdownTimeoutSeconds": 180`)
	if !slices.Contains(linkTargets(projection.Manifest.Links), "nas-v2-guest.service") {
		t.Errorf("unit links missing VM owner: %v", linkTargets(projection.Manifest.Links))
	}
	if _, ok := projection.Manifest.Fingerprints["nas-v2-guest.service"]; !ok {
		t.Errorf("VM fingerprint missing: %v", projection.Manifest.Fingerprints)
	}
}
