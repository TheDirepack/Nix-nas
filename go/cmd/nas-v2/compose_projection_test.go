package main

import (
	"strings"
	"testing"
)

const composeWeb = "services:\n  web:\n    image: example.invalid/web:1\n    "

// projectComposeSource projects a source as the media application of the
// reference appliance does, with the V2 settings that change makes.
func projectComposeSource(t *testing.T, source string, change func(*composeProject)) (map[string][]byte, error) {
	t.Helper()
	root := t.TempDir()
	path := writeRuntimeProjectionFixture(t, root, "app/compose.yaml", source)
	model, err := readComposeSource(root, "app", path)
	if err != nil {
		return nil, err
	}
	service := sessionService{Sandbox: sessionSandbox{Mode: "inherit"}}
	network := networkService{Network: networkPolicy{Mode: "isolated"}}
	network.Runtime.Type = "compose"
	project := composeProject{id: "app", owner: "nas-v2-app.target", model: model}
	project.state.Services = map[string]sessionService{"app": service}
	project.network.Services = map[string]networkService{"app": network}
	if change != nil {
		change(&project)
	}
	files, _, err := project.files()
	return files, err
}

func TestComposeTranslation(t *testing.T) {
	for name, test := range map[string]struct {
		source string
		want   []string
	}{
		"words": {"command: run 'a b' c\\ d\n    entrypoint: [/bin/sh, -c]", []string{`Exec="run" "a b" "c d"` + "\n", `Entrypoint=["/bin/sh","-c"]`}},
		"literal text": {"environment: [\"A=$$HOME 5%\", \"B=x=y\"]\n    labels: {on: true, n: 7}",
			[]string{"$$HOME 5%%", "B=x=y", "n=7"}},
		"settings": {"init: true\n    user: 1000\n    hostname: web\n    working_dir: /srv\n    stop_signal: SIGINT\n    stop_grace_period: 1m\n    shm_size: 64m\n    read_only: true\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n    tmpfs: /run\n    extra_hosts: [\"db:10.0.0.1\"]\n    ulimits: {nofile: {soft: 1, hard: 2}, nproc: 3}\n    expose: [80]\n    x-note: y",
			[]string{"RunInit=true", "User=1000", "HostName=web", "WorkingDir=/srv", "StopSignal=SIGINT", "StopTimeout=60", "ShmSize=64m", "ReadOnly=true",
				"DropCapability=ALL", "NoNewPrivileges=true", "Tmpfs=/run", "AddHost=db:10.0.0.1", "Ulimit=nofile=1:2", "Ulimit=nproc=3:3", "Pull=missing", "NetworkAlias=web"}},
		"volumes": {"volumes: [\"data:/data:ro\", /cache, {type: tmpfs, target: /tmp}, {type: volume, source: data, target: /d}]\nvolumes: {data: {labels: {a: b}}}",
			[]string{"Volume=nas-v2-app-data.volume:/data:ro\n", "Volume=/cache\n", "Tmpfs=/tmp\n", "Volume=nas-v2-app-data.volume:/d\n"}},
		"restart word":  {"restart: no", []string{"Pull=missing"}},
		"restart":       {"restart: on-failure", []string{"Restart=on-failure"}},
		"health list":   {"healthcheck: {test: [CMD, check, \"a b\"], timeout: 2s, retries: 4}", []string{`HealthCmd=["CMD","check","a b"]`, "HealthTimeout=2s", "HealthRetries=4"}},
		"health off":    {"healthcheck: {disable: true}", []string{"HealthCmd=none"}},
		"simple waiter": {"depends_on: [db]\n  db: {image: db}", []string{"Requires=nas-v2-app-db.service\nAfter=nas-v2-app-db.service"}},
	} {
		t.Run(name, func(t *testing.T) {
			files, err := projectComposeSource(t, composeWeb+test.source+"\n", nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range test.want {
				if !strings.Contains(string(files["nas-v2-app-web.container"]), want) {
					t.Errorf("missing %q in:\n%s", want, files["nas-v2-app-web.container"])
				}
			}
		})
	}
}

func TestComposeSourceRefusals(t *testing.T) {
	for name, test := range map[string]struct{ source, want string }{
		"privileged":        {composeWeb + "privileged: true", `sets "privileged"`},
		"host pid":          {composeWeb + "pid: host", `sets "pid"`},
		"capabilities":      {composeWeb + "cap_add: [ALL]", `sets "cap_add"`},
		"devices":           {composeWeb + "devices: [/dev/sda]", `sets "devices"`},
		"host network":      {composeWeb + "network_mode: host", `sets "network_mode"`},
		"ports":             {composeWeb + "ports: [\"80:80\"]", `sets "ports"`},
		"env file":          {composeWeb + "env_file: /etc/shadow", `sets "env_file"`},
		"extends":           {composeWeb + "extends: {file: base.yaml, service: base}", `sets "extends"`},
		"include":           {composeWeb + "init: true\ninclude: [other.yaml]", `sets "include"`},
		"file secret":       {composeWeb + "init: true\nsecrets: {s: {file: /etc/shadow}}", `sets "secrets"`},
		"driver options":    {composeWeb + "init: true\nvolumes: {d: {driver_opts: {type: none, o: bind, device: /etc}}}", `sets "driver_opts"`},
		"unconfined":        {composeWeb + "security_opt: [label=disable]", `sets security_opt "label=disable"`},
		"root bind":         {composeWeb + "volumes: [\"/:/host\"]", "not a named volume"},
		"relative bind":     {composeWeb + "volumes: [\"../../..:/host\"]", "not a named volume"},
		"home bind":         {composeWeb + "volumes: [\"~/:/roothome\"]", "not a named volume"},
		"long bind":         {composeWeb + "volumes: [{type: bind, source: ../../run/nas-secrets, target: /s}]", "not a named volume"},
		"long volume path":  {composeWeb + "volumes: [{type: volume, source: /etc, target: /s}]", "not a named volume"},
		"volume option":     {composeWeb + "volumes: [{type: volume, source: data, target: /s, volume: {subpath: x}}]", `sets "volume"`},
		"mount flags":       {composeWeb + "volumes: [\"data:/data:U\"]\nvolumes: {data: }", `volume option "U"`},
		"undeclared volume": {composeWeb + "volumes: [\"data:/data\"]", "not declared"},
		"interpolation":     {composeWeb + "command: echo $HOME", "interpolation"},
		"braces":            {composeWeb + "environment: {A: \"${B:-c}\"}", "interpolation"},
		"valueless":         {composeWeb + "environment: [FOO]", `"FOO" has no value`},
		"valueless mapping": {composeWeb + "environment: {FOO: }", `"FOO" has no value`},
		"quote":             {composeWeb + "command: \"echo 'x\"", "unterminated quote"},
		"control character": {composeWeb + `environment: {A: "x\nPrivileged=true"}`, "invalid environment value"},
		"command newline":   {composeWeb + `command: ["x\nPrivileged=true"]`, "control character"},
		"test newline":      {composeWeb + `hostname: "x\nPrivileged=true"`, "control character"},
		"image option":      {"services: {web: {image: --privileged}}", "no valid image"},
		"build only":        {"services: {web: {init: true}}", "no valid image"},
		"service name":      {"services: {\"../web\": {image: web}}", "name that is not supported"},
		"empty":             {"services: {}", "no services"},
		"no mapping":        {"services: {web: x}", "cannot unmarshal"},
		"unknown waiter":    {composeWeb + "depends_on: [db]", "does not exist"},
		"optional waiter":   {composeWeb + "depends_on: {web: {condition: service_started, required: false}}", "optional"},
		"condition":         {composeWeb + "depends_on: {db: {condition: ready}}\n  db: {image: db}", "unknown condition"},
		"no healthcheck":    {composeWeb + "depends_on: {db: {condition: service_healthy}}\n  db: {image: db}", "no healthcheck"},
		"cycle":             {composeWeb + "depends_on: [db]\n  db: {image: db, depends_on: [web]}", "wait for each other"},
		"restart policy":    {composeWeb + "restart: \"on-failure:3\"", "restart policy"},
		"pull policy":       {composeWeb + "pull_policy: build", "pull policy"},
		"grace period":      {composeWeb + "stop_grace_period: soon", "not a duration"},
		"health period":     {composeWeb + "healthcheck: {test: x, interval: soon}", "not a duration"},
		"health form":       {composeWeb + "healthcheck: {test: [check]}", "healthcheck test"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := projectComposeSource(t, test.source+"\n", nil)
			requireRefusal(t, err, test.want)
		})
	}
}

func TestComposePolicyRefusals(t *testing.T) {
	const pair = composeWeb + "init: true\n  db: {image: db}\n"
	service := func(change func(*sessionService)) func(*composeProject) {
		return func(project *composeProject) {
			value := project.state.Services["app"]
			change(&value)
			project.state.Services["app"] = value
		}
	}
	network := func(change func(*networkService)) func(*composeProject) {
		return func(project *composeProject) {
			value := project.network.Services["app"]
			value.Routes, value.Listeners = map[string]networkRoute{}, map[string]networkListener{}
			change(&value)
			project.network.Services["app"] = value
		}
	}
	route := func(target string, port int) networkRoute {
		result := networkRoute{RuntimeTarget: target}
		result.Target.Type, result.Target.Port = "http", port
		return result
	}
	for name, test := range map[string]struct {
		source, want string
		change       func(*composeProject)
	}{
		"strict conflict": {composeWeb + "read_only: true\n", "strict sandbox sets itself",
			service(func(value *sessionService) { value.Sandbox.Mode = "strict" })},
		"storage target": {pair, `storage of Compose application "app" names container "x"`,
			service(func(value *sessionService) {
				value.Storage = []struct{ Resource, MountPath, Access, Target string }{{Target: "x"}}
			})},
		"credential target": {pair, `credential of Compose application "app" names container ""`,
			service(func(value *sessionService) {
				value.Credentials = []struct{ Credential, Use, MountPath, Target string }{{Credential: "key"}}
			})},
		"route target": {pair, `route main of Compose application "app" names container "x"`,
			network(func(value *networkService) { value.Routes["main"] = route("x", 80) })},
		"shared route port": {pair, "publish port 80",
			network(func(value *networkService) { value.Routes["a"], value.Routes["b"] = route("web", 80), route("db", 80) })},
		"shared listener port": {pair, "publish port 80",
			network(func(value *networkService) {
				value.Routes["a"] = route("web", 80)
				listener := networkListener{Protocol: "tcp", RuntimeTarget: "db"}
				port := 80
				listener.Exposure.Port = &port
				value.Listeners["b"] = listener
			})},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := projectComposeSource(t, test.source, test.change)
			requireRefusal(t, err, test.want)
		})
	}
}
