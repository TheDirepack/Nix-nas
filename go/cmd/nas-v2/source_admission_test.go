package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

func requireRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestQuadletSourceAdmission(t *testing.T) {
	const head = "[Container]\nImage=docker.io/library/app:1\n"
	for name, test := range map[string]struct {
		text, want string
		strict     bool
	}{
		"ordinary source":     {text: "# app\n[Unit]\nDescription=App\n\n" + head + "Exec=serve \\\n  --port 80 \\\n  /data\nVolume=data:/data:Z\n[Service]\nRestart=always\n"},
		"strict source":       {text: head + "User=10\nEnvironment=A=b\n", strict: true},
		"host command":        {text: head + "[Service]\nExecStartPre=/bin/sh -c id\n", want: "ExecStartPre in [Service]"},
		"service user":        {text: head + "[Service]\nUser=root\n", want: "User in [Service]"},
		"service environment": {text: head + "[Service]\nEnvironment=CONTAINERS_CONF=/tmp/x\n", want: "Environment in [Service]"},
		"engine module":       {text: head + "ContainersConfModule=/tmp/evil.conf\n", want: "ContainersConfModule"},
		"global options":      {text: head + "GlobalArgs=--module=x\n", want: "GlobalArgs"},
		"foreign pod":         {text: head + "Pod=host.pod\n", want: "Pod in"},
		"spaced key":          {text: head + " \tPodmanArgs \t= --privileged\n", want: "PodmanArgs"},
		"host volume":         {text: head + "Volume=/:/host\n", want: "not a named volume"},
		"specifier volume":    {text: head + "Volume=%h/x:/host\n", want: "not a named volume"},
		"quoted volume":       {text: head + "Volume=\"/:/host\"\n", want: "not a named volume"},
		"device":              {text: head + "AddDevice=/dev/sda\n", want: "AddDevice"},
		"image option":        {text: "[Container]\nImage=--privileged\n", want: "not an image reference"},
		"hidden key":          {text: head + "Exec=a \\\nVolume=/:/host\n", want: "looks like a line of its own"},
		"hidden section":      {text: head + "Exec=a \\\n[Service]\nRestart=no\n", want: "looks like a line of its own"},
		"hidden overlay":      {text: head + "Exec=a \\", want: "ends with a backslash"},
		"other section":       {text: head + "[Quadlet]\nDefaultDependencies=no\n", want: "[Quadlet]"},
		"key before section":  {text: "Image=x\n", want: "not a key of a section"},
		"stray text":          {text: head + "PodmanArgs\n", want: "not a key of a section"},
		"strict volume":       {text: head + "Volume=data:/data\n", strict: true, want: "strict sandboxing"},
	} {
		t.Run(name, func(t *testing.T) { requireRefusal(t, checkQuadletSource(test.text, test.strict), test.want) })
	}
}

func TestComposeSourceAdmission(t *testing.T) {
	const web = "services:\n  web:\n    image: example.invalid/web:1\n    "
	for name, test := range map[string]struct{ text, want string }{
		"ordinary source":  {web + "volumes: [\"data:/data:ro\", /cache, {type: tmpfs, target: /tmp}, {type: volume, source: data, target: /d}]\n    security_opt: [\"no-new-privileges:true\"]\n    x-note: y\nvolumes: {data: }\nnetworks: {inner: {internal: true}}\n", ""},
		"extended service": {web + "init: true\n  worker: {extends: {service: web}}\n", ""},
		"privileged":       {web + "privileged: true\n", "sets privileged"},
		"host pid":         {web + "pid: host\n", "sets pid"},
		"capabilities":     {web + "cap_add: [ALL]\n", "sets cap_add"},
		"host network":     {web + "network_mode: host\n", "network_mode host"},
		"ports":            {web + "ports: [\"80:80\"]\n", "publishes ports"},
		"unconfined":       {web + "security_opt: [label=disable]\n", "security_opt label=disable"},
		"security shape":   {web + "security_opt: label=disable\n", "invalid security_opt"},
		"root bind":        {web + "volumes: [\"/:/host\"]\n", "not a named volume"},
		"relative bind":    {web + "volumes: [\"../../..:/host\"]\n", "not a named volume"},
		"home bind":        {web + "volumes: [\"~/:/roothome\"]\n", "not a named volume"},
		"long bind":        {web + "volumes: [{type: bind, source: ../../run/nas-secrets, target: /s}]\n", "not a named volume"},
		"long volume path": {web + "volumes: [{type: volume, source: /etc, target: /s}]\n", "not a named volume"},
		"volume option":    {web + "volumes: [{type: volume, source: data, target: /s, volume: {subpath: x}}]\n", "not a named volume"},
		"volume number":    {web + "volumes: [7]\n", "not a named volume"},
		"volumes shape":    {web + "volumes: {a: b}\n", "invalid volumes list"},
		"driver options":   {web + "init: true\nvolumes: {d: {driver_opts: {type: none, o: bind, device: /etc}}}\n", "sets options"},
		"volumes mapping":  {web + "init: true\nvolumes: [d]\n", "invalid volumes mapping"},
		"file secret":      {web + "init: true\nsecrets: {s: {file: /etc/shadow}}\n", "uses secrets"},
		"image option":     {"services: {web: {image: --privileged}}\n", "no valid image"},
		"build only":       {"services: {web: {init: true}}\n", "no valid image"},
	} {
		t.Run(name, func(t *testing.T) {
			model, err := v2spec.ParseComposeDocument([]byte(test.text))
			if err != nil {
				t.Fatal(err)
			}
			services, err := composeSourceServices(model, "app")
			if err != nil {
				t.Fatal(err)
			}
			requireRefusal(t, admitCompose("app", model, services), test.want)
		})
	}
}

func TestVMSourceAdmission(t *testing.T) {
	devices := func(inner string) string {
		return `<domain type="kvm"><name>app</name><devices>` + inner + `</devices></domain>`
	}
	for name, test := range map[string]struct{ xml, want string }{
		"ordinary source": {`<domain type="kvm" xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0"><name>nas-v2-app</name>
			<metadata><libosinfo:libosinfo><libosinfo:os id="x"/></libosinfo:libosinfo></metadata><description>/etc is text</description>
			<os><type>hvm</type><loader readonly="yes" type="pflash">/nix/store/x-OVMF/FV/OVMF_CODE.fd</loader><cmdline>/init quiet</cmdline></os>
			<devices><disk type="file" device="disk"><source file="/tank/virtual-machines/app.qcow2"/><target dev="vda"/></disk>
			<interface type="bridge"><source bridge="br0"/></interface><console type="pty"/>
			<tpm model="tpm-crb"><backend type="emulator" version="2.0"/></tpm>
			<rng model="virtio"><backend model="random">/dev/urandom</backend></rng></devices></domain>`, ""},
		"foreign name":     {`<domain type="kvm"><name>other</name></domain>`, "another owner"},
		"container domain": {`<domain type="lxc"><name>app</name></domain>`, "must be kvm or qemu"},
		"host device":      {devices(`<hostdev mode="subsystem" type="pci"/>`), "<hostdev>"},
		"block disk":       {devices(`<disk type="block"><source dev="/dev/sda"/></disk>`), `<disk type="block">`},
		"device as file":   {devices(`<disk type="file"><source file="/dev/sda"/></disk>`), "gives access to /dev"},
		"QEMU name":        {devices(`<disk type="file"><source file="json:{}"/></disk>`), "not an absolute path"},
		"unclean path":     {devices(`<disk type="file"><source file="/tank/../dev/sda"/></disk>`), "not a clean absolute path"},
		"secret image":     {devices(`<disk type="file"><source file="/run/nas-secrets/x"/></disk>`), "gives access to /run"},
		"host directory":   {devices(`<filesystem><source dir="/run/nas-secrets"/></filesystem>`), "<filesystem>"},
		"program":          {devices(`<emulator>/tmp/qemu</emulator>`), "<emulator>"},
		"interface script": {devices(`<interface type="bridge"><script path="/tmp/x"/></interface>`), "<script>"},
		"serial device":    {devices(`<serial type="dev"><source path="/dev/ttyS0"/></serial>`), `<serial type="dev">`},
		"TPM device":       {devices(`<tpm><backend type="passthrough"><device path="/dev/tpm0"/></backend></tpm>`), "host device to <tpm>"},
		"entropy daemon":   {devices(`<rng><backend model="egd" type="udp"/></rng>`), "host device to <rng>"},
		"security label":   {`<domain type="kvm"><name>app</name><seclabel type="none"/></domain>`, "<seclabel>"},
		"kernel":           {`<domain type="kvm"><name>app</name><os><kernel>/etc/shadow</kernel></os></domain>`, "gives access to /etc"},
		"QEMU arguments": {`<domain type="kvm" xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0"><name>app</name><qemu:commandline/></domain>`,
			"<commandline>"},
	} {
		t.Run(name, func(t *testing.T) {
			domain, err := parseVMDomain([]byte(test.xml))
			if err != nil {
				t.Fatal(err)
			}
			requireRefusal(t, admitVMDomain(domain, "app", domain.first("name").text.String()), test.want)
		})
	}
}

func TestCheckSourcesReportsEveryRefusedService(t *testing.T) {
	options, effective := referenceAppliance(t)
	root := options.systemd.appRoot
	if err := checkSources(effective, root); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"database/database.container": "[Container]\nImage=app:1\nPodmanArgs=--privileged\n",
		"media/compose.yaml":          "services: {server: {image: app, privileged: true}}\n",
		"sensor/domain.xml":           `<domain type="kvm"><name>other</name></domain>`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := checkSources(effective, root)
	for _, want := range []string{`"database"`, "PodmanArgs", `"media"`, "sets privileged", `"sensor"`, "another owner"} {
		requireRefusal(t, err, want)
	}
}
