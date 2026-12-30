package appsource

import (
	"strings"
	"testing"
)

func TestQuadletSourceAdmission(t *testing.T) {
	const head = "[Container]\nImage=docker.io/library/app:1\n"
	for name, test := range map[string]struct {
		text, want string
		strict     bool
	}{
		"ordinary source":     {text: "# app\n[Unit]\nDescription=App\n\n" + head + "Exec=serve \\\n  --port 80 \\\n  /data\nVolume=data:/data:ro\n[Service]\nRestart=always\n"},
		"strict source":       {text: head + "User=10\nEnvironment=A=b\n", strict: true},
		"host command":        {text: head + "[Service]\nExecStartPre=/bin/sh -c id\n", want: "ExecStartPre in [Service]"},
		"service user":        {text: head + "[Service]\nUser=root\n", want: "User in [Service]"},
		"service environment": {text: head + "[Service]\nEnvironment=CONTAINERS_CONF=/tmp/x\n", want: "Environment in [Service]"},
		"engine module":       {text: head + "ContainersConfModule=/tmp/evil.conf\n", want: "ContainersConfModule"},
		"global options":      {text: head + "GlobalArgs=--module=x\n", want: "GlobalArgs"},
		"foreign pod":         {text: head + "Pod=host.pod\n", want: "Pod in"},
		"spaced key":          {text: head + " \tPodmanArgs \t= --privileged\n", want: "PodmanArgs"},
		"host volume":         {text: head + "Volume=/:/host\n", want: "not a named volume"},
		"local directory":     {text: head + "Volume=.:/host\n", want: "not a named volume"},
		"reserved volume":     {text: head + "Volume=nas-v2-app:/data\n", want: "not a named volume"},
		"volume options":      {text: head + "Volume=data:/data:rw,dev\n", want: "volume option"},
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
		t.Run(name, func(t *testing.T) { requireRefusal(t, CheckQuadlet(test.text, test.strict), test.want) })
	}
}

func requireRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestQuadletVolumesBelongToTheirApplication(t *testing.T) {
	const source = "[Container]\nImage=example:1\nVolume=data:/data:ro\nVolume=data.volume:/alt:rw\n"
	for _, id := range []string{"one", "two"} {
		got, err := NamespaceQuadletVolumes(source, id, false)
		if err != nil || !strings.Contains(got, "Volume=nas-v2-qv-"+id+".data-volume:/data:ro") ||
			!strings.Contains(got, "Volume=nas-v2-qv-"+id+".data.volume-volume:/alt:rw") {
			t.Fatalf("%s: %s, %v", id, got, err)
		}
	}
	for _, name := range []string{"systemd-nas-v2-media-library", "nas-v2-qv-other.data-volume"} {
		if err := CheckQuadlet(strings.Replace(source, "data:", name+":", 1), false); err == nil {
			t.Errorf("accepted reserved volume %s", name)
		}
	}
}
