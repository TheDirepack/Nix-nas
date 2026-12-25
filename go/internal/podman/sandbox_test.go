package podman

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestCPUQuotaProjections(t *testing.T) {
	for _, percent := range []float64{0.0000123, 0.1, 33.33333333333333, 50, 125, 800} {
		resources := appmodel.Resources{CPUQuotaPercent: &percent}
		want := strconv.FormatFloat(percent/100, 'g', 12, 64)
		args, err := sessionResourceArgs(resources)
		if err != nil || !slices.Equal(args, []string{"--cpus", want}) {
			t.Fatalf("session quota %v: %v, %v", percent, args, err)
		}
		if lines := quadletResourceLines(resources); !slices.Equal(lines, []string{"PodmanArgs=--cpus=" + want}) {
			t.Fatalf("quadlet quota %v: %v", percent, lines)
		}
	}
}

func withTmpfs(path, size string) appmodel.Sandbox {
	var sandbox appmodel.Sandbox
	sandbox.Tmpfs = append(sandbox.Tmpfs, struct {
		Path      string
		SizeBytes json.Number
	}{Path: path, SizeBytes: json.Number(size)})
	return sandbox
}

func TestSandboxRejectsMountOptionInjectionAndHostRoots(t *testing.T) {
	for name, sandbox := range map[string]appmodel.Sandbox{
		"tmpfs option injection": withTmpfs("/var/tmp:exec,suid,dev,mode=4777", ""),
		"tmpfs relative":         withTmpfs("var/tmp", ""),
		"tmpfs root":             withTmpfs("/", ""),
		"tmpfs control plane":    withTmpfs("/run/nas-control", ""),
		"writable root":          {WritablePaths: []string{"/"}},
		"writable control plane": {WritablePaths: []string{"/var/lib/nas-control/apps"}},
		"writable colon":         {WritablePaths: []string{"/srv/app:ro"}},
		"writable traversal":     {WritablePaths: []string{"/srv/../etc"}},
	} {
		if _, err := sessionSandboxArgs("demo", sandbox, true); err == nil {
			t.Errorf("%s: OCI sandbox accepted an unsafe path", name)
		}
		if _, err := quadletSandboxLines("demo", sandbox, true); err == nil {
			t.Errorf("%s: Quadlet sandbox accepted an unsafe path", name)
		}
	}
}

func TestSandboxRendersSafeTmpfsAndWritablePaths(t *testing.T) {
	args, err := sessionSandboxArgs("demo", withTmpfs("/var/tmp", "67108864"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--tmpfs") || !slices.Contains(args, "/var/tmp:size=67108864") {
		t.Fatalf("OCI tmpfs was not rendered: %v", args)
	}
	// A setting that is absent has its safe value, as in a Quadlet.
	if !slices.Contains(args, "--read-only") || !slices.Contains(args, "no-new-privileges") {
		t.Fatalf("a session without explicit settings has an open sandbox: %v", args)
	}
	quadlet, err := quadletSandboxLines("demo", withTmpfs("/var/tmp", "67108864"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(quadlet, func(line string) bool {
		return strings.HasPrefix(line, "Tmpfs=") && strings.Contains(line, "/var/tmp:size=67108864")
	}) {
		t.Fatalf("Quadlet tmpfs was not rendered: %v", quadlet)
	}
}

func TestContainersHaveNoRightsBeyondTheirClasses(t *testing.T) {
	host := appmodel.Sandbox{Mode: "inherit", UserNamespace: "host", AddCapabilities: []string{"own-files"}, DropCapabilities: []string{"CAP_DAC_OVERRIDE"}}
	for _, test := range []struct {
		sandbox          appmodel.Sandbox
		quadlet, session string
	}{
		{appmodel.Sandbox{Mode: "inherit"}, "DropCapability=all UIDMap=0:1710620672:65536 GIDMap=0:1710620672:65536",
			"--cap-drop all --uidmap 0:1710620672:65536 --gidmap 0:1710620672:65536"},
		{host, "DropCapability=all AddCapability=CAP_CHOWN CAP_FOWNER CAP_FSETID",
			"--cap-drop all --cap-add CAP_CHOWN --cap-add CAP_FOWNER --cap-add CAP_FSETID"},
	} {
		lines, err := quadletSandboxLines("web", test.sandbox, true)
		if err != nil || strings.Join(lines, " ") != test.quadlet {
			t.Errorf("Quadlet: %q, %v", lines, err)
		}
		args, err := sessionSandboxArgs("web", test.sandbox, true)
		if err != nil || strings.Join(args, " ") != test.session {
			t.Errorf("session: %q, %v", args, err)
		}
	}
}
