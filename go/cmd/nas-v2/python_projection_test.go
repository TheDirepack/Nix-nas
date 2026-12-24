package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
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

func TestPythonSourceHashFollowsItsContent(t *testing.T) {
	appRoot, directory := pythonFixture(t, "lib/util.py")
	hash := func() string {
		t.Helper()
		source, err := readPythonSource(appRoot, "demo", directory)
		if err != nil {
			t.Fatal(err)
		}
		if len(source.directories) != 2 || !source.files["lib/util.py"] {
			t.Fatalf("source = %+v", source)
		}
		return source.hash
	}
	seen := map[string]bool{hash(): true}
	if !seen[hash()] {
		t.Fatal("an unchanged source has a new hash")
	}
	for _, change := range []func() error{
		func() error { return os.WriteFile(filepath.Join(directory, "lib/util.py"), []byte("new"), 0o600) },
		func() error {
			return os.Rename(filepath.Join(directory, "demo.py"), filepath.Join(directory, "app.py"))
		},
		func() error { return os.Symlink("app.py", filepath.Join(directory, "main.py")) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if value := hash(); seen[value] {
			t.Fatalf("hash %s did not change", value)
		} else {
			seen[value] = true
		}
	}
}

func TestPythonSourceCannotLeaveItsDirectory(t *testing.T) {
	for name, target := range map[string]string{
		"absolute": "/etc/passwd", "parent": "../secret", "directory": "lib", "missing": "nothing.py",
	} {
		t.Run(name, func(t *testing.T) {
			appRoot, directory := pythonFixture(t, "../secret", "lib/util.py")
			if err := os.Symlink(target, filepath.Join(directory, "link")); err != nil {
				t.Fatal(err)
			}
			if _, err := readPythonSource(appRoot, "demo", directory); err == nil {
				t.Errorf("link to %s was accepted", target)
			}
		})
	}
	appRoot, _ := pythonFixture(t)
	other := filepath.Join(appRoot, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readPythonSource(appRoot, "demo", other); err == nil {
		t.Error("the source of another application was accepted")
	}
}

func TestContainerfileInstallsOnlyPinnedDependencies(t *testing.T) {
	no := false
	for _, test := range []struct {
		name, image, files string
		requireHashes      *bool
		want, refusal      string
	}{
		{name: "no dependencies", want: "WORKDIR /app\nCOPY"},
		{name: "requirements", files: "requirements.txt", want: "--require-hashes -r requirements.txt\nCOPY"},
		{name: "requirements without hashes", files: "requirements.txt", requireHashes: &no, want: "--root-user-action=ignore -r requirements.txt\nCOPY"},
		{name: "project", files: "pyproject.toml uv.lock", want: "uv sync --locked"},
		{name: "project prefers its lock", files: "pyproject.toml uv.lock requirements.txt", want: "uv sync --locked"},
		{name: "project with requirements", files: "pyproject.toml requirements.txt", want: "--require-hashes -r requirements.txt"},
		{name: "unpinned project", files: "pyproject.toml", refusal: "uv.lock or requirements.txt"},
		{name: "lock alone", files: "uv.lock", refusal: "also needs pyproject.toml"},
		{name: "injected instruction", image: "python:3\nRUN id", refusal: "not an image reference"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := pythonSource{files: map[string]bool{}}
			for name := range strings.FieldsSeq(test.files) {
				source.files[name] = true
			}
			if test.image == "" {
				test.image = "python:3-slim"
			}
			got, err := source.containerfile(test.image, appmodel.PythonRuntime{RequireHashes: test.requireHashes})
			if test.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), test.refusal) {
					t.Fatalf("error = %v, want %q", err, test.refusal)
				}
				return
			}
			if err != nil || !strings.HasPrefix(got, "FROM python:3-slim\n") || !strings.Contains(got, test.want) {
				t.Fatalf("Containerfile (%v):\n%s", err, got)
			}
		})
	}
}

func TestPythonContainerRefusesRootAndInjection(t *testing.T) {
	base := func() appmodel.PythonRuntime {
		runtime := appmodel.PythonRuntime{UID: 1500, GID: 1500}
		runtime.Entrypoint.Module = "demo"
		return runtime
	}
	if _, err := pythonContainerLines("demo", base()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*appmodel.PythonRuntime){
		"root user":  func(runtime *appmodel.PythonRuntime) { runtime.UID = 0 },
		"root group": func(runtime *appmodel.PythonRuntime) { runtime.GID = 0 },
		"script outside": func(runtime *appmodel.PythonRuntime) {
			runtime.Entrypoint.Module, runtime.Entrypoint.Script = "", "../demo.py"
		},
		"no entrypoint":       func(runtime *appmodel.PythonRuntime) { runtime.Entrypoint.Module = "" },
		"argument injection":  func(runtime *appmodel.PythonRuntime) { runtime.Entrypoint.Args = []string{"a\nUser=0"} },
		"environment name":    func(runtime *appmodel.PythonRuntime) { runtime.Environment = map[string]string{"A=B": "c"} },
		"environment newline": func(runtime *appmodel.PythonRuntime) { runtime.Environment = map[string]string{"A": "b\nUser=0"} },
		"empty variable name": func(runtime *appmodel.PythonRuntime) { runtime.Environment = map[string]string{"": "b"} },
	} {
		runtime := base()
		change(&runtime)
		if lines, err := pythonContainerLines("demo", runtime); err == nil {
			t.Errorf("%s was accepted: %q", name, lines)
		}
	}
}

func TestPythonBuildUnitNameIsReserved(t *testing.T) {
	appRoot, directory := pythonFixture(t)
	input := strings.NewReplacer("SOURCE", directory).Replace(`{"services":{
		"demo":{"name":"Demo","runtime":{"type":"python","image":"python:3-slim","source":"SOURCE","uid":1500,"gid":1500,"entrypoint":{"module":"demo"}},"workload":{"kind":"daemon"}},
		"demo-build":{"name":"Other","runtime":{"type":"oci","image":"example"},"workload":{"kind":"daemon"}}},
		"derived":{"runtime":{"demo":{"ownerUnit":"nas-v2-demo.service"},"demo-build":{"ownerUnit":"nas-v2-demo-build.service"}}}}`)
	_, err := projectSystemd([]byte(input), systemdProjectionOptions{output: t.TempDir(), appRoot: appRoot})
	if err == nil || !strings.Contains(err.Error(), "takes the unit name of the image build") {
		t.Fatalf("error = %v", err)
	}
}
