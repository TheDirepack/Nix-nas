package podman

import (
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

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
