package podman

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// PythonBuildUnit builds the image before every start of the application.
// Podman reuses the layers of an unchanged source and picks up a newer base
// image when it can reach the registry.
func PythonBuildUnit(id, containerfile, source string, unit []string) (string, error) {
	file, err := quadletPath(containerfile, "Python Containerfile")
	if err != nil {
		return "", err
	}
	directory, err := quadletPath(source, "Python source")
	if err != nil {
		return "", err
	}
	label := "nas-v2-python=" + id
	return strings.Join(slices.Concat([]string{"[Unit]", "Description=Image build of Managed Services V2 application " + id}, unit, []string{
		"", "[Build]", "ImageTag=" + PythonImage(id), "Label=" + label, "Pull=newer",
		"File=" + strings.ReplaceAll(file, "%", "%%"), "SetWorkingDirectory=" + strings.ReplaceAll(directory, "%", "%%"),
		"", "[Service]", "RemainAfterExit=no", fmt.Sprintf("TimeoutStartSec=%d", appmodel.PythonBuildSeconds),
		"ExecStartPost=-/run/current-system/sw/bin/podman image prune --force --filter label=" + label, "",
	}), "\n"), nil
}

// PythonImage names the image that PythonBuildUnit builds.
func PythonImage(id string) string { return "localhost/nas-v2-python-" + id + ":latest" }

func pythonContainerLines(id string, runtime appmodel.PythonRuntime) ([]string, error) {
	if !workloadrule.PythonIdentity(int(runtime.UID), int(runtime.GID), false) {
		return nil, errors.New("a Python application may not run as root")
	}
	argv := []string{"-m", runtime.Entrypoint.Module}
	if runtime.Entrypoint.Module == "" {
		if !fs.ValidPath(runtime.Entrypoint.Script) {
			return nil, errors.New("Python script must be a path within the application source")
		}
		argv = []string{"/app/" + runtime.Entrypoint.Script}
	}
	command, err := quadletCommand(append(argv, runtime.Entrypoint.Args...))
	if err != nil {
		return nil, err
	}
	lines := []string{"Image=nas-v2-" + id + ".build", "Entrypoint=python", command,
		fmt.Sprintf("User=%d", runtime.UID), fmt.Sprintf("Group=%d", runtime.GID), "DropCapability=all"}
	environment, err := quadletPairs("Environment", runtime.Environment)
	if err != nil {
		return nil, err
	}
	return append(lines, environment...), nil
}
