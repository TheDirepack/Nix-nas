package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2service"
)

// The application source is copied into its image, so it stays small enough to
// read on every apply.
const (
	maxPythonSourceFiles = 10000
	maxPythonSourceBytes = 256 << 20
)

// pythonBuildSeconds bounds one image build, which may download the base image
// and the dependencies.
const pythonBuildSeconds = 900

const pythonUV = "uv==0.14.0"

type pythonRuntime struct {
	Entrypoint struct {
		Module, Script string
		Args           []string
	}
	RequireHashes *bool
	Environment   map[string]string
	UID, GID      uint32
	Restart       string
}

type pythonSource struct {
	path, hash  string
	directories []string
	files       map[string]bool
}

// readPythonSource hashes the source tree of a Python application. A link that
// leaves the tree is refused: the image build would not contain its target.
func readPythonSource(appRoot, id, source string) (pythonSource, error) {
	result := pythonSource{files: map[string]bool{}}
	path, err := managedPath(filepath.Join(appRoot, id), id, source, fs.ModeDir)
	if err != nil {
		return result, err
	}
	result.path = path
	root, err := os.OpenRoot(path)
	if err != nil {
		return result, err
	}
	defer root.Close()
	tree, count, size := sha256.New(), 0, int64(0)
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if count++; count > maxPythonSourceFiles {
			return fmt.Errorf("Python source of %q has more than %d files", id, maxPythonSourceFiles)
		}
		if entry.IsDir() {
			result.directories = append(result.directories, filepath.Join(path, name))
			return nil
		}
		// Root follows a link only within the source.
		info, err := root.Stat(name)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("Python source %s must be a regular file, or a link to one within the source", name)
		}
		file, err := root.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		content := sha256.New()
		length, err := io.Copy(content, io.LimitReader(file, maxPythonSourceBytes-size+1))
		if err != nil {
			return err
		}
		if size += length; size > maxPythonSourceBytes {
			return fmt.Errorf("Python source of %q is larger than %d MiB", id, maxPythonSourceBytes>>20)
		}
		result.files[name] = true
		fmt.Fprintf(tree, "%q %x\n", name, content.Sum(nil))
		return nil
	})
	result.hash = fmt.Sprintf("%x", tree.Sum(nil))
	return result, err
}

// containerfile installs the locked dependencies before it copies the source,
// so that a source change does not install them again.
func (source pythonSource) containerfile(image string, runtime pythonRuntime) (string, error) {
	if !inputrule.Image(image) {
		return "", errors.New("Python base image is not an image reference")
	}
	lines := []string{"FROM " + image, "ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1", "WORKDIR /app"}
	const pip = "RUN python -m pip install --no-cache-dir --root-user-action=ignore "
	project, lock := source.files["pyproject.toml"], source.files["uv.lock"]
	switch {
	case lock && !project:
		return "", errors.New("a Python project with uv.lock also needs pyproject.toml")
	case lock:
		lines = append(lines, pip+pythonUV, "COPY pyproject.toml uv.lock ./",
			"RUN UV_PROJECT_ENVIRONMENT=/opt/venv UV_PYTHON_DOWNLOADS=never uv sync --locked --no-dev --no-install-project --no-cache",
			"ENV PATH=/opt/venv/bin:$PATH")
	case source.files["requirements.txt"]:
		install := pip
		if runtime.RequireHashes == nil || *runtime.RequireHashes {
			install += "--require-hashes "
		}
		lines = append(lines, "COPY requirements.txt ./", install+"-r requirements.txt")
	case project:
		return "", errors.New("a Python project needs uv.lock or requirements.txt, so that its dependencies are pinned")
	}
	// The application does not run as the owner of its source.
	return strings.Join(append(lines, "COPY --chmod=a+rX . .", ""), "\n"), nil
}

// pythonBuildUnit builds the image before every start of the application.
// Podman reuses the layers of an unchanged source and picks up a newer base
// image when it can reach the registry.
func pythonBuildUnit(id, containerfile, source string, unit []string) (string, error) {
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
		"", "[Build]", "ImageTag=" + pythonImage(id), "Label=" + label, "Pull=newer",
		"File=" + strings.ReplaceAll(file, "%", "%%"), "SetWorkingDirectory=" + strings.ReplaceAll(directory, "%", "%%"),
		"", "[Service]", "RemainAfterExit=no", fmt.Sprintf("TimeoutStartSec=%d", pythonBuildSeconds),
		"ExecStartPost=-/run/current-system/sw/bin/podman image prune --force --filter label=" + label, "",
	}), "\n"), nil
}

func pythonImage(id string) string { return "localhost/nas-v2-python-" + id + ":latest" }

func pythonContainerLines(id string, runtime pythonRuntime) ([]string, error) {
	if !v2service.PythonIdentity(int(runtime.UID), int(runtime.GID), false) {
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
	for _, name := range slices.Sorted(maps.Keys(runtime.Environment)) {
		if name == "" || strings.ContainsRune(name, '=') || !v2request.SafeDirectiveValue(name) {
			return nil, fmt.Errorf("invalid environment variable name %q", name)
		}
		value := runtime.Environment[name]
		if !v2request.SafeDirectiveValue(value) {
			return nil, fmt.Errorf("invalid environment value for %q", name)
		}
		lines = append(lines, "Environment="+systemdExecQuote(name+"="+value))
	}
	return lines, nil
}
