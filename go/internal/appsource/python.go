package appsource

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

// The application source is copied into its image, so it stays small enough to
// read on every apply.
const (
	maxPythonSourceFiles = 10000
	maxPythonSourceBytes = 256 << 20
)

const pythonUV = "uv==0.14.0"

type Python struct {
	Path, Hash  string
	Directories []string
	files       map[string]bool
}

// ReadPython hashes the source tree of a Python application. A link that
// leaves the tree is refused: the image build would not contain its target.
func ReadPython(appRoot, id, source string) (Python, error) {
	result := Python{files: map[string]bool{}}
	path, err := ManagedPath(filepath.Join(appRoot, id), id, source, fs.ModeDir)
	if err != nil {
		return result, err
	}
	result.Path = path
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
			result.Directories = append(result.Directories, filepath.Join(path, name))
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
	result.Hash = fmt.Sprintf("%x", tree.Sum(nil))
	return result, err
}

// Containerfile installs the locked dependencies before it copies the source,
// so that a source change does not install them again.
func (source Python) Containerfile(image string, runtime appmodel.PythonRuntime) (string, error) {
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
