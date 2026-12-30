// Package preset installs applications from descriptions that others wrote. A
// preset is one file. It comes from the catalogue, from a link or from the
// administrator, and is untrusted until the V2 compiler accepted it and the
// administrator saw what it asks for.
package preset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

const (
	format  = 1
	maxSize = 1 << 20

	serviceFile = "service.yaml"
	composeFile = "compose.yaml"
	firstFiles  = "files/"
)

// Preset describes an application.
type Preset struct {
	Format      int    `yaml:"format"`
	ID          string `yaml:"id"`
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Category    string `yaml:"category"`
	// Files holds service.yaml, compose.yaml for an application with several
	// containers, and files/RESOURCE/PATH for the first files of its storage.
	Files map[string]string `yaml:"files"`
	// Setup creates the first administrator.
	Setup *Setup `yaml:"setup"`
	// After tells what only the administrator can do.
	After string `yaml:"after"`

	raw []byte
}

// Digest identifies the exact text that was reviewed.
func (p Preset) Digest() string { return digest(p.raw) }

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Parse reads a preset and refuses everything that it does not know.
func Parse(raw []byte) (Preset, error) {
	if len(raw) > maxSize {
		return Preset{}, errors.New("the preset is larger than 1 MiB")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	preset := Preset{raw: raw}
	if err := decoder.Decode(&preset); err != nil {
		return Preset{}, errors.New("the preset must be a YAML mapping with recognized fields and valid values")
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Preset{}, errors.New("a preset is a single YAML document")
	}
	switch {
	case preset.Format != format:
		return Preset{}, fmt.Errorf("this version of the NAS reads presets of format %d, not %d", format, preset.Format)
	case !routerule.ValidID(preset.ID):
		return Preset{}, errors.New("id must be the name of an application, such as home-assistant")
	case preset.Name == "" || preset.Description == "":
		return Preset{}, errors.New("a preset needs a name and a description")
	case preset.Files[serviceFile] == "":
		return Preset{}, errors.New("a preset needs the file service.yaml")
	}
	if err := preset.Setup.validate(); err != nil {
		return Preset{}, err
	}
	for _, name := range slices.Sorted(maps.Keys(preset.Files)) {
		if name == serviceFile || name == composeFile {
			continue
		}
		resource, path, found := strings.Cut(strings.TrimPrefix(name, firstFiles), "/")
		if !strings.HasPrefix(name, firstFiles) || !found || !routerule.ValidID(resource) || !fs.ValidPath(path) || path == "." {
			return Preset{}, fmt.Errorf("a preset cannot have the file %q", name)
		}
	}
	return preset, nil
}

// images lists the container images that the preset downloads.
func (p Preset) images() []string {
	var service struct {
		Services map[string]struct {
			Runtime struct {
				Image string `yaml:"image"`
			} `yaml:"runtime"`
		} `yaml:"services"`
	}
	var compose struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	found := map[string]bool{}
	// The compiler reports a file that cannot be read.
	if yaml.Unmarshal([]byte(p.Files[serviceFile]), &service) == nil {
		for _, application := range service.Services {
			found[application.Runtime.Image] = true
		}
	}
	if yaml.Unmarshal([]byte(p.Files[composeFile]), &compose) == nil {
		for _, container := range compose.Services {
			found[container.Image] = true
		}
	}
	delete(found, "")
	return slices.Sorted(maps.Keys(found))
}
