package appspec

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
)

// ReadYAML reads a bounded snapshot of a desired-state document.
func ReadYAML(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxYAMLBytes+1))
	if err != nil {
		return nil, documentError("io-read", "$", err)
	}
	if len(data) > maxYAMLBytes {
		return nil, documentError("yaml-size", "$", errors.New("desired YAML exceeds 16 MiB"))
	}
	return data, nil
}

// ParseFiles combines the files of one authority into a single document. The
// files share one size and node budget. Every entry has exactly one owner, so
// two files cannot silently override each other.
func ParseFiles(files map[string][]byte) (map[string]any, error) {
	if len(files) == 0 {
		return nil, documentError("yaml-empty", "$", errors.New("desired state directory contains no YAML files"))
	}
	size, budget := 0, documentrule.MaxYAMLNodes
	result, owners := make(object), map[string]string{}
	claim := func(location, name string) error {
		if owner, taken := owners[location]; taken {
			return documentError("duplicate-entry", location, fmt.Errorf("defined in both %s and %s", owner, name))
		}
		owners[location] = name
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if size += len(files[name]); size > maxYAMLBytes {
			return nil, documentError("yaml-size", "$", errors.New("desired YAML exceeds 16 MiB"))
		}
		document, _, err := parseYAMLDocument(files[name], false, &budget)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(files) > 1 && document["schemaVersion"] == nil {
			return nil, fmt.Errorf("%s: %w", name, documentError("schema", "$.schemaVersion", errors.New("schemaVersion is required")))
		}
		for key, value := range document {
			previous, present := result[key]
			if key == "schemaVersion" {
				if present && !reflect.DeepEqual(previous, value) {
					return nil, documentError("duplicate-entry", "$.schemaVersion", fmt.Errorf("%s uses a different schema version", name))
				}
				result[key] = value
				continue
			}
			section, isSection := value.(object)
			if Section(key) && !isSection && len(files) > 1 {
				return nil, fmt.Errorf("%s: %w", name, documentError("schema", "$."+key, errors.New("must be a mapping")))
			}
			if !isSection || !Section(key) {
				if err := claim("$."+key, name); err != nil {
					return nil, err
				}
				result[key] = value
				continue
			}
			merged, _ := previous.(object)
			if merged == nil {
				merged = make(object)
				result[key] = merged
			}
			for id, entry := range section {
				if err := claim("$."+key+"."+id, name); err != nil {
					return nil, err
				}
				merged[id] = entry
			}
		}
	}
	return result, nil
}

// Sections lists the document maps whose entries can live in different files.
var Sections = []string{"storageResources", "credentials", "networkProfiles", "services"}

// Section reports whether key is one of Sections.
func Section(key string) bool { return slices.Contains(Sections, key) }
