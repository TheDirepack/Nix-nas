package desiredstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
)

// Preamble starts every file that the control plane writes.
const Preamble = "# Nix NAS Managed Services V2\n# This file is primarily edited by the Nix NAS GUI. Git stores its history.\n"

const sharedFile = "shared.yaml"

type object = map[string]any

// entry identifies one item of a document section. The section is empty for a
// top-level value such as generation.
type entry struct{ section, id string }

func entries(document object) map[entry]any {
	result := map[entry]any{}
	for key, value := range document {
		if section, ok := value.(object); ok && appspec.Section(key) {
			for id, item := range section {
				result[entry{key, id}] = item
			}
		} else if key != "schemaVersion" {
			result[entry{"", key}] = value
		}
	}
	return result
}

// Distribute writes document to application files. An entry stays in the file
// that has it; a new service gets its own file, and a new resource joins the
// only file that uses it, or shared.yaml. Files with no change keep their bytes.
func (snapshot Snapshot) Distribute(document object) (Files, error) {
	return distribute(document, snapshot.Files, true)
}

// SplitByApplication gives each service its own file.
func (snapshot Snapshot) SplitByApplication() (Files, error) {
	document, err := snapshot.Document()
	if err != nil {
		return nil, err
	}
	return distribute(document, snapshot.Files, false)
}

// Applications returns the files of a new authority with this document.
func Applications(document object) (Files, error) { return distribute(document, nil, false) }

type yamlEntry struct {
	key, value *yaml.Node
	semantic   any
}

func distribute(document object, current Files, keepOwners bool) (Files, error) {
	for _, key := range appspec.Sections {
		if value, present := document[key]; present {
			if _, ok := value.(object); !ok {
				return nil, fmt.Errorf("desired-state section %s must be a mapping", key)
			}
		}
	}
	owners, sources := map[entry]string{}, map[entry]yamlEntry{}
	parsed := map[string]object{}
	for name, data := range current {
		semantic, node, err := appspec.ParseWithNode(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		parsed[name] = semantic
		for item, value := range entries(semantic) {
			if keepOwners {
				owners[item] = name
			}
			parent := node.Content[0]
			if item.section != "" {
				parent = MapEntry(parent, item.section)
			}
			if key, child := mapPair(parent, item.id); child != nil {
				sources[item] = yamlEntry{key, child, value}
			}
		}
	}

	wanted := entries(document)
	place(wanted, owners)
	documents := map[string]object{}
	for item, value := range wanted {
		name := owners[item]
		if documents[name] == nil {
			documents[name] = object{"schemaVersion": document["schemaVersion"]}
		}
		if item.section == "" {
			documents[name][item.id] = value
			continue
		}
		section, _ := documents[name][item.section].(object)
		if section == nil {
			section = object{}
			documents[name][item.section] = section
		}
		section[item.id] = value
	}
	if len(documents) == 0 {
		documents[sharedFile] = object{"schemaVersion": document["schemaVersion"]}
	}
	// The document schema requires a services mapping, also when it is empty.
	if services, present := document["services"].(object); present && len(services) == 0 {
		documents[slices.Min(slices.Collect(maps.Keys(documents)))]["services"] = services
	}

	// YAML anchors do not work across files. Entries that use them are written
	// again from their values.
	for _, reuse := range []bool{true, false} {
		files := Files{}
		for name, content := range documents {
			if previous, present := parsed[name]; present && reflect.DeepEqual(previous, content) {
				files[name] = current[name]
				continue
			}
			var known map[entry]yamlEntry
			if reuse {
				known = sources
			}
			data, err := render(content, known)
			if err != nil {
				return nil, err
			}
			files[name] = data
		}
		if result, err := appspec.ParseFiles(files); err == nil && reflect.DeepEqual(entries(result), wanted) {
			return files, files.check()
		}
	}
	return nil, errors.New("the desired state does not survive a split into application files")
}

// place selects a file for each entry that has none.
func place(wanted map[entry]any, owners map[entry]string) {
	users := map[entry]map[string]bool{}
	for item, value := range wanted {
		if item.section != "services" {
			continue
		}
		if owners[item] == "" {
			owners[item] = item.id + ".yaml"
		}
		service, _ := value.(object)
		for _, reference := range references(service) {
			if users[reference] == nil {
				users[reference] = map[string]bool{}
			}
			users[reference][owners[item]] = true
		}
	}
	for item := range wanted {
		if owners[item] != "" {
			continue
		}
		owners[item] = sharedFile
		if len(users[item]) == 1 {
			for name := range users[item] {
				owners[item] = name
			}
		}
	}
}

func references(service object) []entry {
	var result []entry
	attach := func(list, field, section string) {
		attachments, _ := service[list].([]any)
		for _, value := range attachments {
			attachment, _ := value.(object)
			if id, ok := attachment[field].(string); ok {
				result = append(result, entry{section, id})
			}
		}
	}
	attach("storage", "resource", "storageResources")
	attach("credentials", "credential", "credentials")
	if id, ok := service["networkProfile"].(string); ok {
		result = append(result, entry{"networkProfiles", id})
	}
	return result
}

// render writes one file. It copies the YAML of entries that have the same
// value in the current authority, so their comments stay.
func render(document object, known map[entry]yamlEntry) ([]byte, error) {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	add := func(parent *yaml.Node, item entry, value any) error {
		if source, ok := known[item]; ok && reflect.DeepEqual(source.semantic, value) {
			parent.Content = append(parent.Content, source.key, source.value)
			return nil
		}
		node, err := ValueNode(value)
		if err == nil {
			parent.Content = append(parent.Content, stringNode(item.id), node)
		}
		return err
	}
	for _, key := range slices.SortedFunc(maps.Keys(document), compareTopLevel) {
		section, ok := document[key].(object)
		if !ok || !appspec.Section(key) {
			if err := add(root, entry{"", key}, document[key]); err != nil {
				return nil, err
			}
			continue
		}
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, id := range slices.Sorted(maps.Keys(section)) {
			if err := add(node, entry{key, id}, section[id]); err != nil {
				return nil, err
			}
		}
		root.Content = append(root.Content, stringNode(key), node)
	}
	data, err := Encode(root)
	return append([]byte(Preamble), data...), err
}

func compareTopLevel(a, b string) int {
	rank := func(key string) int {
		if key == "schemaVersion" {
			return -2
		}
		return slices.Index(appspec.Sections, key)
	}
	if order := rank(a) - rank(b); order != 0 {
		return order
	}
	return strings.Compare(a, b)
}

func stringNode(value string) *yaml.Node {
	node := &yaml.Node{}
	node.SetString(value)
	return node
}

// ValueNode converts a parsed document value to YAML with sorted keys.
func ValueNode(value any) (*yaml.Node, error) {
	switch value := value.(type) {
	case object:
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, key := range slices.Sorted(maps.Keys(value)) {
			keyNode, _ := ValueNode(key)
			child, err := ValueNode(value[key])
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, keyNode, child)
		}
		return node, nil
	case []any:
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range value {
			child, err := ValueNode(item)
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, child)
		}
		return node, nil
	case json.Number:
		tag := "!!int"
		if strings.ContainsAny(value.String(), ".eE") {
			tag = "!!float"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value.String()}, nil
	default:
		node := new(yaml.Node)
		return node, node.Encode(value)
	}
}

// Encode renders a YAML node with the indentation of the control plane.
func Encode(node *yaml.Node) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := yaml.NewEncoder(&buffer)
	encoder.SetIndent(2)
	err := encoder.Encode(node)
	return buffer.Bytes(), errors.Join(err, encoder.Close())
}

// MapEntry returns the value of key in a YAML mapping, or nil.
func MapEntry(node *yaml.Node, key string) *yaml.Node {
	_, value := mapPair(node, key)
	return value
}

func mapPair(node *yaml.Node, key string) (name, value *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i], node.Content[i+1]
		}
	}
	return nil, nil
}
