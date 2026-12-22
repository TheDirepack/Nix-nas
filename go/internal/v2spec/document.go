// Package v2spec reads and validates Managed Services V2 desired documents.
package v2spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

const maxYAMLBytes = 16 << 20

type DocumentError struct {
	Code string
	Path string
	Err  error
}

func (e *DocumentError) Error() string { return fmt.Sprintf("%s: %v", e.Path, e.Err) }
func (e *DocumentError) Unwrap() error { return e.Err }

func documentError(code, location string, err error) error {
	return &DocumentError{Code: code, Path: location, Err: err}
}

func Parse(data []byte) (map[string]any, error) {
	document, _, err := ParseWithNode(data)
	return document, err
}

// ParseWithNode returns the bounded semantic document and its original YAML tree.
func ParseWithNode(data []byte) (map[string]any, *yaml.Node, error) {
	budget := v2request.MaxYAMLNodes
	return parseYAMLDocument(data, false, &budget)
}

// ParseComposeDocument applies the same node budget to Compose source and provider model YAML.
func ParseComposeDocument(data []byte) (map[string]any, error) {
	budget := v2request.MaxYAMLNodes
	value, _, err := parseYAMLDocument(data, true, &budget)
	return value, err
}

func parseYAMLDocument(data []byte, compose bool, budget *int) (map[string]any, *yaml.Node, error) {
	if len(data) > maxYAMLBytes {
		return nil, nil, documentError("yaml-size", "$", errors.New("desired YAML exceeds 16 MiB"))
	}
	if !utf8.Valid(data) {
		return nil, nil, documentError("yaml-parse", "$", errors.New("desired YAML must be valid UTF-8"))
	}
	decoder := yaml.NewDecoder(bytes.NewReader(yamlParserInput(data)))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil, documentError("yaml-empty", "$", errors.New("desired YAML must not be empty"))
		}
		return nil, nil, documentError("yaml-parse", "$", err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, nil, documentError("yaml-parse", "$", errors.New("expected one YAML document"))
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 {
		return nil, nil, documentError("yaml-root", "$", errors.New("expected one YAML document"))
	}
	state := traversal{remaining: *budget, ancestors: make(map[*yaml.Node]bool), compose: compose}
	value, err := state.expand(document.Content[0], "$", 0)
	*budget = state.remaining
	if err != nil {
		return nil, nil, err
	}
	if value == nil {
		return nil, nil, documentError("yaml-empty", "$", errors.New("desired YAML must not be null"))
	}
	result, ok := value.(map[string]any)
	if !ok {
		return nil, nil, documentError("yaml-root", "$", errors.New("desired YAML must be a mapping"))
	}
	return result, &document, nil
}

// The YAML parser accepts a 1.1 directive. The scalar decoder below applies
// 1.2 rules, so translate only the preamble for the parser and keep the source bytes.
func yamlParserInput(source []byte) []byte {
	at := 0
	if bytes.HasPrefix(source, []byte("\xef\xbb\xbf")) {
		at = 3
	}
	for at < len(source) {
		size := bytes.IndexAny(source[at:], "\r\n")
		if size < 0 {
			size = len(source) - at
		}
		line := source[at : at+size]
		fields := bytes.Fields(line)
		if len(fields) != 0 && !bytes.HasPrefix(fields[0], []byte("#")) {
			if !bytes.HasPrefix(line, []byte("%")) {
				break
			}
			if len(fields) >= 2 && bytes.Equal(fields[0], []byte("%YAML")) && bytes.Equal(fields[1], []byte("1.2")) {
				translated := bytes.Clone(source)
				translated[at+bytes.Index(line, fields[1])+2] = '1'
				return translated
			}
		}
		at += size + 1
	}
	return source
}

type traversal struct {
	remaining int
	ancestors map[*yaml.Node]bool
	compose   bool
}

func (t *traversal) expand(node *yaml.Node, location string, depth int) (any, error) {
	if t.ancestors[node] {
		return nil, documentError("yaml-cycle", location, errors.New("YAML alias cycle"))
	}
	if t.compose && depth > 128 && (node.Kind == yaml.MappingNode || node.Kind == yaml.SequenceNode) {
		return nil, documentError("yaml-depth", location, errors.New("Compose YAML nests containers deeper than 128 levels"))
	}
	remaining, decision := v2request.ReserveNode(t.remaining, depth)
	switch decision {
	case v2request.DepthExceeded:
		return nil, documentError("yaml-depth", location, errors.New("YAML nesting exceeds 200"))
	case v2request.NodesExceeded:
		return nil, documentError("yaml-nodes", location, errors.New("YAML exceeds 200,000 expanded nodes"))
	case v2request.NodeAccepted:
		t.remaining = remaining
	}
	t.ancestors[node] = true
	defer delete(t.ancestors, node)

	switch node.Kind {
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, documentError("yaml-parse", location, errors.New("unresolved YAML alias"))
		}
		if !t.compose {
			depth++
		}
		return t.expand(node.Alias, location, depth)
	case yaml.MappingNode:
		if node.ShortTag() == "!!map" {
			return t.expandMap(node, location, depth)
		}
	case yaml.SequenceNode:
		if node.ShortTag() != "!!seq" {
			break
		}
		items := make([]any, 0, min(len(node.Content), t.remaining))
		for index, child := range node.Content {
			childLocation := fmt.Sprintf("%s[%d]", location, index)
			item, err := t.expand(child, childLocation, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		return items, nil
	case yaml.ScalarNode:
		if t.compose && node.ShortTag() == "!!timestamp" {
			return node.Value, nil
		}
		return scalar(node, location)
	case yaml.DocumentNode:
		return nil, documentError("yaml-type", location, errors.New("unexpected nested YAML document"))
	}
	return nil, documentError("yaml-type", location, errors.New("YAML value is not JSON-compatible"))
}

func (t *traversal) expandMap(node *yaml.Node, location string, depth int) (map[string]any, error) {
	values := make(map[string]any)
	var merged any
	haveMerge := false
	for index := 0; index < len(node.Content); index += 2 {
		key, child := node.Content[index], node.Content[index+1]
		if key.Kind == yaml.ScalarNode && key.ShortTag() == "!!merge" {
			if haveMerge {
				return nil, documentError("yaml-parse", location, errors.New("duplicate YAML merge key"))
			}
			var err error
			merged, err = t.expand(child, location+".<<", depth+1)
			if err != nil {
				return nil, err
			}
			haveMerge = true
			continue
		}
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			return nil, documentError("yaml-type", location, errors.New("YAML mapping keys must be strings"))
		}
		childLocation := location + "." + key.Value
		if _, present := values[key.Value]; present {
			return nil, documentError("yaml-parse", childLocation, errors.New("duplicate YAML mapping key"))
		}
		value, err := t.expand(child, childLocation, depth+1)
		if err != nil {
			return nil, err
		}
		values[key.Value] = value
	}
	if haveMerge {
		if err := mergeMappings(values, merged); err != nil {
			return nil, documentError("yaml-type", location+".<<", err)
		}
	}
	return values, nil
}

func mergeMappings(destination map[string]any, merged any) error {
	sources, ok := merged.([]any)
	if !ok {
		sources = []any{merged}
	}
	for _, source := range sources {
		mapping, ok := source.(map[string]any)
		if !ok {
			return errors.New("YAML merge requires a mapping or a sequence of mappings")
		}
		for key, value := range mapping {
			if _, present := destination[key]; !present {
				destination[key] = value
			}
		}
	}
	return nil
}

var integerPattern = regexp.MustCompile(`^[+-]?(?:[0-9][0-9_]*|0b[01_]+|0o[0-7_]+|0x[0-9a-fA-F_]+)$`)
var floatPattern = regexp.MustCompile(`^[+-]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9][0-9_]*)?$`)

func scalar(node *yaml.Node, location string) (any, error) {
	tag := node.ShortTag()
	if node.Style == 0 && tag != "!!timestamp" && integerPattern.MatchString(node.Value) {
		tag = "!!int"
	}
	switch tag {
	case "!!str":
		return node.Value, nil
	case "!!null":
		if node.Value == "" || node.Value == "~" || isCaseVariant(node.Value, "null", "Null", "NULL") {
			return nil, nil
		}
	case "!!bool":
		switch {
		case isCaseVariant(node.Value, "true", "True", "TRUE"):
			return true, nil
		case isCaseVariant(node.Value, "false", "False", "FALSE"):
			return false, nil
		}
	case "!!int":
		if number, ok := parseInteger(node.Value); ok {
			return number, nil
		}
	case "!!float":
		if floatPattern.MatchString(node.Value) {
			plain := strings.ReplaceAll(node.Value, "_", "")
			if number, err := strconv.ParseFloat(plain, 64); err == nil {
				return json.Number(strconv.FormatFloat(number, 'g', -1, 64)), nil
			}
		}
	}
	return nil, documentError("yaml-type", location, errors.New("YAML scalar is not JSON-compatible"))
}

func isCaseVariant(value, lower, title, upper string) bool {
	return value == lower || value == title || value == upper
}

func parseInteger(value string) (json.Number, bool) {
	if len(value) > 4300 || !integerPattern.MatchString(value) {
		return "", false
	}
	plain := strings.ReplaceAll(value, "_", "")
	digits := strings.TrimLeft(plain, "+-")
	base := 10
	switch {
	case strings.HasPrefix(digits, "0x"):
		base = 16
	case strings.HasPrefix(digits, "0o"):
		base = 8
	case strings.HasPrefix(digits, "0b"):
		base = 2
	}
	if base != 10 {
		sign := plain[:len(plain)-len(digits)]
		plain = sign + digits[2:]
	}
	number, ok := new(big.Int).SetString(plain, base)
	if !ok {
		return "", false
	}
	return json.Number(number.String()), true
}
