package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

const editorPreamble = "# Nix NAS Managed Services V2\n# This file is primarily edited by the Nix NAS GUI. Git stores its history.\n"

func desiredRevision(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func createDesiredFile(path string, raw []byte) error {
	staging, err := os.CreateTemp(filepath.Dir(path), ".nas-v2-authority-")
	if err != nil {
		return err
	}
	defer os.Remove(staging.Name())
	_, writeErr := staging.Write(raw)
	if err := errors.Join(writeErr, staging.Chmod(0o640), staging.Sync(), staging.Close()); err != nil { // #nosec G302 -- desired state is readable by its assigned operations group
		return err
	}
	// Install only if no authority appeared while preparing the initial file.
	if err := os.Link(staging.Name(), path); err != nil {
		return err
	}
	return syncArtifactDirectory(filepath.Dir(path))
}

func writeDesiredState(path, expected string, raw []byte, effective map[string]any) (map[string]any, error) {
	lock, err := lockAuthority(path, -1)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	prior, info, err := readDesiredFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && expected == "":
		err = createDesiredFile(path, raw)
	case err != nil:
		return nil, err
	case expected == "":
		return nil, errors.New("desired-state revision is required to replace an existing authority")
	case expected != desiredRevision(prior):
		return nil, fmt.Errorf("desired-state revision conflict: expected %s, got %s", expected, desiredRevision(prior))
	default:
		err = replaceDesiredFile(path, info, prior, raw)
	}
	if err != nil {
		return nil, err
	}
	servicesValue := effective["services"]
	effectiveServices := servicesValue.(map[string]any)
	return map[string]any{"ok": true, "authority": path, "revision": desiredRevision(raw),
		"schemaVersion": effective["schemaVersion"], "services": len(effectiveServices)}, nil
}

func yamlValueNode(value any) (*yaml.Node, error) {
	switch value := value.(type) {
	case map[string]any:
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, key := range slices.Sorted(maps.Keys(value)) {
			keyNode, _ := yamlValueNode(key)
			valueNode, err := yamlValueNode(value[key])
			if err != nil {
				return nil, err
			}
			node.Content = append( /*@ perm(1/2), @*/ node.Content, keyNode, valueNode)
		}
		return node, nil
	case []any:
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range value {
			child, err := yamlValueNode(item)
			if err != nil {
				return nil, err
			}
			node.Content = append( /*@ perm(1/2), @*/ node.Content, child)
		}
		return node, nil
	case json.Number:
		tag := "!!int"
		if strings.ContainsAny(value.String(), ".eE") {
			tag = "!!float"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value.String()}, nil
	default:
		var node /*@@@*/ yaml.Node
		return &node, node.Encode(value)
	}
}

func yamlEditBytes(node *yaml.Node) ([]byte, error) {
	var buffer /*@@@*/ bytes.Buffer
	encoder := yaml.NewEncoder(&buffer)
	encoder.SetIndent(2)
	err := encoder.Encode(node)
	return buffer.Bytes(), errors.Join(err, encoder.Close())
}

func yamlMapEntry(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func setYAMLMapEntry(node *yaml.Node, key string, value *yaml.Node) {
	if current := yamlMapEntry(node, key); current != nil {
		value.HeadComment, value.LineComment, value.FootComment = current.HeadComment, current.LineComment, current.FootComment
		value.Anchor = current.Anchor
		if value.Tag == current.Tag && value.Kind == yaml.ScalarNode {
			value.Style = current.Style
		}
		*current = *value
		return
	}
	node.Content = append( /*@ perm(1/2), @*/ node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func editableYAMLMap(parent *yaml.Node, key string, semantic map[string]any) (*yaml.Node, error) {
	if current := yamlMapEntry(parent, key); current != nil && current.Kind == yaml.MappingNode {
		return current, nil
	}
	replacement, err := yamlValueNode(semantic)
	if err != nil {
		return nil, err
	}
	setYAMLMapEntry(parent, key, replacement)
	return yamlMapEntry(parent, key), nil
}

func applyModeToYAML(services *yaml.Node, id string, service map[string]any, mode string) error {
	workloadValue := service["workload"]
	workload, ok := workloadValue.(map[string]any)
	if !ok {
		return fmt.Errorf("service %q is missing its workload policy", id)
	}
	var activation string
	switch mode {
	case "off":
	case "always":
		if workload["kind"] == "daemon" {
			activation = "persistent"
		}
	case "on-demand":
		if workload["kind"] != "daemon" {
			return errors.New("only daemon workloads can use on-demand activation")
		}
		idleSecondsValue := workload["idleSeconds"]
		idle, ok := idleSecondsValue.(json.Number)
		if !ok || strings.HasPrefix(idle.String(), "-") || idle.String() == "0" {
			return errors.New("on-demand activation requires an explicit positive workload.idleSeconds value")
		}
		activation = "on-demand"
	default:
		return errors.New("service mode must be off, on-demand, or always")
	}
	node, err := editableYAMLMap(services, id, service)
	if err != nil {
		return err
	}
	enabled := mode != "off"
	setYAMLMapEntry(node, "enabled", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: fmt.Sprint(enabled)})
	service["enabled"] = enabled
	if activation != "" {
		workloadNode, err := editableYAMLMap(node, "workload", workload)
		if err != nil {
			return err
		}
		setYAMLMapEntry(workloadNode, "activation", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: activation})
		workload["activation"] = activation
	}
	return nil
}

func editDesiredModes(path string, modes map[string]string, options offlineOptions) (map[string]any, error) {
	ids := sortedStringKeys(modes)
	result := map[string]any{"ok": true, "authority": path, "changed": ids}
	if len(ids) == 0 {
		return result, nil
	}
	lock, err := lockAuthority(path, -1)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	raw, info, err := readDesiredFile(path)
	if err != nil {
		return nil, err
	}
	semantic, document, err := v2spec.ParseWithNode(raw)
	if err != nil {
		return nil, err
	}
	servicesValue := semantic["services"]
	services, ok := servicesValue.(map[string]any)
	if !ok {
		return nil, errors.New("managed services authority is missing its services mapping")
	}
	nodes, err := editableYAMLMap(document.Content[0], "services", services)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		serviceValue := services[id]
		service, known := serviceValue.(map[string]any)
		if !known || !v2ServiceID.MatchString(id) {
			return nil, fmt.Errorf("unknown Managed Services V2 service %q", id)
		}
		if err := applyModeToYAML(nodes, id, service, modes[id]); err != nil {
			return nil, err
		}
	}
	rendered, err := yamlEditBytes(document)
	if err != nil {
		return nil, err
	}
	updated, err := v2spec.Parse(rendered)
	if err != nil {
		return nil, err
	}
	// A shared anchor must not change a service outside the given edit.
	if !reflect.DeepEqual(updated, semantic) {
		return nil, errors.New("the selected mode edit would change other YAML values through a shared anchor")
	}
	if _, err := compileDocument(updated, options, false); err != nil {
		return nil, fmt.Errorf("desired-state update is invalid: %w", err)
	}
	if err := replaceDesiredFile(path, info, raw, rendered); err != nil {
		return nil, err
	}
	result["effectiveModes"] = modes
	return result, nil
}

func replaceDesiredInput(input io.Reader, options offlineOptions, expected string, jsonInput bool) (map[string]any, error) {
	raw, err := v2spec.ReadYAML(input)
	if err != nil {
		return nil, err
	}
	if jsonInput {
		var value /*@@@*/ map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if value == nil || decoder.Decode(new(any)) != io.EOF {
			return nil, errors.New("desired JSON input must be one object")
		}
		node, err := yamlValueNode(value)
		if err != nil {
			return nil, err
		}
		raw, err = yamlEditBytes(node)
		if err != nil {
			return nil, err
		}
		raw = append( /*@ perm(1/2), @*/ []byte(editorPreamble), raw...)
	}
	document, err := v2spec.Parse(raw)
	if err != nil {
		return nil, err
	}
	effective, err := compileDocument(document, options, false)
	if err != nil {
		return nil, err
	}
	return writeDesiredState(options.spec, expected, raw, effective)
}

func runEditor(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("editor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options /*@@@*/ offlineOptions
	flags.StringVar(&options.spec, "authority", "/var/lib/nas-control/services.yaml", "desired-state authority file")
	flags.StringVar(&options.schema, "schema", "/etc/nas-control/managed-services-v3.schema.json", "V3 schema path")
	flags.StringVar(&options.platform, "platform", "", "platform capability file")
	expected := flags.String("revision", "", "expected authority SHA-256")
	effectivePath := flags.String("effective", "", "last generated effective model")
	if len(args) == 0 || flags.Parse(args[1:]) != nil || flags.NArg() != 0 || !filepath.IsAbs(options.spec) {
		return 2
	}
	var result map[string]any
	var err error
	switch args[0] {
	case "document":
		result, err = inspectDesiredDocument(options.spec, options.schema)
	case "status":
		result, err = compiledStatus(options.spec, options.schema, *effectivePath)
	case "set-modes":
		var modes /*@@@*/ map[string]string
		if err = decodeDescriptor(io.LimitReader(input, 16<<20), &modes); err == nil && modes != nil {
			result, err = editDesiredModes(options.spec, modes, options)
		} else if err == nil {
			err = errors.New("service modes must be a JSON object")
		}
	case "replace-yaml", "replace-json":
		result, err = replaceDesiredInput(input, options, *expected, args[0] == "replace-json")
	default:
		err = errors.New("unknown editor action")
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
