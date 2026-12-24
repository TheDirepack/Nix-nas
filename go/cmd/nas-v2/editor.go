package main

import (
	"bytes"
	"cmp"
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

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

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
	return nascommon.FsyncDirectory(filepath.Dir(path))
}

// uncertainError marks a failure after the desired state may have changed.
type uncertainError struct{ error }

func (e uncertainError) Unwrap() error { return e.error }

type desiredChange func(desiredstate.Snapshot) (desiredstate.Files, error)

// compileChange checks the complete desired state that a change would make.
func compileChange(options compiler.Options, current desiredstate.Snapshot, change desiredChange) (desiredstate.Files, map[string]any, error) {
	files, err := change(current)
	if err != nil {
		return nil, nil, err
	}
	document, err := appspec.ParseFiles(files)
	if err != nil {
		return nil, nil, err
	}
	effective, err := compiler.Compile(document, options, false)
	if err == nil && options.Platform != "" {
		var units map[string]any
		// A GPU that is absent now is reported by the apply.
		units, err = compiler.CompileAvailable(document, options, true, func(string, error) bool { return true })
		if err == nil {
			err = projection.CheckUnits(units, cmp.Or(os.Getenv("NAS_V2_APP_ROOT"), appspec.AppRoot))
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("desired-state update is invalid: %w", err)
	}
	return files, effective, nil
}

// reviewDesiredChange compiles a change without saving it and returns the facts
// that the saved desired state does not have yet.
func reviewDesiredChange(options compiler.Options, expected string, change desiredChange) (map[string]any, error) {
	current, err := desiredstate.Read(options.Spec)
	if err != nil {
		return nil, err
	}
	if current.Revision() != expected {
		return nil, fmt.Errorf("desired-state revision conflict: expected %s, got %s", expected, current.Revision())
	}
	_, effective, err := compileChange(options, current, change)
	if err != nil {
		return nil, err
	}
	known := []map[string]string{}
	services := map[string]any{}
	// A saved state that no longer compiles has no accepted facts.
	if document, err := current.Document(); err == nil {
		if saved, err := compiler.Compile(document, options, false); err == nil {
			known = appspec.Review(saved)
			services = saved["services"].(map[string]any)
		}
	}
	added := slices.DeleteFunc(appspec.Review(effective), func(fact map[string]string) bool {
		// Every new application reaches the internet unless it says otherwise.
		// Asking each time would only teach people to confirm.
		if services[fact["service"]] == nil && fact["kind"] == appspec.ReachesInternet {
			return true
		}
		return slices.ContainsFunc(known, func(other map[string]string) bool { return maps.Equal(fact, other) })
	})
	return map[string]any{"ok": true, "review": added}, nil
}

// changeDesiredState publishes a complete validated set of files. The revision
// must be the one that the caller edited.
func changeDesiredState(options compiler.Options, expected string, change desiredChange) (map[string]any, error) {
	path := options.Spec
	lock, err := desiredstate.Lock(path, -1)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	current, err := desiredstate.Read(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && expected == "":
		current = desiredstate.Snapshot{}
	case err != nil:
		return nil, err
	case expected == "":
		return nil, errors.New("desired-state revision is required to replace an existing authority")
	case expected != current.Revision():
		return nil, fmt.Errorf("desired-state revision conflict: expected %s, got %s", expected, current.Revision())
	}
	files, effective, err := compileChange(options, current, change)
	if err != nil {
		return nil, err
	}
	if current.Files == nil {
		if err := createDesiredFile(path, files[desiredstate.SingleName(path)]); err != nil {
			return nil, err
		}
		current, err = desiredstate.Read(path)
	} else {
		current, err = current.Replace(files)
	}
	if err != nil {
		return nil, uncertainError{err}
	}
	return map[string]any{"ok": true, "authority": path, "revision": current.Revision(),
		"schemaVersion": effective["schemaVersion"], "services": len(statusMap(effective["services"]))}, nil
}

func setYAMLMapEntry(node *yaml.Node, key string, value *yaml.Node) {
	if current := desiredstate.MapEntry(node, key); current != nil {
		value.HeadComment, value.LineComment, value.FootComment = current.HeadComment, current.LineComment, current.FootComment
		value.Anchor = current.Anchor
		if value.Tag == current.Tag && value.Kind == yaml.ScalarNode {
			value.Style = current.Style
		}
		*current = *value
		return
	}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func editableYAMLMap(parent *yaml.Node, key string, semantic map[string]any) (*yaml.Node, error) {
	if current := desiredstate.MapEntry(parent, key); current != nil && current.Kind == yaml.MappingNode {
		return current, nil
	}
	replacement, err := desiredstate.ValueNode(semantic)
	if err != nil {
		return nil, err
	}
	setYAMLMapEntry(parent, key, replacement)
	return desiredstate.MapEntry(parent, key), nil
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

// editModesInFile changes the modes of the services that one file owns.
func editModesInFile(raw []byte, modes map[string]string, seen map[string]bool) ([]byte, error) {
	semantic, document, err := appspec.ParseWithNode(raw)
	if err != nil {
		return nil, err
	}
	services := statusMap(semantic["services"])
	var nodes *yaml.Node
	for _, id := range slices.Sorted(maps.Keys(modes)) {
		service := statusMap(services[id])
		if service == nil {
			continue
		}
		seen[id] = true
		if nodes == nil {
			if nodes, err = editableYAMLMap(document.Content[0], "services", services); err != nil {
				return nil, err
			}
		}
		if err := applyModeToYAML(nodes, id, service, modes[id]); err != nil {
			return nil, err
		}
	}
	if nodes == nil {
		return raw, nil
	}
	rendered, err := desiredstate.Encode(document)
	if err != nil {
		return nil, err
	}
	updated, err := appspec.Parse(rendered)
	if err != nil {
		return nil, err
	}
	// A shared anchor must not change a service outside the given edit.
	if !reflect.DeepEqual(updated, semantic) {
		return nil, errors.New("the selected mode edit would change other YAML values through a shared anchor")
	}
	return rendered, nil
}

func editDesiredModes(modes map[string]string, options compiler.Options) (map[string]any, error) {
	ids := slices.Sorted(maps.Keys(modes))
	result := map[string]any{"ok": true, "authority": options.Spec, "changed": ids}
	if len(ids) == 0 {
		return result, nil
	}
	current, err := desiredstate.Read(options.Spec)
	if err != nil {
		return nil, err
	}
	_, err = changeDesiredState(options, current.Revision(), func(current desiredstate.Snapshot) (desiredstate.Files, error) {
		seen, files := map[string]bool{}, desiredstate.Files{}
		for name, raw := range current.Files {
			edited, err := editModesInFile(raw, modes, seen)
			if err != nil {
				return nil, err
			}
			files[name] = edited
		}
		for _, id := range ids {
			if !seen[id] || !routerule.ValidID(id) {
				return nil, fmt.Errorf("unknown Managed Services V2 service %q", id)
			}
		}
		return files, nil
	})
	if err != nil {
		return nil, err
	}
	result["effectiveModes"] = modes
	return result, nil
}

func decodeJSONDocument(raw []byte) (map[string]any, []byte, error) {
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, nil, err
	}
	if value == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, nil, errors.New("desired JSON input must be one object")
	}
	node, err := desiredstate.ValueNode(value)
	if err != nil {
		return nil, nil, err
	}
	rendered, err := desiredstate.Encode(node)
	if err != nil {
		return nil, nil, err
	}
	// The YAML parser owns number and depth rules for both input formats.
	document, err := appspec.Parse(rendered)
	return document, append([]byte(desiredstate.Preamble), rendered...), err
}

// applicationFile returns the file name of an application in the authority.
func applicationFile(application string) (string, error) {
	name := application + ".yaml"
	if !documentrule.AuthorityFile(name) {
		return "", fmt.Errorf("invalid application file %q: use lowercase letters, digits and hyphens", application)
	}
	return name, nil
}

type documentInput struct {
	// application selects one file. Empty input replaces the whole document.
	revision, application string
	json                  bool
}

func replaceDesiredInput(input io.Reader, options compiler.Options, request documentInput) (map[string]any, error) {
	change, err := replacement(input, options, request)
	if err != nil {
		return nil, err
	}
	return changeDesiredState(options, request.revision, change)
}

// replacement reads the new content of one file or of the whole document.
func replacement(input io.Reader, options compiler.Options, request documentInput) (desiredChange, error) {
	raw, err := appspec.ReadYAML(input)
	if err != nil {
		return nil, err
	}
	var document map[string]any
	if request.json {
		document, raw, err = decodeJSONDocument(raw)
	} else {
		document, err = appspec.Parse(raw)
	}
	if err != nil {
		return nil, err
	}
	// JSON carries no comments, so apply its values to the YAML that is there.
	render := func(previous []byte) []byte {
		if request.json && previous != nil {
			if edited, ok := desiredstate.Edit(previous, document); ok {
				return edited
			}
		}
		return raw
	}
	return func(current desiredstate.Snapshot) (desiredstate.Files, error) {
		single := desiredstate.SingleName(options.Spec)
		if !current.Split {
			if request.application != "" && request.application+".yaml" != single {
				return nil, errors.New("the desired state is one file; split it before editing application files")
			}
			return desiredstate.Files{single: render(current.Files[single])}, nil
		}
		if request.application == "" {
			if !request.json {
				return nil, errors.New("the desired state has one file per application; name the application to replace")
			}
			return current.Distribute(document)
		}
		name, err := applicationFile(request.application)
		if err != nil {
			return nil, err
		}
		files := maps.Clone(current.Files)
		files[name] = render(files[name])
		return files, nil
	}, nil
}

func removeDesiredApplication(options compiler.Options, revision, application string) (map[string]any, error) {
	name, err := applicationFile(application)
	if err != nil {
		return nil, err
	}
	return changeDesiredState(options, revision, func(current desiredstate.Snapshot) (desiredstate.Files, error) {
		if _, present := current.Files[name]; !present || !current.Split {
			return nil, fmt.Errorf("the desired state has no application file %q", name)
		}
		files := maps.Clone(current.Files)
		delete(files, name)
		return files, nil
	})
}

func splitDesiredState(options compiler.Options, revision string) (map[string]any, error) {
	return changeDesiredState(options, revision, desiredstate.Snapshot.SplitByApplication)
}

func runEditor(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("editor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options compiler.Options
	flags.StringVar(&options.Spec, "authority", documentrule.DefaultAuthority, "desired-state authority")
	flags.StringVar(&options.Schema, "schema", "/etc/nas-control/managed-services-v3.schema.json", "V3 schema path")
	flags.StringVar(&options.Platform, "platform", "", "platform capability file")
	expected := flags.String("revision", "", "expected authority SHA-256")
	application := flags.String("application", "", "application file to edit")
	effectivePath := flags.String("effective", "", "last generated effective model")
	if len(args) == 0 || flags.Parse(args[1:]) != nil || flags.NArg() != 0 || !filepath.IsAbs(options.Spec) {
		return 2
	}
	var result map[string]any
	var err error
	switch args[0] {
	case "document":
		result, err = inspectDesiredDocument(options.Spec, options.Schema)
	case "status":
		result, err = compiledStatus(options.Spec, options.Schema, *effectivePath)
	case "set-modes":
		var modes map[string]string
		if err = statefile.DecodeDescriptor(io.LimitReader(input, 16<<20), &modes); err == nil && modes != nil {
			result, err = editDesiredModes(modes, options)
		} else if err == nil {
			err = errors.New("service modes must be a JSON object")
		}
	case "replace-yaml", "replace-json":
		result, err = replaceDesiredInput(input, options, documentInput{revision: *expected, application: *application, json: args[0] == "replace-json"})
	case "remove-application":
		result, err = removeDesiredApplication(options, *expected, *application)
	case "split":
		result, err = splitDesiredState(options, *expected)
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
