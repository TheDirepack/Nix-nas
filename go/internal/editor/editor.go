package editor

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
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

// UncertainError marks a failure after the desired state may have changed.
type UncertainError struct{ Err error }

func (e UncertainError) Error() string { return e.Err.Error() }

func (e UncertainError) Unwrap() error { return e.Err }

// Change derives the new files from the files that it is given.
type Change func(desiredstate.Snapshot) (desiredstate.Files, error)

// compileChange checks the complete desired state that a change would make.
func compileChange(options compiler.Options, current desiredstate.Snapshot, change Change) (desiredstate.Files, map[string]any, error) {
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

// admitEdit refuses a change that was not made from the present desired state.
func admitEdit(exists bool, expected, current string) error {
	switch applyrule.Edit(exists, expected, current) {
	case applyrule.EditOK:
		return nil
	case applyrule.EditUnnamed:
		return errors.New("desired-state revision is required to replace an existing authority")
	case applyrule.EditConflict: // reported below
	}
	return fmt.Errorf("desired-state revision conflict: expected %s, got %s", expected, current)
}

// Review compiles a change without saving it and returns the facts
// that the saved desired state does not have yet.
func Review(options compiler.Options, expected string, change Change) (map[string]any, error) {
	current, err := desiredstate.Read(options.Spec)
	if err != nil {
		return nil, err
	}
	if err := admitEdit(true, expected, current.Revision()); err != nil {
		return nil, err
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
func changeDesiredState(options compiler.Options, expected string, change Change) (map[string]any, error) {
	path := options.Spec
	lock, err := desiredstate.Lock(path, -1)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	current, err := desiredstate.Read(path)
	exists := !errors.Is(err, os.ErrNotExist)
	if !exists && expected == "" {
		current = desiredstate.Snapshot{}
	} else if err != nil {
		return nil, err
	}
	if err := admitEdit(exists, expected, current.Revision()); err != nil {
		return nil, err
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
		return nil, UncertainError{Err: err}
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

func EditModes(modes map[string]string, options compiler.Options) (map[string]any, error) {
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

// Move replaces the place of a storage resource.
type Move struct{ Previous, Next appbackup.Place }

// Rewrite names other places for storage resources, and other images for the
// containers of one application, in one step. Each resource must still name the
// previous place. An application of one container has the name "" for it.
func Rewrite(options compiler.Options, application string, images map[string]string, moves map[string]Move) (map[string]any, error) {
	current, err := desiredstate.Read(options.Spec)
	if err != nil {
		return nil, err
	}
	return changeDesiredState(options, current.Revision(), func(current desiredstate.Snapshot) (desiredstate.Files, error) {
		files, open := maps.Clone(current.Files), maps.Clone(moves)
		named := len(images) == 0
		for name, raw := range current.Files {
			document, err := appspec.Parse(raw)
			if err != nil {
				return nil, err
			}
			changed := false
			for id, move := range moves {
				resource := statusMap(statusMap(document["storageResources"])[id])
				if resource == nil || StoragePlace(resource) != move.Previous {
					continue
				}
				resource["path"] = move.Next.Path
				if move.Next.Dataset != "" {
					resource["dataset"] = move.Next.Dataset
				}
				delete(open, id)
				changed = true
			}
			if runtime := statusMap(statusMap(statusMap(document["services"])[application])["runtime"]); runtime != nil && !named {
				setImages(runtime, images)
				named, changed = true, true
			}
			if !changed {
				continue
			}
			edited, ok := desiredstate.Edit(raw, document)
			if !ok {
				return nil, fmt.Errorf("the YAML in %s shares the place of the storage or the image through an anchor; write it out first", name)
			}
			files[name] = edited
		}
		for id := range open {
			return nil, fmt.Errorf("the place of storage resource %q was changed meanwhile", id)
		}
		if !named {
			return nil, fmt.Errorf("application %q was removed meanwhile", application)
		}
		return files, nil
	})
}

func setImages(runtime Object, images map[string]string) {
	if runtime["type"] != "compose" {
		runtime["image"] = images[""]
		return
	}
	named := statusMap(runtime["images"])
	if named == nil {
		named = Object{}
	}
	for container, image := range images {
		named[container] = image
	}
	runtime["images"] = named
}

// StoragePlace is where a resource of the desired state keeps its data.
func StoragePlace(resource Object) appbackup.Place {
	return appbackup.Place{Path: String(resource["path"], ""), Dataset: String(resource["dataset"], "")}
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
	if !inputrule.AuthorityFile(name) {
		return "", fmt.Errorf("invalid application file %q: use lowercase letters, digits and hyphens", application)
	}
	return name, nil
}

type Input struct {
	// application selects one file. Empty input replaces the whole document.
	Revision, Application string
	JSON                  bool
}

func Replace(input io.Reader, options compiler.Options, request Input) (map[string]any, error) {
	change, err := Replacement(input, options, request)
	if err != nil {
		return nil, err
	}
	return changeDesiredState(options, request.Revision, change)
}

// Replacement reads the new content of one file or of the whole document.
func Replacement(input io.Reader, options compiler.Options, request Input) (Change, error) {
	raw, err := appspec.ReadYAML(input)
	if err != nil {
		return nil, err
	}
	var document map[string]any
	if request.JSON {
		document, raw, err = decodeJSONDocument(raw)
	} else {
		document, err = appspec.Parse(raw)
	}
	if err != nil {
		return nil, err
	}
	// JSON carries no comments, so apply its values to the YAML that is there.
	render := func(previous []byte) []byte {
		if request.JSON && previous != nil {
			if edited, ok := desiredstate.Edit(previous, document); ok {
				return edited
			}
		}
		return raw
	}
	return func(current desiredstate.Snapshot) (desiredstate.Files, error) {
		single := desiredstate.SingleName(options.Spec)
		if !current.Split {
			if request.Application != "" && request.Application+".yaml" != single {
				return nil, errors.New("the desired state is one file; split it before editing application files")
			}
			return desiredstate.Files{single: render(current.Files[single])}, nil
		}
		if request.Application == "" {
			if !request.JSON {
				return nil, errors.New("the desired state has one file per application; name the application to replace")
			}
			return current.Distribute(document)
		}
		name, err := applicationFile(request.Application)
		if err != nil {
			return nil, err
		}
		files := maps.Clone(current.Files)
		files[name] = render(files[name])
		return files, nil
	}, nil
}

func RemoveApplication(options compiler.Options, revision, application string) (map[string]any, error) {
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

func Split(options compiler.Options, revision string) (map[string]any, error) {
	return changeDesiredState(options, revision, desiredstate.Snapshot.SplitByApplication)
}
