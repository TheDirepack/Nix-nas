package editor

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/grantrule"
)

// Settings are what a creator may choose about its application. Everything
// else comes from the template.
type Settings struct {
	Title     string            `json:"title"`
	Resources map[string]int64  `json:"resources"`
	Files     map[string]string `json:"files"`
}

func (settings Settings) empty() bool {
	return settings.Title == "" && len(settings.Resources)+len(settings.Files) == 0
}

// limits are the resources that a creator may lower.
var limits = []string{"cpuQuotaPercent", "memoryHighBytes", "memoryMaxBytes", "pidsMax"}

// apply writes the settings into a service. files names the files that the
// grant opens.
func (settings Settings) apply(service, template Object, files []string) error {
	if settings.Title != "" {
		service["name"] = settings.Title
	}
	if len(settings.Resources)+len(settings.Files) != 0 && template == nil {
		return errors.New("the template is gone, so its limits are not known")
	}
	resources := maps.Clone(statusMap(service["resources"]))
	if resources == nil {
		resources = Object{}
	}
	for _, name := range slices.Sorted(maps.Keys(settings.Resources)) {
		if !slices.Contains(limits, name) {
			return fmt.Errorf("unknown resource %q: use %s", name, strings.Join(limits, ", "))
		}
		ceiling, limited, err := ceilingOf(statusMap(template["resources"])[name])
		if err != nil {
			return fmt.Errorf("resource %s of the template: %w", name, err)
		}
		wanted := settings.Resources[name]
		if !grantrule.Within(limited, ceiling, wanted) {
			return fmt.Errorf("%s must be greater than 0 and not above the limit of the template", name)
		}
		resources[name] = json.Number(strconv.FormatInt(wanted, 10))
	}
	if len(resources) != 0 {
		service["resources"] = resources
	}
	if len(settings.Files) == 0 {
		return nil
	}
	open := maps.Clone(settings.Files)
	written := slices.Clone(statusList(service["files"]))
	for i, value := range written {
		file := maps.Clone(statusMap(value))
		id := String(file["id"], "")
		content, chosen := open[id]
		if !chosen || !slices.Contains(files, id) {
			continue
		}
		file["content"] = Object{"literal": content}
		written[i] = file
		delete(open, id)
	}
	for _, id := range slices.Sorted(maps.Keys(open)) {
		return fmt.Errorf("the grant does not open a file %q of the template", id)
	}
	service["files"] = written
	return nil
}

// ceilingOf rounds down, because a creator sets whole numbers only.
func ceilingOf(value any) (ceiling int64, limited bool, err error) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false, nil
	}
	if ceiling, err := number.Int64(); err == nil {
		return ceiling, true, nil
	}
	float, err := number.Float64()
	return int64(float), true, err
}

// Instance is an application that another one creates from a template.
type Instance struct {
	ID, Creator, Template string
	Settings              Settings
	// Files are those of the template that the grant opens.
	Files []string
}

// Instantiate adds a file with the new application. It copies the template
// without its grants, and gives the copy storage of its own.
func (instance Instance) Instantiate(current desiredstate.Snapshot) (desiredstate.Files, error) {
	if !current.Split {
		return nil, errors.New("the desired state is one file; an administrator must split it first")
	}
	document, err := current.Document()
	if err != nil {
		return nil, err
	}
	name, err := applicationFile(instance.ID)
	if err != nil {
		return nil, err
	}
	template := statusMap(statusMap(document["services"])[instance.Template])
	if template == nil {
		return nil, fmt.Errorf("the template %q does not exist", instance.Template)
	}
	if _, taken := current.Files[name]; taken {
		return nil, fmt.Errorf("the desired state has a file %q already", name)
	}
	service, _ := cloned(template).(Object)
	delete(service, "grants")
	service["enabled"], service["creator"], service["template"] = true, instance.Creator, instance.Template
	service["name"] = instance.ID
	resources, err := instance.storage(service, statusMap(document["storageResources"]))
	if err != nil {
		return nil, err
	}
	for _, route := range statusMap(service["routes"]) {
		exposure := statusMap(statusMap(route)["exposure"])
		instance.renameAll(exposure["paths"], "/")
		instance.renameAll(exposure["hostnames"], ".")
	}
	if err := instance.Settings.apply(service, template, instance.Files); err != nil {
		return nil, err
	}
	added := Object{"schemaVersion": document["schemaVersion"], "services": Object{instance.ID: service}}
	if len(resources) != 0 {
		added["storageResources"] = resources
	}
	node, err := desiredstate.ValueNode(added)
	if err != nil {
		return nil, err
	}
	raw, err := desiredstate.Encode(node)
	if err != nil {
		return nil, err
	}
	files := maps.Clone(current.Files)
	files[name] = append([]byte(desiredstate.Preamble), raw...)
	return files, nil
}

// storage points the new application to directories of its own. A path tells
// them apart by a part that is the ID of the template. A directory without such
// a part stays shared, and only for reading: two applications that write to one
// directory by accident would damage it.
func (instance Instance) storage(service, resources Object) (Object, error) {
	own := Object{}
	for _, value := range statusList(service["storage"]) {
		attachment := statusMap(value)
		id := String(attachment["resource"], "")
		resource, _ := cloned(resources[id]).(Object)
		moved := false
		for _, field := range []string{"path", "dataset", "pathTemplate"} {
			if text, present := resource[field].(string); present {
				next := instance.rename(text, "/")
				moved = moved || field != "pathTemplate" && next != text
				resource[field] = next
			}
		}
		if !moved {
			if attachment["access"] == "write" {
				return nil, fmt.Errorf("storage %q of the template has no directory named %q in its path, so its copies would write to the same data", id, instance.Template)
			}
			continue
		}
		if String(resource["dataset"], "") != "" && resource["dataset"] == statusMap(resources[id])["dataset"] {
			return nil, fmt.Errorf("the dataset of storage %q has no part named %q", id, instance.Template)
		}
		next := instance.ID + "-" + strings.TrimPrefix(id, instance.Template+"-")
		attachment["resource"], own[next] = next, resource
	}
	return own, nil
}

func (instance Instance) rename(text, separator string) string {
	parts := strings.Split(text, separator)
	for i, part := range parts {
		if part == instance.Template {
			parts[i] = instance.ID
		}
	}
	return strings.Join(parts, separator)
}

func (instance Instance) renameAll(list any, separator string) {
	values := statusList(list)
	for i, value := range values {
		values[i] = instance.rename(String(value, ""), separator)
	}
}

// cloned copies maps and lists, so that the result shares nothing with value.
func cloned(value any) any {
	switch value := value.(type) {
	case Object:
		result := make(Object, len(value))
		for key, item := range value {
			result[key] = cloned(item)
		}
		return result
	case []any:
		result := make([]any, len(value))
		for i, item := range value {
			result[i] = cloned(item)
		}
		return result
	}
	return value
}

// EditInstance changes the settings of an application, or its switch when
// enabled is not nil.
func EditInstance(id string, settings Settings, files []string, enabled *bool) Change {
	return func(current desiredstate.Snapshot) (desiredstate.Files, error) {
		whole, err := current.Document()
		if err != nil {
			return nil, err
		}
		services := statusMap(whole["services"])
		template := statusMap(services[String(statusMap(services[id])["template"], "")])
		for _, name := range slices.Sorted(maps.Keys(current.Files)) {
			document, err := appspec.Parse(current.Files[name])
			if err != nil {
				return nil, err
			}
			service := statusMap(statusMap(document["services"])[id])
			if service == nil {
				continue
			}
			if !settings.empty() {
				if err := settings.apply(service, template, files); err != nil {
					return nil, err
				}
			}
			if enabled != nil {
				service["enabled"] = *enabled
			}
			edited, ok := desiredstate.Edit(current.Files[name], document)
			if !ok {
				return nil, fmt.Errorf("the YAML in %s shares a value through an anchor; an administrator must write it out first", name)
			}
			result := maps.Clone(current.Files)
			result[name] = edited
			return result, nil
		}
		return nil, fmt.Errorf("the application %q was removed meanwhile", id)
	}
}
