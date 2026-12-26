// Package appsource reads the files that the owner of an application supplies, and refuses what they may not contain.
package appsource

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// ComposeModel is the part of the Compose specification that V2 translates to
// Quadlet. A field that is absent here is refused: host access, networks, ports
// and limits belong to the V2 document.
type ComposeModel struct {
	Name, Version json.RawMessage
	Services      map[string]ComposeContainer
	Volumes       map[string]*struct{ Labels ComposePairs }
}

type ComposeContainer struct {
	Image               string
	Command, Entrypoint composeWords
	Environment, Labels ComposePairs
	DependsOn           composeDependencies `json:"depends_on"`
	Healthcheck         *composeHealthcheck
	Volumes             []composeVolume
	Ulimits             map[string]composeUlimit
	ExtraHosts          ComposePairs `json:"extra_hosts"`
	Hostname            string
	User                composeText
	WorkingDir          string `json:"working_dir"`
	Init                bool
	Expose              json.RawMessage
	Restart             composeText
	PullPolicy          string      `json:"pull_policy"`
	StopSignal          composeText `json:"stop_signal"`
	StopGracePeriod     string      `json:"stop_grace_period"`
	ShmSize             composeText `json:"shm_size"`
	ReadOnly            bool        `json:"read_only"`
	CapDrop             []string    `json:"cap_drop"`
	SecurityOpt         []string    `json:"security_opt"`
	Tmpfs               composeList
}

type composeHealthcheck struct {
	Test              composeTest
	Interval, Timeout string
	StartPeriod       string `json:"start_period"`
	StartInterval     string `json:"start_interval"`
	Retries           json.Number
	Disable           bool
}

// composeText is a scalar that YAML may read as a number or a boolean.
type composeText string

func (text *composeText) UnmarshalJSON(raw []byte) error {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	switch value := value.(type) {
	case string:
		*text = composeText(value)
	case json.Number, bool:
		*text = composeText(fmt.Sprint(value))
	default:
		return errors.New("a value must be text, a number or a boolean")
	}
	return nil
}

func isText(raw []byte) bool { return len(raw) != 0 && raw[0] == '"' }

// composeList is one text or a list of texts.
type composeList []string

func (list *composeList) UnmarshalJSON(raw []byte) error {
	if isText(raw) {
		*list = []string{""}
		return json.Unmarshal(raw, &(*list)[0])
	}
	return json.Unmarshal(raw, (*[]string)(list))
}

// composeWords is a command: a list, or a text that Compose splits into words.
type composeWords []string

func (words *composeWords) UnmarshalJSON(raw []byte) error {
	var list composeList
	err := json.Unmarshal(raw, &list)
	if err == nil && isText(raw) {
		list, err = splitCommand(list[0])
	}
	*words = composeWords(list)
	return err
}

// composeTest is the check of a container, as the argument list Podman reads.
type composeTest []string

func (test *composeTest) UnmarshalJSON(raw []byte) error {
	var list composeList
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	if isText(raw) {
		list = []string{"CMD-SHELL", list[0]}
	}
	if len(list) == 0 || !slices.Contains([]string{"NONE", "CMD", "CMD-SHELL"}, list[0]) {
		return errors.New("a healthcheck test must be a text, or a list that starts with CMD, CMD-SHELL or NONE")
	}
	*test = composeTest(list)
	return nil
}

// ComposePairs is a mapping, or a list of name=value entries. An entry without
// a value is refused: Compose would take it from its own environment.
type ComposePairs map[string]string

func (pairs *ComposePairs) UnmarshalJSON(raw []byte) error {
	*pairs = ComposePairs{}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		for _, entry := range list {
			name, value, found := strings.Cut(entry, "=")
			if !found {
				name, value, found = strings.Cut(entry, ":") // the usual form of extra_hosts
			}
			if !found || name == "" {
				return fmt.Errorf("entry %q has no value", entry)
			}
			(*pairs)[name] = value
		}
		return nil
	}
	var mapping map[string]*composeText
	if err := json.Unmarshal(raw, &mapping); err != nil {
		return err
	}
	for name, value := range mapping {
		if name == "" || value == nil {
			return fmt.Errorf("entry %q has no value", name)
		}
		(*pairs)[name] = string(*value)
	}
	return nil
}

type composeDependencies map[string]string

func (dependencies *composeDependencies) UnmarshalJSON(raw []byte) error {
	*dependencies = composeDependencies{}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		for _, name := range list {
			(*dependencies)[name] = "service_started"
		}
		return nil
	}
	var mapping map[string]struct {
		Condition string
		Restart   bool
		Required  *bool
	}
	if err := strictJSON(raw, &mapping); err != nil {
		return err
	}
	for name, dependency := range mapping {
		if dependency.Required != nil && !*dependency.Required {
			return fmt.Errorf("dependency %q is optional, which is not supported", name)
		}
		(*dependencies)[name] = dependency.Condition
	}
	return nil
}

type composeUlimit struct{ Soft, Hard json.Number }

func (limit *composeUlimit) UnmarshalJSON(raw []byte) error {
	if json.Unmarshal(raw, &limit.Soft) == nil {
		limit.Hard = limit.Soft
		return nil
	}
	type pair composeUlimit
	return strictJSON(raw, (*pair)(limit))
}

// composeVolume is a named volume, an anonymous volume or a tmpfs mount.
type composeVolume struct {
	Name, Target, Options string
	Tmpfs                 bool
}

func (volume *composeVolume) UnmarshalJSON(raw []byte) error {
	if isText(raw) {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		if colon, named := inputrule.NamedVolume(text); named {
			volume.Name = text[:colon]
			volume.Target, volume.Options, _ = strings.Cut(text[colon+1:], ":")
		} else if volume.Target = text; !strings.HasPrefix(text, "/") || strings.Contains(text, ":") {
			return fmt.Errorf("volume %q is not a named volume; attach host paths as V2 storage", text)
		}
		if volume.Options != "" && volume.Options != "ro" && volume.Options != "rw" {
			return fmt.Errorf("volume option %q is not supported", volume.Options)
		}
		return nil
	}
	var long struct {
		Type, Source, Target string
		ReadOnly             bool `json:"read_only"`
	}
	if err := strictJSON(raw, &long); err != nil {
		return err
	}
	volume.Tmpfs = long.Type == "tmpfs" && long.Source == ""
	if !volume.Tmpfs && (long.Type != "volume" || long.Source != "" && !inputrule.Word(long.Source, inputrule.Alnum, inputrule.FileBytes, 255)) {
		return fmt.Errorf("%s mount %q is not a named volume; attach host paths as V2 storage", long.Type, long.Source)
	}
	volume.Name, volume.Target = long.Source, long.Target
	if long.ReadOnly {
		volume.Options = "ro"
	}
	return nil
}

func strictJSON(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

// splitCommand splits a command text as a shell would, without expansion.
func splitCommand(value string) ([]string, error) {
	words := []string{}
	var word strings.Builder
	var quote rune
	escaped, inWord := false, false
	for _, char := range value {
		switch {
		case escaped:
			word.WriteRune(char)
			escaped = false
		case char == '\\' && quote != '\'':
			escaped, inWord = true, true
		case quote != 0 && char == quote:
			quote = 0
		case quote == 0 && (char == '\'' || char == '"'):
			quote, inWord = char, true
		case quote == 0 && unicode.IsSpace(char):
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteRune(char)
			inWord = true
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("command has an unterminated quote or escape")
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}

// literalCompose returns value without its extension fields, and with the
// escape $$ replaced. It refuses text that Compose would interpolate.
func literalCompose(value any) (any, error) {
	switch value := value.(type) {
	case string:
		if inputrule.Substitutes(value) {
			return nil, errors.New("interpolation is not supported; use literal values, or V2 credentials for secrets")
		}
		return strings.ReplaceAll(value, "$$", "$"), nil
	case []any:
		result := make([]any, 0, len(value))
		for _, item := range value {
			literal, err := literalCompose(item)
			if err != nil {
				return nil, err
			}
			result = append(result, literal)
		}
		return result, nil
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, item := range value {
			literal, err := literalCompose(item)
			if err != nil {
				return nil, err
			}
			if inputrule.Substitutes(key) {
				return nil, errors.New("interpolation is not supported in a field name")
			}
			result[strings.ReplaceAll(key, "$$", "$")] = literal
		}
		return result, nil
	}
	return value, nil
}

func dropExtensions(fields any) {
	mapping, _ := fields.(map[string]any)
	maps.DeleteFunc(mapping, func(name string, _ any) bool { return strings.HasPrefix(name, "x-") })
}

// ReadCompose reads the source of an application. images replaces the images of
// some of its containers.
func ReadCompose(appRoot, id, source string, images map[string]string) (ComposeModel, error) {
	var model ComposeModel
	fault := func(err error) (ComposeModel, error) {
		return ComposeModel{}, fmt.Errorf("Compose source of %q: %w", id, err)
	}
	if extension := filepath.Ext(source); extension != ".yaml" && extension != ".yml" {
		return fault(errors.New("must be a YAML file"))
	}
	path, err := ManagedPath(filepath.Join(appRoot, id), id, source, 0)
	if err != nil {
		return fault(err)
	}
	raw, err := statefile.Read(path, true)
	if err != nil {
		return fault(err)
	}
	document, err := appspec.ParseComposeDocument(raw)
	if err != nil {
		return fault(err)
	}
	literal, err := literalCompose(document)
	if err != nil {
		return fault(err)
	}
	fields, _ := literal.(map[string]any)
	dropExtensions(fields)
	services, _ := fields["services"].(map[string]any)
	for _, service := range services {
		dropExtensions(service)
	}
	raw, err = json.Marshal(fields)
	if err != nil {
		return fault(err)
	}
	if err := strictJSON(raw, &model); err != nil {
		if field, unknown := strings.CutPrefix(err.Error(), "json: unknown field "); unknown {
			err = fmt.Errorf("sets %s; declare host access, networks, ports and limits in the V2 document", field)
		}
		return fault(err)
	}
	for name, image := range images {
		container, known := model.Services[name]
		if !known {
			return fault(fmt.Errorf("has no container %q for the image %s", name, image))
		}
		container.Image = image
		model.Services[name] = container
	}
	if err := model.admit(); err != nil {
		return fault(err)
	}
	return model, nil
}

// admit checks what the types cannot express: references between entries.
func (model ComposeModel) admit() error {
	if len(model.Services) == 0 {
		return errors.New("has no services")
	}
	for name := range model.Volumes {
		if !inputrule.Word(name, inputrule.Alnum, inputrule.FileBytes, 128) {
			return fmt.Errorf("volume name %q is not supported", name)
		}
	}
	for _, name := range model.Names() {
		container := model.Services[name]
		fault := func(format string, values ...any) error {
			return fmt.Errorf("service %q %w", name, fmt.Errorf(format, values...))
		}
		if !inputrule.Word(name, inputrule.Alnum, inputrule.FileBytes, 63) {
			return fault("has a name that is not supported")
		}
		if !inputrule.Image(container.Image) {
			return fault("has no valid image reference")
		}
		for _, volume := range container.Volumes {
			if _, declared := model.Volumes[volume.Name]; volume.Name != "" && !declared {
				return fault("uses volume %q, which is not declared", volume.Name)
			}
		}
		for _, option := range container.SecurityOpt {
			if option != "no-new-privileges" && option != "no-new-privileges:true" {
				return fault("sets security_opt %q", option)
			}
		}
		for target, condition := range container.DependsOn {
			other, known := model.Services[target]
			switch {
			case !known:
				return fault("depends on %q, which does not exist", target)
			case condition == "service_healthy" && !other.checked():
				return fault("waits for the health of %q, which has no healthcheck", target)
			case !slices.Contains([]string{"service_started", "service_healthy", "service_completed_successfully"}, condition):
				return fault("has an unknown condition %q for %q", condition, target)
			}
		}
	}
	return model.refuseCycle()
}

// refuseCycle starts the containers in turn until none is left to start.
func (model ComposeModel) refuseCycle() error {
	started := map[string]bool{}
	for len(started) < len(model.Services) {
		before := len(started)
		for name, container := range model.Services {
			waiting := false
			for target := range container.DependsOn {
				waiting = waiting || !started[target]
			}
			if !waiting {
				started[name] = true
			}
		}
		if len(started) == before {
			return errors.New("has services that wait for each other")
		}
	}
	return nil
}

func (model ComposeModel) Names() []string { return slices.Sorted(maps.Keys(model.Services)) }

func (container ComposeContainer) checked() bool {
	check := container.Healthcheck
	return check != nil && !check.Disable && len(check.Test) != 0 && check.Test[0] != "NONE"
}
