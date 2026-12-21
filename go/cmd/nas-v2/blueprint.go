package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

var capabilityGroup = regexp.MustCompile(`^application\.[a-z][a-z0-9-]{0,63}\.[a-z][a-z0-9.-]{0,127}$`)

type blueprintManifest struct {
	SchemaVersion int                `json:"schemaVersion"`
	Groups        []string           `json:"groups"`
	Applications  []string           `json:"applications"`
	Recovery      *blueprintManifest `json:"recovery,omitempty"`
}

func readBlueprintManifest(path string, optional bool) (blueprintManifest, error) {
	var manifest /*@@@*/ blueprintManifest
	err := readDescriptor(path, &manifest)
	if optional && errors.Is(err, os.ErrNotExist) {
		return blueprintManifest{}, nil
	}
	if err != nil {
		return blueprintManifest{}, err
	}
	if manifest.SchemaVersion != 1 || manifest.Groups == nil || manifest.Applications == nil {
		return blueprintManifest{}, errors.New("invalid Authentik object manifest")
	}
	if err := validateBlueprintObjects(manifest.Groups, manifest.Applications); err != nil {
		return blueprintManifest{}, err
	}
	if recovery := manifest.Recovery; recovery != nil {
		if recovery.SchemaVersion != 1 || recovery.Groups == nil || recovery.Applications == nil || recovery.Recovery != nil {
			return blueprintManifest{}, errors.New("invalid Authentik object manifest")
		}
		if err := validateBlueprintObjects(recovery.Groups, recovery.Applications); err != nil {
			return blueprintManifest{}, err
		}
		slices.Sort(recovery.Groups)
		slices.Sort(recovery.Applications)
	}
	slices.Sort(manifest.Groups)
	slices.Sort(manifest.Applications)
	return manifest, nil
}

func validateBlueprintObjects(groups, applications []string) error {
	seenGroups := make(map[string]bool)
	for _, group := range groups {
		if !capabilityGroup.MatchString(group) || seenGroups[group] {
			return errors.New("Authentik object manifest contains unsafe identifiers")
		}
		seenGroups[group] = true
	}
	seenApplications := make(map[string]bool)
	for _, app := range applications {
		if !v2request.OwnsBlueprintApplication(app) || seenApplications[app] {
			return errors.New("Authentik object manifest contains unsafe identifiers")
		}
		seenApplications[app] = true
	}
	return nil
}

func unionBlueprintObjects(sets ...[]string) []string {
	combined := make([]string, 0)
	seen := make(map[string]bool)
	for i := 0; i < len(sets); i++ {
		members := sets[i]
		for _, value := range members {
			if seen[value] {
				continue
			}
			seen[value] = true
			combined = append( /*@ perm(1/2), @*/ combined, value)
		}
	}
	slices.Sort(combined)
	return combined
}

type blueprintEffective struct {
	SchemaVersion int `json:"schemaVersion"`
	Services      map[string]struct {
		Enabled bool
		Name    string
	}
	Derived struct {
		Authorization map[string]struct{ Capabilities map[string]string }
		Routes        []*blueprintRoute
	}
}

type blueprintRoute struct {
	Service, Route, AuthMode, RequiredCapability string
	Portal                                       struct {
		Visible bool
		Title   string
	}
	Exposure struct {
		Type, Path       string
		Paths, Hostnames []string
	}
}

type blueprintApplication struct {
	name, launch, capability string
}

func quotedBlueprint(value string) (string, error) {
	// PyYAML refuses C0, DEL and C1 controls, and a raw line/paragraph
	// separator would break the blueprint scalar.
	if strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsControl(character) || character == '\u2028' || character == '\u2029'
	}) >= 0 {
		return "", errors.New("Authentik blueprint string contains a control character")
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

func blueprintLaunch(host, path string) (string, error) {
	if host == "" || strings.ContainsAny(host, "\\/@?#\r\n\x00") || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "", errors.New("portal-visible route has no safe launch URL")
	}
	result := "https://" + host + path
	parsed, err := url.Parse(result)
	if err != nil || parsed.Host != host || parsed.User != nil || parsed.Hostname() == "" {
		return "", errors.New("portal-visible route has no safe launch URL")
	}
	return result, nil
}

func blueprintObjects(effective blueprintEffective, publicHost string) (map[string]string, map[string]blueprintApplication, error) {
	if effective.SchemaVersion != 3 || effective.Services == nil || effective.Derived.Authorization == nil || effective.Derived.Routes == nil {
		return nil, nil, errors.New("compiled effective state is missing V3 authorization or routes")
	}
	if _, err := blueprintLaunch(publicHost, "/"); err != nil {
		return nil, nil, err
	}
	groups := make(map[string]string)
	for service, metadata := range effective.Derived.Authorization {
		if metadata.Capabilities == nil {
			return nil, nil, errors.New("compiled effective state is missing capabilities")
		}
		for _, capability := range metadata.Capabilities {
			if !capabilityGroup.MatchString(capability) || !strings.HasPrefix(capability, "application."+service+".") {
				return nil, nil, errors.New("canonical capability name is unsafe for its service")
			}
			if owner, found := groups[capability]; found && owner != service {
				return nil, nil, errors.New("canonical capability is shared by multiple services")
			}
			groups[capability] = service
		}
	}
	applications := make(map[string]blueprintApplication)
	for _, route := range effective.Derived.Routes {
		if route == nil {
			return nil, nil, errors.New("compiled routes must contain objects")
		}
		service := effective.Services[route.Service]
		if route.AuthMode != "identity" || !service.Enabled || !route.Portal.Visible {
			continue
		}
		if route.Service == "" || route.Route == "" || groups[route.RequiredCapability] != route.Service {
			return nil, nil, errors.New("compiled identity route has an invalid service capability")
		}
		slug := "v2-" + route.Service + "-" + route.Route
		if !v2request.OwnsBlueprintApplication(slug) {
			return nil, nil, errors.New("generated Authentik application slug is unsafe")
		}
		if _, found := applications[slug]; found {
			return nil, nil, errors.New("duplicate Authentik application slug")
		}
		host, launch := publicHost, ""
		switch route.Exposure.Type {
		case "path":
			if len(route.Exposure.Paths) != 0 {
				launch = route.Exposure.Paths[0]
			}
		case "hostname":
			if len(route.Exposure.Hostnames) != 0 {
				host = route.Exposure.Hostnames[0]
				launch = route.Exposure.Path
				if launch == "" {
					launch = "/"
				}
			}
		}
		full, err := blueprintLaunch(host, launch)
		if err != nil {
			return nil, nil, err
		}
		title := route.Portal.Title
		if title == "" {
			title = service.Name
		}
		if title == "" {
			title = "NAS " + route.Service + " (" + route.Route + ")"
		}
		applications[slug] = blueprintApplication{name: title, launch: full, capability: route.RequiredCapability}
	}
	return groups, applications, nil
}

func renderBlueprint(effective blueprintEffective, publicHost, adminGroup string, previous blueprintManifest) ([]byte, blueprintManifest, error) {
	if !routerule.AdminGroupOK(adminGroup) {
		return nil, blueprintManifest{}, errInvalidAdminGroup
	}
	groups, applications, err := blueprintObjects(effective, publicHost)
	if err != nil {
		return nil, blueprintManifest{}, err
	}
	admin, err := quotedBlueprint(adminGroup)
	if err != nil {
		return nil, blueprintManifest{}, err
	}
	slugs := make([]string, 0, len(applications))
	for slug := range applications {
		slugs = append( /*@ perm(1/2), @*/ slugs, slug)
	}
	slices.Sort(slugs)
	manifest := blueprintManifest{
		SchemaVersion: 1,
		Groups:        append( /*@ perm(1/2), @*/ []string{}, sortedStringKeys(groups)...),
		Applications:  slugs,
	}
	var rendered /*@@@*/ bytes.Buffer
	rendered.WriteString("# yaml-language-server: $schema=https://goauthentik.io/blueprints/schema.json\n")
	rendered.WriteString("version: 1\nmetadata:\n  name: Managed Services V2 applications\n")
	if len(groups)+len(applications)+len(previous.Groups)+len(previous.Applications) == 0 {
		rendered.WriteString("entries: []\n")
		return rendered.Bytes(), manifest, nil
	}
	rendered.WriteString("entries:\n")
	for _, group := range manifest.Groups {
		name, err := quotedBlueprint(groups[group])
		if err != nil {
			return nil, blueprintManifest{}, err
		}
		fmt.Fprintf(&rendered, `  - model: authentik_core.group
    state: present
    identifiers:
      name: %q
    attrs:
      is_superuser: false
      attributes:
        nasManagedCapability: true
        nasManagedService: %s
`, group, name)
		if v2request.CockpitRootGrant(group) {
			rendered.WriteString("        nasPrivilege: host-root-equivalent\n")
			rendered.WriteString("        nasGrantGuidance: Grant only to trusted NAS administrators.\n")
		}
	}
	for _, slug := range manifest.Applications {
		app := applications[slug]
		title, err := quotedBlueprint(app.name)
		if err != nil {
			return nil, blueprintManifest{}, err
		}
		launch, err := quotedBlueprint(app.launch)
		if err != nil {
			return nil, blueprintManifest{}, err
		}
		fmt.Fprintf(&rendered, `  - model: authentik_core.application
    state: present
    identifiers:
      slug: %q
    attrs:
      name: %s
      meta_launch_url: %s
      provider: null
`, slug, title, launch)
		for index, group := range []string{fmt.Sprintf("%q", app.capability), admin} {
			fmt.Fprintf(&rendered, `  - model: authentik_policies.policybinding
    state: present
    identifiers:
      target: !Find [authentik_core.application, [slug, %q]]
      order: %d
    attrs:
      group: !Find [authentik_core.group, [name, %s]]
      enabled: true
      negate: false
`, slug, index, group)
		}
	}
	for _, slug := range previous.Applications {
		if _, present := applications[slug]; !present {
			fmt.Fprintf(&rendered, "  - model: authentik_core.application\n    state: absent\n    identifiers:\n      slug: %q\n", slug)
		}
	}
	for _, group := range previous.Groups {
		if _, present := groups[group]; !present {
			fmt.Fprintf(&rendered, "  - model: authentik_core.group\n    state: absent\n    identifiers:\n      name: %q\n", group)
		}
	}
	return rendered.Bytes(), manifest, nil
}

func generateBlueprint(effectivePath, blueprint, manifestPath, next, host string) error {
	var effective /*@@@*/ blueprintEffective
	if err := readDescriptor(effectivePath, &effective); err != nil {
		var field /*@@@*/ *json.UnmarshalTypeError
		if errors.As(err, &field) && strings.Contains(strings.ToLower(field.Field), ".routes") {
			return errors.New("compiled routes must contain objects")
		}
		return err
	}
	previous, err := readBlueprintManifest(manifestPath, true)
	if err != nil {
		return err
	}
	adminGroup := environmentOr("NAS_IDENTITY_ADMIN_GROUP", "nas_admin")
	raw /*@@@*/, manifest, err := renderBlueprint(effective, host, adminGroup, previous)
	if err != nil {
		return err
	}
	// An interrupted apply may have created any object in the staged manifest.
	// Track their union durably until the exact desired projection commits.
	pending, err := readBlueprintManifest(next, true)
	if err != nil {
		return err
	}
	recovered := blueprintManifest{SchemaVersion: 1, Groups: previous.Groups, Applications: previous.Applications}
	if pending.SchemaVersion == 1 {
		recovery := blueprintManifest{}
		if pending.Recovery != nil {
			recovery = *pending.Recovery
		}
		recovered.Groups = unionBlueprintObjects(previous.Groups, pending.Groups, recovery.Groups)
		recovered.Applications = unionBlueprintObjects(previous.Applications, pending.Applications, recovery.Applications)
		if raw, manifest, err = renderBlueprint(effective, host, adminGroup, recovered); err != nil {
			return err
		}
	}
	manifest.Recovery = &blueprintManifest{
		SchemaVersion: 1,
		Groups:        unionBlueprintObjects(recovered.Groups, manifest.Groups),
		Applications:  unionBlueprintObjects(recovered.Applications, manifest.Applications),
	}
	if err := writeJSONFile(next, manifest, 0o640); err != nil {
		return err
	}
	return writeArtifact(blueprint, 0o644, func(writer io.Writer) error {
		_, err := writer.Write(raw)
		return err
	})
}

func commitBlueprint(next, manifestPath string) error {
	manifest, err := readBlueprintManifest(next, false)
	if err != nil {
		return err
	}
	manifest.Recovery = nil
	if err := writeJSONFile(manifestPath, manifest, 0o640); err != nil {
		return err
	}
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func publishBlueprint(source, destination string) error {
	file /*@@@*/, err := os.Open(source) // #nosec G304 -- immutable input path given to the Authentik user
	if err != nil {
		return err
	}
	defer file.Close()
	return writeArtifact(destination, 0o644, func(writer io.Writer) error {
		_, err := io.Copy(writer, file)
		return err
	})
}

func runBlueprint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 authentik-blueprint {generate|publish|commit|record-convergence} [ARGS]")
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet("nas-v2 authentik-blueprint "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var effective /*@@@*/, blueprint /*@@@*/, manifest /*@@@*/, next /*@@@*/, host /*@@@*/, source /*@@@*/ string
	var statusPath, phase string
	var exitCode int
	var observation blueprintConvergence
	switch command {
	case "generate", "commit":
		if command == "generate" {
			flags.StringVar(&effective, "effective", "", "compiled effective state")
			flags.StringVar(&blueprint, "blueprint", "", "staged blueprint output")
			flags.StringVar(&host, "public-host", "", "appliance hostname")
		}
		flags.StringVar(&manifest, "manifest", "", "applied object manifest")
		flags.StringVar(&next, "next-manifest", "", "staged object manifest")
	case "publish":
		flags.StringVar(&source, "source", "", "staged blueprint source")
		flags.StringVar(&blueprint, "blueprint", "", "live Authentik blueprint")
	case "record-convergence":
		flags.StringVar(&statusPath, "status", "", "durable convergence status file")
		flags.StringVar(&observation.Generation, "generation", "", "selected generation name")
		flags.IntVar(&observation.Attempt, "attempt", 0, "attempt in the bounded import run")
		flags.StringVar(&observation.Outcome, "outcome", "", "observed convergence outcome")
		flags.StringVar(&phase, "phase", "", "failed or superseded phase")
		flags.IntVar(&exitCode, "exit-code", 0, "phase exit code")
	default:
		fmt.Fprintln(stderr, "unknown Authentik blueprint operation")
		return 2
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	missing := command == "generate" && (effective == "" || blueprint == "" || host == "") ||
		(command == "generate" || command == "commit") && (manifest == "" || next == "" || manifest == next) ||
		command == "publish" && (source == "" || blueprint == "") ||
		command == "record-convergence" && (statusPath == "" || exitCode < 0 || exitCode > 255)
	if missing || flags.NArg() != 0 {
		flags.Usage() /*@ as flag.UsageSpec @*/
		return 2
	}
	var err error
	switch command {
	case "generate":
		err = generateBlueprint(effective, blueprint, manifest, next, host)
	case "commit":
		err = commitBlueprint(next, manifest)
	case "publish":
		err = publishBlueprint(source, blueprint)
	case "record-convergence":
		err = recordBlueprintConvergence(statusPath, observation, phase, exitCode)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(map[string]bool{"ok": true})
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 authentik-blueprint: %v\n", err)
		return 1
	}
	return 0
}
