// Package authentik writes the Authentik blueprint of the applications and records whether Authentik took it over.
package authentik

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

type Manifest struct {
	SchemaVersion int       `json:"schemaVersion"`
	Groups        []string  `json:"groups"`
	Applications  []string  `json:"applications"`
	Recovery      *Manifest `json:"recovery,omitempty"`
}

func readBlueprintManifest(path string, optional bool) (Manifest, error) {
	var manifest Manifest
	err := statefile.ReadDescriptor(path, &manifest)
	if optional && errors.Is(err, os.ErrNotExist) {
		return Manifest{}, nil
	}
	if err != nil {
		return Manifest{}, err
	}
	if manifest.SchemaVersion != 1 || manifest.Groups == nil || manifest.Applications == nil {
		return Manifest{}, errors.New("invalid Authentik object manifest")
	}
	if err := validateBlueprintObjects(manifest.Groups, manifest.Applications); err != nil {
		return Manifest{}, err
	}
	if recovery := manifest.Recovery; recovery != nil {
		if recovery.SchemaVersion != 1 || recovery.Groups == nil || recovery.Applications == nil || recovery.Recovery != nil {
			return Manifest{}, errors.New("invalid Authentik object manifest")
		}
		if err := validateBlueprintObjects(recovery.Groups, recovery.Applications); err != nil {
			return Manifest{}, err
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
		if !capabilityGroup(group) || seenGroups[group] {
			return errors.New("Authentik object manifest contains unsafe identifiers")
		}
		seenGroups[group] = true
	}
	seenApplications := make(map[string]bool)
	for _, app := range applications {
		_, signIn := routerule.SignInOwner(app)
		if !signIn && !isAgentClient(app) && !nativerule.OwnsBlueprintApplication(app) || seenApplications[app] {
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
			combined = append(combined, value)
		}
	}
	slices.Sort(combined)
	return combined
}

type State struct {
	SchemaVersion int `json:"schemaVersion"`
	Services      map[string]struct {
		Enabled bool
		Name    string
	}
	Derived struct {
		Authorization map[string]struct{ Capabilities map[string]string }
		Routes        []*stateRoute
		SignIns       map[string]appmodel.SignIn
	}
	// Agents are the settings of the MCP clients, which no document names.
	Agents map[string]agents.Agent `json:"-"`
	// allLDAP and allProxyBasic keep every active outpost provider during Prepare
	// so adding one service never drops an earlier one from its shared outpost.
	allLDAP       []string `json:"-"`
	allProxyBasic []string `json:"-"`
}

type stateRoute struct {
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

type application struct {
	name, launch, capability string
	// signIn is the service whose users sign in through this application.
	signIn string
}

func quotedBlueprint(value string) (string, error) {
	// PyYAML refuses C0, DEL and C1 controls, and a raw line/paragraph
	// separator would break the blueprint scalar.
	if strings.IndexFunc(value, func(character rune) bool {
		return !nativerule.SafeBlueprintRune(character)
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

func blueprintObjects(effective State, publicHost string) (map[string]string, map[string]application, error) {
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
			if _, own := routerule.OwnCapability(capability, service); !own {
				return nil, nil, errors.New("canonical capability name is unsafe for its service")
			}
			if owner, found := groups[capability]; found && owner != service {
				return nil, nil, errors.New("canonical capability is shared by multiple services")
			}
			groups[capability] = service
		}
	}
	applications := make(map[string]application)
	for _, route := range effective.Derived.Routes {
		if route == nil {
			return nil, nil, errors.New("compiled routes must contain objects")
		}
		service := effective.Services[route.Service]
		if !service.Enabled || !route.Portal.Visible {
			continue
		}
		// An application that signs its users in itself has its sign-in as the
		// tile of its first visible route without the sign-in of the NAS.
		signIn, slug := "", "v2-"+route.Service+"-"+route.Route
		if route.AuthMode != "identity" {
			name := effective.Derived.SignIns[route.Service].Name
			if _, found := applications[name]; name == "" || found {
				continue
			}
			signIn, slug = route.Service, name
		} else if route.Service == "" || route.Route == "" || groups[route.RequiredCapability] != route.Service {
			return nil, nil, errors.New("compiled identity route has an invalid service capability")
		} else if !nativerule.OwnsBlueprintApplication(slug) {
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
		applications[slug] = application{name: title, launch: full, capability: route.RequiredCapability, signIn: signIn}
	}
	for service, signIn := range effective.Derived.SignIns {
		app, visible := applications[signIn.Name]
		if !visible {
			// Authentik shows no tile for this address.
			app = application{name: service + " sign-in", launch: "blank://blank", signIn: service}
		}
		app.capability = effective.Derived.Authorization[service].Capabilities["access"]
		applications[signIn.Name] = app
	}
	return groups, applications, nil
}

func Render(effective State, publicHost string, previous Manifest) ([]byte, Manifest, error) {
	groups, applications, err := blueprintObjects(effective, publicHost)
	if err != nil {
		return nil, Manifest{}, err
	}
	admin, err := quotedBlueprint(nascommon.AdminGroup)
	if err != nil {
		return nil, Manifest{}, err
	}
	slugs := make([]string, 0, len(applications))
	for slug := range applications {
		slugs = append(slugs, slug)
	}
	clients := agentClients(effective.Agents)
	slugs = withAgents(slugs, clients)
	manifest := Manifest{
		SchemaVersion: 1,
		Groups:        append([]string{}, slices.Sorted(maps.Keys(groups))...),
		Applications:  slugs,
	}
	var rendered bytes.Buffer
	rendered.WriteString("# yaml-language-server: $schema=https://goauthentik.io/blueprints/schema.json\n")
	rendered.WriteString("version: 1\nmetadata:\n  name: Managed Services V2 applications\n")
	if len(groups)+len(slugs)+len(previous.Groups)+len(previous.Applications) == 0 {
		rendered.WriteString("entries: []\n")
		return rendered.Bytes(), manifest, nil
	}
	rendered.WriteString("entries:\n")
	for _, group := range manifest.Groups {
		name, err := quotedBlueprint(groups[group])
		if err != nil {
			return nil, Manifest{}, err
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
	}
	if slices.ContainsFunc(slices.Collect(maps.Values(effective.Derived.SignIns)), func(signIn appmodel.SignIn) bool { return signIn.SSO == "oidc" }) {
		rendered.WriteString(signInEmail)
	}
	if slices.ContainsFunc(slices.Collect(maps.Values(effective.Derived.SignIns)), func(signIn appmodel.SignIn) bool { return signIn.Scim != nil }) {
		rendered.WriteString(scimSkipGroups)
	}
	if len(clients) != 0 {
		rendered.WriteString(agentPolicyEntry)
	}
	var retireApps []string
	for _, slug := range manifest.Applications {
		if agent, found := clients[slug]; found {
			if err := renderAgent(&rendered, slug, agent); err != nil {
				return nil, Manifest{}, err
			}
			continue
		}
		app := applications[slug]
		title, err := quotedBlueprint(app.name)
		if err != nil {
			return nil, Manifest{}, err
		}
		launch, err := quotedBlueprint(app.launch)
		if err != nil {
			return nil, Manifest{}, err
		}
		if app.signIn != "" {
			capabilities := effective.Derived.Authorization[app.signIn].Capabilities
			signIn := effective.Derived.SignIns[app.signIn]
			if err := renderSignIn(&rendered, app.signIn, publicHost, signIn, capabilities, title, launch); err != nil {
				return nil, Manifest{}, err
			}
			if slices.Contains(previous.Applications, slug) {
				retireApps = append(retireApps, app.signIn)
			}
		} else {
			fmt.Fprintf(&rendered, `  - model: authentik_core.application
    state: present
    identifiers:
      slug: %q
    attrs:
      name: %s
      meta_launch_url: %s
      provider: null
`, slug, title, launch)
		}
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
	hasPreviousSignIn := slices.ContainsFunc(previous.Applications, func(slug string) bool { _, ok := routerule.SignInOwner(slug); return ok })
	activeLDAP := effective.allLDAP
	if len(activeLDAP) == 0 {
		activeLDAP = ldapProviders(effective.Derived.SignIns)
	}
	if len(activeLDAP) > 0 {
		renderLDAPOutpost(&rendered, activeLDAP)
	} else if hasPreviousSignIn {
		retireLDAPOutpost(&rendered)
	}
	activeBasic := effective.allProxyBasic
	if len(activeBasic) == 0 {
		activeBasic = proxyBasicProviders(effective.Derived.SignIns)
	}
	if len(activeBasic) > 0 {
		renderProxyBasicOutpost(&rendered, activeBasic)
	} else if hasPreviousSignIn {
		retireProxyBasicOutpost(&rendered)
	}
	for _, service := range retireApps {
		retireUnused(&rendered, service, effective.Derived.SignIns[service])
	}
	for _, slug := range previous.Applications {
		if slices.Contains(slugs, slug) {
			continue
		}
		if _, signIn := routerule.SignInOwner(slug); signIn || isAgentClient(slug) {
			retireSignIn(&rendered, slug)
		} else {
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

// newSignIns keeps only the applications whose sign-in Authentik does not have
// yet. known are the objects of the applied manifest.
func newSignIns(effective State, known []string) State {
	keep := effective
	keep.Derived.SignIns = maps.Clone(effective.Derived.SignIns)
	maps.DeleteFunc(keep.Derived.SignIns, func(_ string, signIn appmodel.SignIn) bool { return slices.Contains(known, signIn.Name) })
	keep.Derived.Authorization = maps.Clone(effective.Derived.Authorization)
	maps.DeleteFunc(keep.Derived.Authorization, func(service string, _ struct{ Capabilities map[string]string }) bool {
		_, added := keep.Derived.SignIns[service]
		return !added
	})
	keep.Derived.Routes = []*stateRoute{}
	return keep
}

// Prepare writes a blueprint that only adds the new sign-ins, because an
// application may refuse to start without its entry in Authentik. It changes no
// other object, and writes nothing without a new sign-in. The staged manifest
// remembers the objects, so Generate removes them if the apply fails.
func Prepare(effectivePath, blueprint, manifestPath, next, host, signInKey, secrets string) error {
	var effective State
	if err := statefile.ReadDescriptor(effectivePath, &effective); err != nil {
		return err
	}
	previous, err := readBlueprintManifest(manifestPath, true)
	if err != nil {
		return err
	}
	pending, err := readBlueprintManifest(next, true)
	if err != nil {
		return err
	}
	allLDAP := ldapProviders(effective.Derived.SignIns)
	allProxyBasic := proxyBasicProviders(effective.Derived.SignIns)
	effective = newSignIns(effective, previous.Applications)
	if len(effective.Derived.SignIns) == 0 {
		return nil
	}
	if len(ldapProviders(effective.Derived.SignIns)) > 0 {
		effective.allLDAP = allLDAP
	}
	if len(proxyBasicProviders(effective.Derived.SignIns)) > 0 {
		effective.allProxyBasic = allProxyBasic
	}
	raw, added, err := Render(effective, host, Manifest{})
	if err != nil {
		return err
	}
	variables, err := signInSecrets(effective.Derived.SignIns, signInKey)
	if err != nil {
		return err
	}
	if err := statefile.WritePrivate(secrets, []byte(variables)); err != nil {
		return err
	}
	pending.SchemaVersion = 1
	pending.Groups = unionBlueprintObjects(pending.Groups, added.Groups)
	pending.Applications = unionBlueprintObjects(pending.Applications, added.Applications)
	if err := statefile.WriteJSON(next, pending, 0o640); err != nil {
		return err
	}
	return statefile.Publish(blueprint, 0o644, func(writer io.Writer) error {
		_, err := writer.Write(raw)
		return err
	})
}

// Generate writes the blueprint, and for its importer the file secrets with the
// variables that the blueprint names. agentSettings is the file with the agents,
// or empty while the NAS has no MCP server.
func Generate(effectivePath, blueprint, manifestPath, next, host, signInKey, secrets, agentSettings string) error {
	var effective State
	if err := statefile.ReadDescriptor(effectivePath, &effective); err != nil {
		var field *json.UnmarshalTypeError
		if errors.As(err, &field) && strings.Contains(strings.ToLower(field.Field), ".routes") {
			return errors.New("compiled routes must contain objects")
		}
		return err
	}
	if agentSettings != "" {
		policy, _, err := agents.Read(agentSettings)
		if err != nil {
			return err
		}
		effective.Agents = policy.Agents
	}
	previous, err := readBlueprintManifest(manifestPath, true)
	if err != nil {
		return err
	}
	raw, manifest, err := Render(effective, host, previous)
	if err != nil {
		return err
	}
	// An interrupted apply may have created any object in the staged manifest.
	// Track their union durably until the exact desired projection commits.
	pending, err := readBlueprintManifest(next, true)
	if err != nil {
		return err
	}
	recovered := Manifest{SchemaVersion: 1, Groups: previous.Groups, Applications: previous.Applications}
	if pending.SchemaVersion == 1 {
		recovery := Manifest{}
		if pending.Recovery != nil {
			recovery = *pending.Recovery
		}
		recovered.Groups = unionBlueprintObjects(previous.Groups, pending.Groups, recovery.Groups)
		recovered.Applications = unionBlueprintObjects(previous.Applications, pending.Applications, recovery.Applications)
		if raw, manifest, err = Render(effective, host, recovered); err != nil {
			return err
		}
	}
	manifest.Recovery = &Manifest{
		SchemaVersion: 1,
		Groups:        unionBlueprintObjects(recovered.Groups, manifest.Groups),
		Applications:  unionBlueprintObjects(recovered.Applications, manifest.Applications),
	}
	variables, err := signInSecrets(effective.Derived.SignIns, signInKey)
	if err != nil {
		return err
	}
	if err := statefile.WritePrivate(secrets, []byte(variables)); err != nil {
		return err
	}
	if err := statefile.WriteJSON(next, manifest, 0o640); err != nil {
		return err
	}
	return statefile.Publish(blueprint, 0o644, func(writer io.Writer) error {
		_, err := writer.Write(raw)
		return err
	})
}

func Commit(next, manifestPath string) error {
	manifest, err := readBlueprintManifest(next, false)
	if err != nil {
		return err
	}
	manifest.Recovery = nil
	if err := statefile.WriteJSON(manifestPath, manifest, 0o640); err != nil {
		return err
	}
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func Publish(source, destination string) error {
	file, err := os.Open(source) // #nosec G304 -- immutable input path given to the Authentik user
	if err != nil {
		return err
	}
	defer file.Close()
	return statefile.Publish(destination, 0o644, func(writer io.Writer) error {
		_, err := io.Copy(writer, file)
		return err
	})
}

// capabilityGroup admits application.<service>.<capability>. A service ID has
// no dot, so the group belongs to exactly one service.
func capabilityGroup(group string) bool {
	service, _, _ := strings.Cut(strings.TrimPrefix(group, "application."), ".")
	_, ok := routerule.OwnCapability(group, service)
	return ok
}
