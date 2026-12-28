package appspec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// signInFields are the fields of the identity block that each mode takes. A
// field of another mode would name a variable that nothing fills, or a path that
// nothing serves.
var signInFields = map[string][]string{
	"oidc":        {"callbackPaths", "issuer", "clientId", "clientSecret"},
	"ldap":        {"ldapUrl", "ldapBaseDn"},
	"proxy-basic": {"basicRoute"},
	"scim":        {"scimRoute", "scimPath", "scimToken"},
}

func validateIdentity(location string, service, profiles object) error {
	identity, declared := service["identity"].(object)
	if !declared {
		return nil
	}
	location += ".identity"
	runtime, _ := service["runtime"].(object)["type"].(string)
	if service["workload"].(object)["kind"] == "session" {
		return policyError("sign-in-workload", location, "a session cannot sign users in")
	}
	modes := map[string]bool{
		"oidc":        identity["sso"] == "oidc",
		"ldap":        identity["sso"] == "ldap",
		"proxy-basic": identity["sso"] == "proxy-basic",
		"scim":        identity["provisioning"] == "scim",
	}
	if !modes["oidc"] && !modes["ldap"] && !modes["proxy-basic"] && !modes["scim"] {
		return policyError("sign-in-mode", location, "the application needs sso or provisioning")
	}
	needsEnv := modes["oidc"] || modes["ldap"] || modes["scim"]
	if runtime == "vm" && needsEnv {
		return policyError("sign-in-runtime", location, "a virtual machine takes no environment variables from the NAS")
	}
	if modes["oidc"] || modes["ldap"] {
		if policy := servicePolicy(service, profiles); policy["mode"] == "none" || policy["mode"] == "isolated" &&
			!ownBridge(service, policy, runtime) {
			return policyError("sign-in-network", location, "the application cannot reach Authentik: it needs the network of the NAS, or a container with a network of its own (network.mode: isolated) and without a VLAN")
		}
	}
	if (runtime == "compose" && needsEnv) != (identity["target"] != nil) {
		return policyError("compose-target", location+".target", "the sign-in of a Compose application names its target service when it takes variables, and no other application has one")
	}
	variables, _ := identity["environment"].(object)
	if err := checkSignInFields(location, identity, variables, modes); err != nil {
		return err
	}
	names := slices.Clone(appmodel.CAVariables)
	for _, field := range slices.Sorted(maps.Keys(variables)) {
		name := variables[field].(string)
		if claimrule.Contains(names, name) {
			return policyError("sign-in-environment", location+".environment."+field, "every value needs a variable of its own, and the NAS sets "+strings.Join(appmodel.CAVariables, ", ")+" itself")
		}
		names = append(names, name)
	}
	if modes["proxy-basic"] {
		if err := validateBasic(location, service, identity); err != nil {
			return err
		}
	}
	if modes["scim"] {
		if err := validateScim(location, service, identity); err != nil {
			return err
		}
	}
	return validateCallbacks(location+".callbackPaths", service, identity)
}

// checkSignInFields requires the fields of each mode that the block names, and
// refuses those of a mode that it does not.
func checkSignInFields(location string, identity, variables object, modes map[string]bool) error {
	for _, mode := range slices.Sorted(maps.Keys(signInFields)) {
		for _, field := range signInFields[mode] {
			_, inBlock := identity[field]
			_, inEnvironment := variables[field]
			present := inBlock || inEnvironment
			where := location + "." + field
			if inEnvironment {
				where = location + ".environment." + field
			}
			switch {
			case modes[mode] && !present:
				return policyError("sign-in-field", where, "the mode "+mode+" needs "+field)
			case !modes[mode] && present:
				return policyError("sign-in-field", where, field+" belongs to the mode "+mode+", which the application does not use")
			}
		}
	}
	return nil
}

func validateBasic(location string, service, identity object) error {
	routeID, _ := identity["basicRoute"].(string)
	raw, found := service["routes"].(object)[routeID]
	if !found {
		return policyError("sign-in-basic-route", location+".basicRoute", "the application has no route with this ID")
	}
	route := raw.(object)
	exposure := route["exposure"].(object)
	if exposure["type"] != "hostname" || len(stringItems(exposure, "hostnames")) != 1 {
		return policyError("sign-in-basic-route", location+".basicRoute", "proxy-basic requires a hostname route with exactly one hostname")
	}
	if route["auth"].(object)["mode"] != "upstream" {
		return policyError("sign-in-basic-route", location+".basicRoute", "a proxy-basic route must declare auth.mode: upstream")
	}
	if proxy, ok := route["proxy"].(object); ok {
		if headers, ok := proxy["requestHeaders"].(object); ok {
			for name := range headers {
				if strings.EqualFold(name, "Authorization") {
					return policyError("sign-in-basic-route", location+".basicRoute", "a proxy-basic route cannot set a static Authorization header")
				}
			}
		}
	}
	return nil
}

func validateScim(location string, service, identity object) error {
	route, _ := identity["scimRoute"].(string)
	if _, found := service["routes"].(object)[route]; !found {
		return policyError("sign-in-scim-route", location+".scimRoute", "the application has no route with this ID")
	}
	path := identity["scimPath"].(string)
	canonical, err := canonicalRoute(path, location+".scimPath")
	if err != nil {
		return err
	}
	if strings.ToLower(path) != canonical || path == "/" || strings.HasSuffix(path, "/") {
		return policyError("route-path", location+".scimPath", "the SCIM path is written without escapes and without a slash at its end")
	}
	return nil
}

func validateCallbacks(location string, service, identity object) error {
	for _, path := range stringItems(identity, "callbackPaths") {
		canonical, err := canonicalRoute(path, location)
		if err != nil {
			return err
		}
		// Authentik compares the address byte by byte, so it stays as it is written.
		if strings.ToLower(strings.TrimSuffix(path, "/")) != strings.TrimSuffix(canonical, "/") {
			return policyError("route-path", location, "a callback path is written without escapes and without empty segments")
		}
		if len(callbacks(service, path)) == 0 {
			return policyError("sign-in-callback", location, "no route of this application answers at a callback path")
		}
	}
	return nil
}

// callbacks returns every address at which a route of the service answers for
// path. The document names no host, so it cannot send a user elsewhere.
func callbacks(service object, path string) []appmodel.SignInCallback {
	var found []appmodel.SignInCallback
	routes := service["routes"].(object)
	for _, id := range slices.Sorted(maps.Keys(routes)) {
		exposure := routes[id].(object)["exposure"].(object)
		hosts, bases := []string{""}, stringItems(exposure, "paths")
		if exposure["type"] == "hostname" {
			hosts, bases = stringItems(exposure, "hostnames"), []string{exposure["path"].(string)}
		}
		for _, base := range bases {
			canonical, err := canonicalRoute(base, "")
			if err != nil || !routerule.Serves(canonical, strings.ToLower(path)) {
				continue
			}
			for _, host := range hosts {
				if callback := (appmodel.SignInCallback{Host: host, Path: path}); !slices.Contains(found, callback) {
					found = append(found, callback)
				}
			}
		}
	}
	return found
}

// signInFile names the file by everything that decides what it holds. Only a
// changed unit restarts, and a rollback starts the old unit with the old file,
// so other contents need another file.
func signInFile(id string, signIn appmodel.SignIn) string {
	contents, _ := json.Marshal(signIn)
	digest := sha256.Sum256(contents)
	return filepath.Join(appmodel.SignInDirectory, id+"."+hex.EncodeToString(digest[:6])+".env")
}

// deriveSignIns returns the sign-in of each enabled application, and gives the
// application the file with its variables as a credential.
func deriveSignIns(effective, profiles object, platform Platform) map[string]appmodel.SignIn {
	signIns := make(map[string]appmodel.SignIn)
	services := effective["services"].(object)
	for id, value := range services {
		service := value.(object)
		identity, declared := service["identity"].(object)
		name, valid := routerule.SignInName(id)
		if !declared || !valid || service["enabled"] == false {
			continue
		}
		runtime, _ := service["runtime"].(object)["type"].(string)
		signIn := appmodel.SignIn{Name: name}
		signIn.Target, _ = identity["target"].(string)
		variables, _ := identity["environment"].(object)
		if identity["sso"] == "oidc" {
			signIn.SSO = "oidc"
			signIn.Container = runtime != "systemd"
			signIn.Isolated = servicePolicy(service, profiles)["mode"] == "isolated"
			signIn.Issuer = "https://" + platform.PublicHost + path.Join("/", platform.AuthentikPath, "application/o", name) + "/"
			signIn.Environment.Issuer = variables["issuer"].(string)
			signIn.Environment.ClientID = variables["clientId"].(string)
			signIn.Environment.ClientSecret = variables["clientSecret"].(string)
			for _, callback := range stringItems(identity, "callbackPaths") {
				signIn.Callbacks = append(signIn.Callbacks, callbacks(service, callback)...)
			}
			if signIn.Isolated {
				signIn.Host = platform.PublicHost
			}
		}
		if identity["sso"] == "ldap" {
			signIn.SSO = "ldap"
			signIn.Container = runtime != "systemd"
			signIn.Isolated = servicePolicy(service, profiles)["mode"] == "isolated"
			host := "127.0.0.1"
			if signIn.Isolated {
				host = appmodel.SignInAddress
			}
			baseDN, _ := routerule.LDAPBaseDN(id)
			signIn.LDAP = &appmodel.SignInLDAP{
				URL:    "ldap://" + host + ":" + strconv.Itoa(appmodel.LDAPDoor),
				BaseDN: baseDN,
			}
			signIn.Environment.LDAPURL = variables["ldapUrl"].(string)
			signIn.Environment.LDAPBaseDN = variables["ldapBaseDn"].(string)
		}
		if identity["sso"] == "proxy-basic" {
			routeID := identity["basicRoute"].(string)
			route := service["routes"].(object)[routeID].(object)
			host := stringItems(route["exposure"].(object), "hostnames")[0]
			signIn.SSO = "proxy-basic"
			signIn.Basic = &appmodel.SignInBasic{Route: routeID, Host: host}
		}
		if identity["provisioning"] == "scim" {
			signIn.Scim = &appmodel.SignInScim{Route: identity["scimRoute"].(string), Path: identity["scimPath"].(string)}
			signIn.Environment.ScimToken = variables["scimToken"].(string)
		}
		needsEnv := signIn.SSO == "oidc" || signIn.SSO == "ldap" || signIn.Scim != nil
		if needsEnv {
			signIn.File = signInFile(id, signIn)
			// The dot keeps the credential apart from every ID in a document.
			credential := "sign-in." + id
			effective["credentials"].(object)[credential] = object{"path": signIn.File, "required": true}
			attachment := object{"credential": credential, "use": "environment-file"}
			if signIn.Target != "" {
				attachment["target"] = signIn.Target
			}
			service["credentials"] = append(items(service, "credentials"), attachment)
		}
		signIns[id] = signIn
	}
	return signIns
}
