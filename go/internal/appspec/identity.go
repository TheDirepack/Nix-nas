package appspec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func validateIdentity(location string, service, profiles object) error {
	identity, declared := service["identity"].(object)
	if !declared {
		return nil
	}
	location += ".identity"
	runtime, _ := service["runtime"].(object)["type"].(string)
	if runtime == "vm" {
		return policyError("sign-in-runtime", location, "a virtual machine takes no environment variables from the NAS")
	}
	if service["workload"].(object)["kind"] == "session" {
		return policyError("sign-in-workload", location, "a session cannot sign users in")
	}
	if policy := servicePolicy(service, profiles); policy["mode"] == "none" || policy["mode"] == "isolated" &&
		!ownBridge(service, policy, runtime) {
		return policyError("sign-in-network", location, "the application cannot reach Authentik: it needs the network of the NAS, or a container with a network of its own (network.mode: isolated) and without a VLAN")
	}
	if (runtime == "compose") != (identity["target"] != nil) {
		return policyError("compose-target", location+".target", "the sign-in of a Compose application names its target service, and no other application has one")
	}
	variables := identity["environment"].(object)
	names := slices.Clone(appmodel.CAVariables)
	for _, field := range slices.Sorted(maps.Keys(variables)) {
		name := variables[field].(string)
		if claimrule.Contains(names, name) {
			return policyError("sign-in-environment", location+".environment."+field, "every value needs a variable of its own, and the NAS sets "+strings.Join(appmodel.CAVariables, ", ")+" itself")
		}
		names = append(names, name)
	}
	location += ".callbackPaths"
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
		signIn := appmodel.SignIn{Name: name, Container: runtime != "systemd", Isolated: servicePolicy(service, profiles)["mode"] == "isolated"}
		signIn.Issuer = "https://" + platform.PublicHost + path.Join("/", platform.AuthentikPath, "application/o", name) + "/"
		signIn.Target, _ = identity["target"].(string)
		variables := identity["environment"].(object)
		signIn.Environment.Issuer = variables["issuer"].(string)
		signIn.Environment.ClientID = variables["clientId"].(string)
		signIn.Environment.ClientSecret = variables["clientSecret"].(string)
		for _, callback := range stringItems(identity, "callbackPaths") {
			signIn.Callbacks = append(signIn.Callbacks, callbacks(service, callback)...)
		}
		if signIn.Isolated {
			signIn.Host = platform.PublicHost
		}
		signIn.File = signInFile(id, signIn)
		signIns[id] = signIn

		// The dot keeps the credential apart from every ID in a document.
		credential := "sign-in." + id
		effective["credentials"].(object)[credential] = object{"path": signIn.File, "required": true}
		attachment := object{"credential": credential, "use": "environment-file"}
		if signIn.Target != "" {
			attachment["target"] = signIn.Target
		}
		service["credentials"] = append(items(service, "credentials"), attachment)
	}
	return signIns
}
