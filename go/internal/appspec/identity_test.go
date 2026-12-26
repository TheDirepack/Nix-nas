package appspec

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func compileSignIn(t *testing.T, service string) (map[string]any, error) {
	t.Helper()
	document, err := Parse([]byte("schemaVersion: 3\nservices:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    " + service + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return loadTestSchema(t).Compile(document, nil)
}

const (
	signInUnit   = "runtime: {type: systemd, unit: demo.service}\n    "
	signInRoutes = "routes:\n" +
		"      web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/demo]}, auth: {mode: upstream}}\n" +
		"      name: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [demo.example], path: /}, auth: {mode: upstream}}\n    "
	signInBlock = "identity: {sso: oidc, callbackPaths: [/demo/Callback], environment: {issuer: ISSUER, clientId: CLIENT, clientSecret: SECRET}}"
)

func TestSignInIsDerivedFromTheRoutesOfItsService(t *testing.T) {
	effective, err := compileSignIn(t, signInUnit+signInRoutes+signInBlock)
	if err != nil {
		t.Fatal(err)
	}
	signIn := effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]
	want := []appmodel.SignInCallback{{Host: "demo.example", Path: "/demo/Callback"}, {Path: "/demo/Callback"}}
	if signIn.Name != "sso-demo" || !reflect.DeepEqual(signIn.Callbacks, want) {
		t.Errorf("sign-in = %+v", signIn)
	}
	attachment := items(effective["services"].(object)["demo"].(object), "credentials")[0].(object)
	credential := effective["credentials"].(object)[attachment["credential"].(string)].(object)
	if attachment["use"] != "environment-file" || credential["path"] != signIn.File || !strings.HasPrefix(signIn.File, appmodel.SignInDirectory+"/demo.") {
		t.Errorf("the application gets %v from %v", attachment, credential)
	}

	effective, err = compileSignIn(t, "enabled: false\n    "+signInUnit+signInRoutes+signInBlock)
	if err != nil || len(effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)) != 0 {
		t.Errorf("a disabled application keeps its sign-in: %v", err)
	}
}

func TestSignInRefusesWhatItCannotServe(t *testing.T) {
	for name, test := range map[string]struct{ service, code string }{
		"foreign path":                     {signInUnit + strings.Replace(signInRoutes, "path: /}", "path: /other}", 1) + strings.Replace(signInBlock, "/demo/Callback", "/demolition/cb", 1), "sign-in-callback"},
		"escaped path":                     {signInUnit + signInRoutes + strings.Replace(signInBlock, "/demo/Callback", "/demo/%63b", 1), "route-path"},
		"one variable":                     {signInUnit + signInRoutes + strings.Replace(signInBlock, "CLIENT", "ISSUER", 1), "sign-in-environment"},
		"variable of the NAS":              {signInUnit + signInRoutes + strings.Replace(signInBlock, "CLIENT", "SSL_CERT_FILE", 1), "sign-in-environment"},
		"no network":                       {"runtime: {type: oci, image: example}\n    network: {mode: none}\n    " + signInBlock, "sign-in-network"},
		"VLAN":                             {"runtime: {type: oci, image: example}\n    network: {mode: isolated, vlanId: 30}\n    " + signInRoutes + signInBlock, "sign-in-network"},
		"target of no Compose application": {signInUnit + signInRoutes + strings.Replace(signInBlock, "sso: oidc", "sso: oidc, target: web", 1), "compose-target"},
		"virtual machine":                  {"runtime: {type: vm, source: /var/lib/nas-control/apps/demo/vm.xml}\n    " + signInRoutes + signInBlock, "sign-in-runtime"},
	} {
		var refused *DocumentError
		if _, err := compileSignIn(t, test.service); !errors.As(err, &refused) || refused.Code != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
}
