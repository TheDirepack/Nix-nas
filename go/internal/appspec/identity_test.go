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

const scimBlock = "identity: {provisioning: scim, scimRoute: web, scimPath: /scim/v2, environment: {scimToken: SCIM_TOKEN}}"

func TestScimNeedsOnlyARouteAndAToken(t *testing.T) {
	effective, err := compileSignIn(t, signInUnit+signInRoutes+scimBlock)
	if err != nil {
		t.Fatal(err)
	}
	signIn := effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]
	if signIn.SSO != "" || signIn.Issuer != "" || signIn.Container || signIn.Isolated || len(signIn.Callbacks) != 0 ||
		!reflect.DeepEqual(signIn.Scim, &appmodel.SignInScim{Route: "web", Path: "/scim/v2"}) || signIn.Environment.ScimToken != "SCIM_TOKEN" {
		t.Errorf("sign-in = %+v", signIn)
	}
	attachment := items(effective["services"].(object)["demo"].(object), "credentials")[0].(object)
	if attachment["use"] != "environment-file" {
		t.Errorf("the application gets %v", attachment)
	}

	// SCIM does not need Authentik from inside the application, so a container
	// without a network takes it.
	if _, err := compileSignIn(t, "runtime: {type: oci, image: example}\n    network: {mode: isolated, vlanId: 30}\n    "+signInRoutes+scimBlock); err != nil {
		t.Errorf("a VLAN refuses SCIM: %v", err)
	}
	both := strings.Replace(signInBlock, "identity: {", "identity: {provisioning: scim, scimRoute: web, scimPath: /scim/v2, ", 1)
	both = strings.Replace(both, "clientSecret: SECRET}", "clientSecret: SECRET, scimToken: SCIM_TOKEN}", 1)
	effective, err = compileSignIn(t, signInUnit+signInRoutes+both)
	if err != nil {
		t.Fatal(err)
	}
	if signIn = effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]; signIn.SSO != "oidc" || signIn.Scim == nil {
		t.Errorf("an application with both modes gets %+v", signIn)
	}
}

func TestScimRefusesWhatItCannotReach(t *testing.T) {
	for name, test := range map[string]struct{ service, code string }{
		"no route":                  {signInUnit + signInRoutes + strings.Replace(scimBlock, "scimRoute: web", "scimRoute: api", 1), "sign-in-scim-route"},
		"slash at the end":          {signInUnit + signInRoutes + strings.Replace(scimBlock, "/scim/v2", "/scim/v2/", 1), "route-path"},
		"escaped path":              {signInUnit + signInRoutes + strings.Replace(scimBlock, "/scim/v2", "/scim/%76%32", 1), "route-path"},
		"the root":                  {signInUnit + signInRoutes + strings.Replace(scimBlock, "/scim/v2", "/", 1), "route-path"},
		"no token":                  {signInUnit + signInRoutes + strings.Replace(scimBlock, ", environment: {scimToken: SCIM_TOKEN}", "", 1), "sign-in-field"},
		"callbacks without oidc":    {signInUnit + signInRoutes + strings.Replace(scimBlock, "scimPath", "callbackPaths: [/demo/cb], scimPath", 1), "sign-in-field"},
		"client without oidc":       {signInUnit + signInRoutes + strings.Replace(scimBlock, "scimToken: SCIM_TOKEN", "scimToken: SCIM_TOKEN, clientId: ID", 1), "sign-in-field"},
		"scim without provisioning": {signInUnit + signInRoutes + strings.Replace(signInBlock, "sso: oidc", "sso: oidc, scimRoute: web", 1), "sign-in-field"},
		"token as the CA variable":  {signInUnit + signInRoutes + strings.Replace(scimBlock, "SCIM_TOKEN", "SSL_CERT_FILE", 1), "sign-in-environment"},
		"no mode":                   {signInUnit + signInRoutes + "identity: {environment: {scimToken: SCIM_TOKEN}}", "schema-validation"},
		"virtual machine":           {"runtime: {type: vm, source: /var/lib/nas-control/apps/demo/vm.xml}\n    " + signInRoutes + scimBlock, "sign-in-runtime"},
	} {
		var refused *DocumentError
		if _, err := compileSignIn(t, test.service); !errors.As(err, &refused) || refused.Code != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
}

const ldapBlock = "identity: {sso: ldap, environment: {ldapUrl: LDAP_URL, ldapBaseDn: LDAP_BASE_DN}}"

func TestLDAPDerivesAddressAndBaseDN(t *testing.T) {
	effective, err := compileSignIn(t, signInUnit+ldapBlock)
	if err != nil {
		t.Fatal(err)
	}
	signIn := effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]
	if signIn.SSO != "ldap" || signIn.Container || signIn.Isolated ||
		!reflect.DeepEqual(signIn.LDAP, &appmodel.SignInLDAP{URL: "ldap://127.0.0.1:1018", BaseDN: "dc=demo,dc=nas"}) ||
		signIn.Environment.LDAPURL != "LDAP_URL" || signIn.Environment.LDAPBaseDN != "LDAP_BASE_DN" {
		t.Errorf("host ldap sign-in = %+v", signIn)
	}

	effective, err = compileSignIn(t, "runtime: {type: oci, image: example}\n    "+ldapBlock)
	if err != nil {
		t.Fatal(err)
	}
	signIn = effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]
	if signIn.SSO != "ldap" || !signIn.Container || !signIn.Isolated ||
		!reflect.DeepEqual(signIn.LDAP, &appmodel.SignInLDAP{URL: "ldap://192.0.2.1:1018", BaseDN: "dc=demo,dc=nas"}) {
		t.Errorf("isolated ldap sign-in = %+v", signIn)
	}

	// LDAP can combine with SCIM on the same application.
	both := "identity: {sso: ldap, provisioning: scim, scimRoute: web, scimPath: /scim/v2, environment: {ldapUrl: LDAP_URL, ldapBaseDn: LDAP_BASE_DN, scimToken: SCIM_TOKEN}}"
	effective, err = compileSignIn(t, signInUnit+signInRoutes+both)
	if err != nil {
		t.Fatal(err)
	}
	if signIn = effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]; signIn.SSO != "ldap" || signIn.LDAP == nil || signIn.Scim == nil {
		t.Errorf("ldap+scim sign-in = %+v", signIn)
	}
}

func TestLDAPRefusesUnreachableOrMisconfiguredApplications(t *testing.T) {
	for name, test := range map[string]struct{ service, code string }{
		"no network":       {"runtime: {type: oci, image: example}\n    network: {mode: none}\n    " + ldapBlock, "sign-in-network"},
		"VLAN":             {"runtime: {type: oci, image: example}\n    network: {mode: isolated, vlanId: 30}\n    " + ldapBlock, "sign-in-network"},
		"missing baseDn":   {signInUnit + "identity: {sso: ldap, environment: {ldapUrl: LDAP_URL}}", "sign-in-field"},
		"oidc callback":    {signInUnit + signInRoutes + strings.Replace(ldapBlock, "sso: ldap", "sso: ldap, callbackPaths: [/demo/cb]", 1), "sign-in-field"},
		"duplicate vars":   {signInUnit + strings.Replace(ldapBlock, "LDAP_BASE_DN", "LDAP_URL", 1), "sign-in-environment"},
		"ldap without sso": {signInUnit + signInRoutes + strings.Replace(scimBlock, "scimToken: SCIM_TOKEN", "scimToken: SCIM_TOKEN, ldapUrl: LDAP_URL", 1), "sign-in-field"},
		"virtual machine":  {"runtime: {type: vm, source: /var/lib/nas-control/apps/demo/vm.xml}\n    " + ldapBlock, "sign-in-runtime"},
	} {
		var refused *DocumentError
		if _, err := compileSignIn(t, test.service); !errors.As(err, &refused) || refused.Code != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
}

const basicRoute = "routes:\n      web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [demo.nas.test], path: /}, auth: {mode: upstream}}\n    "
const basicBlock = "identity: {sso: proxy-basic, basicRoute: web}"

func TestProxyBasicBindsHostnameRouteWithoutEnvFile(t *testing.T) {
	effective, err := compileSignIn(t, signInUnit+basicRoute+basicBlock)
	if err != nil {
		t.Fatal(err)
	}
	signIn := effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]
	if signIn.SSO != "proxy-basic" || signIn.File != "" ||
		!reflect.DeepEqual(signIn.Basic, &appmodel.SignInBasic{Route: "web", Host: "demo.nas.test"}) {
		t.Errorf("proxy-basic sign-in = %+v", signIn)
	}

	// proxy-basic needs no environment file, so Compose needs no target and VMs work too.
	effective, err = compileSignIn(t, "runtime: {type: vm, source: /var/lib/nas-control/apps/demo/vm.xml}\n    "+basicRoute+basicBlock)
	if err != nil {
		t.Fatal(err)
	}
	signIn = effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]
	if signIn.SSO != "proxy-basic" || signIn.File != "" || signIn.Basic == nil {
		t.Errorf("vm proxy-basic sign-in = %+v", signIn)
	}

	// proxy-basic can combine with SCIM on the same application.
	both := "identity: {sso: proxy-basic, basicRoute: web, provisioning: scim, scimRoute: web, scimPath: /scim/v2, environment: {scimToken: SCIM_TOKEN}}"
	effective, err = compileSignIn(t, signInUnit+basicRoute+both)
	if err != nil {
		t.Fatal(err)
	}
	if signIn = effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)["demo"]; signIn.SSO != "proxy-basic" || signIn.Basic == nil || signIn.Scim == nil || signIn.File == "" {
		t.Errorf("proxy-basic+scim sign-in = %+v", signIn)
	}
}

func TestProxyBasicRefusesInvalidRoutesAndFields(t *testing.T) {
	pathRoute := "routes:\n      web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/demo]}, auth: {mode: upstream}}\n    "
	identityAuthRoute := "routes:\n      web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [demo.nas.test], path: /}, auth: {mode: identity}}\n    "
	twoHostRoute := "routes:\n      web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [a.nas.test, b.nas.test], path: /}, auth: {mode: upstream}}\n    "
	staticAuthRoute := "routes:\n      web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [demo.nas.test], path: /}, auth: {mode: upstream}, proxy: {requestHeaders: {Authorization: Basic Zm9vOmJhcg==}}}\n    "
	for name, test := range map[string]struct{ service, code string }{
		"missing basicRoute":   {signInUnit + basicRoute + "identity: {sso: proxy-basic}", "sign-in-field"},
		"unknown basicRoute":   {signInUnit + basicRoute + "identity: {sso: proxy-basic, basicRoute: missing}", "sign-in-basic-route"},
		"path route":           {signInUnit + pathRoute + basicBlock, "sign-in-basic-route"},
		"two hostnames":        {signInUnit + twoHostRoute + basicBlock, "sign-in-basic-route"},
		"non-upstream auth":    {signInUnit + identityAuthRoute + basicBlock, "sign-in-basic-route"},
		"static authorization": {signInUnit + staticAuthRoute + basicBlock, "sign-in-basic-route"},
		"unexpected env":       {signInUnit + basicRoute + "identity: {sso: proxy-basic, basicRoute: web, environment: {ldapUrl: LDAP_URL}}", "sign-in-field"},
		"basicRoute with scim": {signInUnit + basicRoute + "identity: {provisioning: scim, scimRoute: web, scimPath: /scim/v2, basicRoute: web, environment: {scimToken: SCIM_TOKEN}}", "sign-in-field"},
	} {
		var refused *DocumentError
		if _, err := compileSignIn(t, test.service); !errors.As(err, &refused) || refused.Code != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
}
