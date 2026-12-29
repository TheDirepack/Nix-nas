package authentik

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

const signInKey = "00112233445566778899aabbccddeeff"

func signInSource(service string) string {
	source := strings.Replace(blueprintEffectiveSource(), `"authMode": "identity",
        "requiredCapability": "application.demo.access"`, `"authMode": "upstream", "requiredCapability": null`, 1)
	return strings.Replace(source, `"routes": [`, `"signIns": {"`+service+`": {"name": "sso-demo", "sso": "oidc", "callbacks": [{"host": "", "path": "/demo/cb"}, {"host": "demo.example.test", "path": "/cb"}]}},
    "routes": [`, 1)
}

func TestSignInBecomesOneApplicationWithItsProvider(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	root := filepath.Dir(effective)
	key, secrets := filepath.Join(root, "key"), filepath.Join(root, "import.env")
	writeBlueprintSource(t, key, signInKey+"\n")
	writeBlueprintSource(t, effective, signInSource("demo"))
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ := readBlueprintFile(t, blueprint)
	for _, want := range []string{
		`client_id: "sso-demo"`, "client_secret: !Env NAS_SIGN_IN_DEMO\n", `slug: "sso-demo"`, `name: "Demo UI"`,
		`url: "https://nas.example.test/demo/cb"`, `url: "https://demo.example.test/cb"`,
		`meta_launch_url: "https://nas.example.test/demo/"`,
		`capabilities = {"access": "application.demo.access", "admin": "application.demo.admin", }`,
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("the blueprint does not contain %q once", want)
		}
	}
	if strings.Contains(text, "v2-demo-web") || strings.Count(text, "authentik_policies.policybinding") != 2 {
		t.Error("the sign-in is not the only application of the service")
	}
	variables, _ := readBlueprintFile(t, secrets)
	secret, found := strings.CutPrefix(strings.TrimSpace(variables), "NAS_SIGN_IN_DEMO=")
	if !found || len(secret) != 64 || strings.Contains(text, secret) {
		t.Errorf("the importer gets %d characters instead of a secret that only it sees", len(variables))
	}

	// The application gets the same secret as Authentik.
	signIn := appmodel.SignIn{Name: "sso-demo", SSO: "oidc", Issuer: "https://nas.example.test/identity/application/o/sso-demo/", File: filepath.Join(root, "demo.env")}
	signIn.Environment.Issuer, signIn.Environment.ClientID, signIn.Environment.ClientSecret = "ISSUER", "ID", "SECRET"
	if err := WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root); err != nil {
		t.Fatal(err)
	}
	want := "ISSUER=https://nas.example.test/identity/application/o/sso-demo/\nID=sso-demo\nSECRET=" + secret + "\n"
	if got, _ := readBlueprintFile(t, signIn.File); got != want {
		t.Error("the application gets other values than Authentik")
	}
	if info, err := os.Stat(signIn.File); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file of the application is not private: %v", err)
	}

	// A container also gets the authority of the NAS.
	signIn.Container = true
	if err := WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root); err != nil {
		t.Fatal(err)
	}
	if got, _ := readBlueprintFile(t, signIn.File); !strings.HasPrefix(got, want+"SSL_CERT_FILE="+appmodel.ContainerCABundle+"\n") {
		t.Error("the container does not learn where the authority of the NAS is")
	}

	// Without the application, everything of its sign-in goes.
	if err := Commit(staged, manifest); err != nil {
		t.Fatal(err)
	}
	writeBlueprintSource(t, effective, emptyBlueprintEffectiveSource())
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ = readBlueprintFile(t, blueprint)
	if strings.Count(text, "state: absent") != 12 || strings.Contains(text, "state: present") {
		t.Errorf("the sign-in stays behind:\n%s", text)
	}
	if left, _ := readBlueprintFile(t, secrets); left != "" {
		t.Error("the importer still gets a secret")
	}
}

func TestANewSignInComesBeforeTheApplication(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	key, secrets := filepath.Join(filepath.Dir(effective), "key"), filepath.Join(filepath.Dir(effective), "import.env")
	writeBlueprintSource(t, key, signInKey+"\n")
	writeBlueprintSource(t, manifest, `{"schemaVersion": 1, "groups": ["application.old.access"], "applications": ["sso-old"]}`)
	writeBlueprintSource(t, effective, signInSource("demo"))
	if err := Prepare(effective, blueprint, manifest, staged, "nas.example.test", key, secrets); err != nil {
		t.Fatal(err)
	}
	text, _ := readBlueprintFile(t, blueprint)
	if !strings.Contains(text, `client_id: "sso-demo"`) || strings.Contains(text, "state: absent") {
		t.Errorf("the preparation does more than add the sign-in:\n%s", text)
	}
	if variables, _ := readBlueprintFile(t, secrets); !strings.HasPrefix(variables, "NAS_SIGN_IN_DEMO=") {
		t.Error("the importer gets no secret")
	}

	// The apply failed, so the applied state knows nothing of the application.
	writeBlueprintSource(t, effective, emptyBlueprintEffectiveSource())
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ = readBlueprintFile(t, blueprint)
	if !strings.Contains(text, "state: absent\n    identifiers:\n      client_id: \"sso-demo\"") {
		t.Errorf("the sign-in of a failed apply stays behind:\n%s", text)
	}

	// Authentik has the sign-in already.
	writeBlueprintSource(t, manifest, `{"schemaVersion": 1, "groups": [], "applications": ["sso-demo"]}`)
	writeBlueprintSource(t, effective, signInSource("demo"))
	if err := os.Remove(blueprint); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(effective, blueprint, manifest, staged, "nas.example.test", key, secrets); err != nil {
		t.Fatal(err)
	}
	if _, found := readBlueprintFile(t, blueprint); found {
		t.Error("the preparation touches a sign-in that exists")
	}
}

func TestSignInOfAnotherServiceIsRefused(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	key := filepath.Join(filepath.Dir(effective), "key")
	writeBlueprintSource(t, key, signInKey)
	writeBlueprintSource(t, effective, strings.Replace(signInSource("demo"), "sso-demo", "sso-other", 1))
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, key+".env", ""); err == nil {
		t.Error("a service signs its users in as another one")
	}
	signIn := appmodel.SignIn{Name: "sso-other", SSO: "oidc", Issuer: "https://nas.example.test/identity/application/o/sso-other/", File: filepath.Join(filepath.Dir(key), "demo.env")}
	if WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, filepath.Dir(key)) == nil {
		t.Error("a service gets the client of another one")
	}
}

func scimSource() string {
	source := signInSource("demo")
	return strings.Replace(source, `"sso": "oidc", "callbacks": [{"host": "", "path": "/demo/cb"}, {"host": "demo.example.test", "path": "/cb"}]`,
		`"scim": {"route": "web", "path": "/scim/v2"}, "callbacks": null`, 1)
}

func TestScimProvisionsTheAccountsThatMayUseTheApplication(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	root := filepath.Dir(effective)
	key, secrets := filepath.Join(root, "key"), filepath.Join(root, "import.env")
	writeBlueprintSource(t, key, signInKey+"\n")
	writeBlueprintSource(t, effective, scimSource())
	// An earlier version of the application signed its users in with OpenID Connect.
	writeBlueprintSource(t, manifest, `{"schemaVersion": 1, "groups": ["application.demo.access", "application.demo.admin"], "applications": ["sso-demo"]}`)
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ := readBlueprintFile(t, blueprint)
	for _, want := range []string{
		`name: "scim.demo"`, `url: "http://127.0.0.1:1017/demo"`, "token: !Env NAS_SCIM_DEMO\n", "raise SkipObject",
		"provider: null\n      backchannel_providers:\n        - !Find [authentik_providers_scim.scimprovider, [name, \"scim.demo\"]]",
		"state: absent\n    identifiers:\n      client_id: \"sso-demo\"",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("the blueprint does not contain %q once:\n%s", want, text)
		}
	}
	// The users of the application are those that may use it, because
	// Authentik compares them with the bindings of the backchannel application.
	if strings.Count(text, "authentik_policies.policybinding") != 2 || strings.Contains(text, "filter_group") {
		t.Error("the accounts of the application do not follow its bindings")
	}
	variables, _ := readBlueprintFile(t, secrets)
	token, found := strings.CutPrefix(strings.TrimSpace(variables), "NAS_SCIM_DEMO=")
	if !found || len(token) != 64 || strings.Contains(text, token) {
		t.Errorf("the importer gets %q instead of a token that only it sees", variables)
	}

	signIn := appmodel.SignIn{Name: "sso-demo", File: filepath.Join(root, "demo.env"), Scim: &appmodel.SignInScim{Route: "web", Path: "/scim/v2"}}
	signIn.Environment.ScimToken = "SCIM_TOKEN"
	if err := WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root); err != nil {
		t.Fatal(err)
	}
	if got, _ := readBlueprintFile(t, signIn.File); got != "SCIM_TOKEN="+token+"\n" {
		t.Error("the application gets another token than Authentik")
	}
	secret := derive([]byte(signInKey), oidcKind, "sso-demo")
	if secret == token {
		t.Error("the token of SCIM is the client secret")
	}

	signIn.Scim = nil
	if WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root) == nil {
		t.Error("a sign-in that gives the application nothing is written")
	}
}

func ldapSource() string {
	source := signInSource("demo")
	return strings.Replace(source, `"sso": "oidc", "callbacks": [{"host": "", "path": "/demo/cb"}, {"host": "demo.example.test", "path": "/cb"}]`,
		`"sso": "ldap", "ldap": {"url": "ldap://192.0.2.1:1018", "baseDn": "dc=demo,dc=nas"}, "callbacks": null`, 1)
}

func TestLDAPGeneratesProviderOutpostAndDerivedToken(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	root := filepath.Dir(effective)
	key, secrets := filepath.Join(root, "key"), filepath.Join(root, "import.env")
	writeBlueprintSource(t, key, signInKey+"\n")
	writeBlueprintSource(t, effective, ldapSource())
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ := readBlueprintFile(t, blueprint)
	for _, want := range []string{
		`model: authentik_providers_ldap.ldapprovider`,
		`name: "ldap.demo"`,
		`base_dn: "dc=demo,dc=nas"`,
		`bind_mode: direct`,
		`search_mode: direct`,
		`provider: !Find [authentik_providers_ldap.ldapprovider, [name, "ldap.demo"]]`,
		`model: authentik_outposts.outpost`,
		"      config:\n        authentik_host: \"\"\n        log_level: info\n",
		`name: "nas-ldap"`,
		`type: ldap`,
		`identifier: "nas-outpost-ldap"`,
		`key: !Env NAS_OUTPOST_LDAP`,
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("the blueprint does not contain %q once:\n%s", want, text)
		}
	}
	if strings.Count(text, "authentik_policies.policybinding") != 2 {
		t.Error("the LDAP application lacks its two group bindings")
	}
	variables, _ := readBlueprintFile(t, secrets)
	token, found := strings.CutPrefix(strings.TrimSpace(variables), "NAS_OUTPOST_LDAP=")
	if !found || len(token) != 64 || strings.Contains(text, token) {
		t.Errorf("the importer gets %q instead of a derived outpost token", variables)
	}

	signIn := appmodel.SignIn{
		Name: "sso-demo", SSO: "ldap", File: filepath.Join(root, "demo.env"),
		LDAP: &appmodel.SignInLDAP{URL: "ldap://192.0.2.1:1018", BaseDN: "dc=demo,dc=nas"},
	}
	signIn.Environment.LDAPURL, signIn.Environment.LDAPBaseDN = "LDAP_URL", "LDAP_BASE_DN"
	if err := WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root); err != nil {
		t.Fatal(err)
	}
	if got, _ := readBlueprintFile(t, signIn.File); got != "LDAP_URL=ldap://192.0.2.1:1018\nLDAP_BASE_DN=dc=demo,dc=nas\n" {
		t.Errorf("app env = %q", got)
	}
	if got, _ := readBlueprintFile(t, filepath.Join(root, ldapOutpostFile)); got != "AUTHENTIK_TOKEN="+token+"\n" {
		t.Errorf("outpost env = %q", got)
	}
	if derive([]byte(signInKey), oidcKind, "sso-demo") == token || derive([]byte(signInKey), scimKind, "sso-demo") == token {
		t.Error("the outpost token collides with another secret kind")
	}

	// Removing the last LDAP application retires the token, outpost, and provider in order.
	if err := Commit(staged, manifest); err != nil {
		t.Fatal(err)
	}
	writeBlueprintSource(t, effective, emptyBlueprintEffectiveSource())
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ = readBlueprintFile(t, blueprint)
	tokenPos := strings.Index(text, `identifier: "nas-outpost-ldap"`)
	outpostPos := strings.Index(text, `name: "nas-ldap"`)
	providerPos := strings.Index(text, `name: "ldap.demo"`)
	if tokenPos < 0 || outpostPos < tokenPos || providerPos < outpostPos {
		t.Errorf("LDAP retirement order wrong (token=%d, outpost=%d, provider=%d):\n%s", tokenPos, outpostPos, providerPos, text)
	}

	// Incomplete LDAP sign-in fails closed.
	signIn.LDAP = nil
	if WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root) == nil {
		t.Error("an incomplete LDAP sign-in was written")
	}
}

func proxyBasicSource() string {
	source := signInSource("demo")
	return strings.Replace(source, `"sso": "oidc", "callbacks": [{"host": "", "path": "/demo/cb"}, {"host": "demo.example.test", "path": "/cb"}]`,
		`"sso": "proxy-basic", "basic": {"route": "web", "host": "basic.example.test"}, "callbacks": null`, 1)
}

func TestProxyBasicGeneratesProviderScopesOutpostAndToken(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	root := filepath.Dir(effective)
	key, secrets := filepath.Join(root, "key"), filepath.Join(root, "import.env")
	writeBlueprintSource(t, key, signInKey+"\n")
	writeBlueprintSource(t, effective, proxyBasicSource())
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ := readBlueprintFile(t, blueprint)
	for _, want := range []string{
		`model: authentik_providers_proxy.proxyprovider`,
		`name: "proxy.demo"`,
		`mode: forward_single`,
		`external_host: "https://basic.example.test"`,
		`basic_auth_enabled: true`,
		`basic_auth_user_attribute: "nas.basic.demo.username"`,
		`basic_auth_password_attribute: "nas.basic.demo.password"`,
		`goauthentik.io/providers/oauth2/scope-openid`,
		`goauthentik.io/providers/oauth2/scope-email`,
		`goauthentik.io/providers/oauth2/scope-profile`,
		`goauthentik.io/providers/oauth2/scope-entitlements`,
		`goauthentik.io/providers/proxy/scope-proxy`,
		`provider: !Find [authentik_providers_proxy.proxyprovider, [name, "proxy.demo"]]`,
		`model: authentik_outposts.outpost`,
		"      config:\n        authentik_host: \"\"\n        log_level: info\n",
		`name: "nas-proxy-basic"`,
		`type: proxy`,
		`identifier: "nas-outpost-proxy-basic"`,
		`key: !Env NAS_OUTPOST_PROXY_BASIC`,
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("the blueprint does not contain %q once:\n%s", want, text)
		}
	}
	if strings.Count(text, "authentik_policies.policybinding") != 2 {
		t.Error("the proxy-basic application lacks its two group bindings")
	}
	variables, _ := readBlueprintFile(t, secrets)
	token, found := strings.CutPrefix(strings.TrimSpace(variables), "NAS_OUTPOST_PROXY_BASIC=")
	if !found || len(token) != 64 || strings.Contains(text, token) {
		t.Errorf("the importer gets %q instead of a derived outpost token", variables)
	}

	signIn := appmodel.SignIn{
		Name: "sso-demo", SSO: "proxy-basic",
		Basic: &appmodel.SignInBasic{Route: "web", Host: "basic.example.test"},
	}
	if err := WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root); err != nil {
		t.Fatal(err)
	}
	if got, _ := readBlueprintFile(t, filepath.Join(root, proxyBasicOutpostFile)); got != "AUTHENTIK_TOKEN="+token+"\n" {
		t.Errorf("outpost env = %q", got)
	}
	if derive([]byte(signInKey), outpostKind, ldapOutpostName) == token {
		t.Error("the proxy-basic outpost token collides with the LDAP outpost token")
	}

	// Removing the last proxy-basic application retires token, outpost, then provider.
	if err := Commit(staged, manifest); err != nil {
		t.Fatal(err)
	}
	writeBlueprintSource(t, effective, emptyBlueprintEffectiveSource())
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", key, secrets, ""); err != nil {
		t.Fatal(err)
	}
	text, _ = readBlueprintFile(t, blueprint)
	tokenPos := strings.Index(text, `identifier: "nas-outpost-proxy-basic"`)
	outpostPos := strings.Index(text, `name: "nas-proxy-basic"`)
	providerPos := strings.Index(text, `name: "proxy.demo"`)
	if tokenPos < 0 || outpostPos < tokenPos || providerPos < outpostPos {
		t.Errorf("proxy-basic retirement order wrong (token=%d, outpost=%d, provider=%d):\n%s", tokenPos, outpostPos, providerPos, text)
	}

	// Incomplete proxy-basic sign-in fails closed.
	signIn.Basic = nil
	if WriteSignIns(map[string]appmodel.SignIn{"demo": signIn}, root) == nil {
		t.Error("an incomplete proxy-basic sign-in was written")
	}
}
