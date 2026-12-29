package authentik

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// minSignInKey is the length of 16 random bytes in hexadecimal.
const minSignInKey = 32

// derive returns the secret of one kind for one provider, so an application that
// is added while the NAS runs needs no new entry in the vault. The kind keeps the
// secrets of one provider apart: knowing one says nothing about another.
func derive(key []byte, kind, name string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind + "\x00" + name))
	return hex.EncodeToString(mac.Sum(nil))
}

const (
	oidcKind    = "oidc-client-secret"
	scimKind    = "scim-token"
	outpostKind = "outpost-token"

	ldapOutpostName  = "nas-ldap"
	ldapOutpostToken = "nas-outpost-ldap" // #nosec G101 -- public Authentik token identifier, not a secret
	ldapOutpostEnv   = "NAS_OUTPOST_LDAP"
	ldapOutpostFile  = "outpost-ldap.env"

	proxyBasicOutpostName  = "nas-proxy-basic"
	proxyBasicOutpostToken = "nas-outpost-proxy-basic" // #nosec G101 -- public Authentik token identifier, not a secret
	proxyBasicOutpostEnv   = "NAS_OUTPOST_PROXY_BASIC"
	proxyBasicOutpostFile  = "outpost-proxy-basic.env"
)

func readSignInKey(path string) ([]byte, error) {
	key, err := os.ReadFile(path) // #nosec G304 -- the caller names the file of the activated secrets
	if err != nil {
		return nil, err
	}
	key = bytes.TrimSpace(key)
	if len(key) < minSignInKey {
		return nil, errors.New("the key of the application sign-ins is too short")
	}
	return key, nil
}

// secretVariable is the variable through which the importer of Authentik gets
// a secret. The blueprint names it and never contains the value.
func secretVariable(service string) string {
	return "NAS_SIGN_IN_" + strings.ToUpper(strings.ReplaceAll(service, "-", "_"))
}

// scimVariable is the variable for the token of the SCIM provider.
func scimVariable(service string) string {
	return "NAS_SCIM_" + strings.ToUpper(strings.ReplaceAll(service, "-", "_"))
}

// WriteSignIns gives every application its provider and client. A file is
// never removed here, because a rollback can return to the units that name it.
func WriteSignIns(signIns map[string]appmodel.SignIn, directory string) error {
	if len(signIns) == 0 {
		return nil
	}
	key, err := readSignInKey(filepath.Join(directory, "key"))
	if err != nil {
		return err
	}
	hasLDAP, hasProxyBasic := false, false
	for _, service := range slices.Sorted(maps.Keys(signIns)) {
		signIn := signIns[service]
		name, ok := routerule.SignInName(service)
		if !ok || signIn.Name != name {
			return fmt.Errorf("the sign-in of %q does not belong to it", service)
		}
		if signIn.File != "" && filepath.Dir(signIn.File) != directory {
			return fmt.Errorf("the sign-in of %q does not belong to it", service)
		}
		variables := signIn.Environment
		var text string
		switch signIn.SSO {
		case "oidc":
			if issuer, err := url.Parse(signIn.Issuer); err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" {
				return fmt.Errorf("the sign-in of %q has no address of Authentik", service)
			}
			text = fmt.Sprintf("%s=%s\n%s=%s\n%s=%s\n", variables.Issuer, signIn.Issuer, variables.ClientID, signIn.Name, variables.ClientSecret, derive(key, oidcKind, signIn.Name))
			if signIn.Container {
				for _, name := range appmodel.CAVariables {
					text += name + "=" + appmodel.ContainerCABundle + "\n"
				}
			}
		case "ldap":
			if signIn.LDAP == nil || signIn.LDAP.URL == "" || signIn.LDAP.BaseDN == "" || variables.LDAPURL == "" || variables.LDAPBaseDN == "" {
				return fmt.Errorf("the LDAP sign-in of %q is incomplete", service)
			}
			hasLDAP = true
			text = fmt.Sprintf("%s=%s\n%s=%s\n", variables.LDAPURL, signIn.LDAP.URL, variables.LDAPBaseDN, signIn.LDAP.BaseDN)
		case "proxy-basic":
			if signIn.Basic == nil || signIn.Basic.Route == "" || signIn.Basic.Host == "" {
				return fmt.Errorf("the proxy-basic sign-in of %q is incomplete", service)
			}
			hasProxyBasic = true
		case "":
		default:
			return fmt.Errorf("the sign-in of %q has an unknown mode", service)
		}
		if signIn.Scim != nil {
			if variables.ScimToken == "" {
				return fmt.Errorf("the SCIM sign-in of %q names no token variable", service)
			}
			text += fmt.Sprintf("%s=%s\n", variables.ScimToken, derive(key, scimKind, signIn.Name))
		}
		if text == "" {
			if signIn.SSO == "proxy-basic" && signIn.File == "" {
				continue
			}
			return fmt.Errorf("the sign-in of %q gives the application nothing", service)
		}
		if filepath.Dir(signIn.File) != directory {
			return fmt.Errorf("the sign-in of %q does not belong to it", service)
		}
		if err := statefile.WritePrivate(signIn.File, []byte(text)); err != nil {
			return err
		}
	}
	if hasLDAP {
		token := fmt.Sprintf("AUTHENTIK_TOKEN=%s\n", derive(key, outpostKind, ldapOutpostName))
		if err := statefile.WritePrivate(filepath.Join(directory, ldapOutpostFile), []byte(token)); err != nil {
			return err
		}
	}
	if hasProxyBasic {
		token := fmt.Sprintf("AUTHENTIK_TOKEN=%s\n", derive(key, outpostKind, proxyBasicOutpostName))
		if err := statefile.WritePrivate(filepath.Join(directory, proxyBasicOutpostFile), []byte(token)); err != nil {
			return err
		}
	}
	return nil
}

// signInSecrets returns the variables for the importer of Authentik.
func signInSecrets(signIns map[string]appmodel.SignIn, keyPath string) (string, error) {
	if len(signIns) == 0 {
		return "", nil
	}
	key, err := readSignInKey(keyPath)
	if err != nil {
		return "", err
	}
	var text strings.Builder
	hasLDAP, hasProxyBasic := false, false
	for _, service := range slices.Sorted(maps.Keys(signIns)) {
		signIn := signIns[service]
		if signIn.SSO == "oidc" {
			fmt.Fprintf(&text, "%s=%s\n", secretVariable(service), derive(key, oidcKind, signIn.Name))
		}
		if signIn.SSO == "ldap" {
			hasLDAP = true
		}
		if signIn.SSO == "proxy-basic" {
			hasProxyBasic = true
		}
		if signIn.Scim != nil {
			fmt.Fprintf(&text, "%s=%s\n", scimVariable(service), derive(key, scimKind, signIn.Name))
		}
	}
	if hasLDAP {
		fmt.Fprintf(&text, "%s=%s\n", ldapOutpostEnv, derive(key, outpostKind, ldapOutpostName))
	}
	if hasProxyBasic {
		fmt.Fprintf(&text, "%s=%s\n", proxyBasicOutpostEnv, derive(key, outpostKind, proxyBasicOutpostName))
	}
	return text.String(), nil
}

// signInEmail tells applications that an address is verified, because only
// administrators set addresses here. An application may match its accounts by
// address, so Authentik must not let users change their own.
const signInEmail = `  - model: authentik_providers_oauth2.scopemapping
    state: present
    identifiers:
      name: NAS verified email
    attrs:
      scope_name: email
      expression: |
        return {"email": request.user.email, "email_verified": True}
`

// scimSkipGroups keeps groups out of SCIM: an application learns the accounts
// of its users and no group of the NAS.
const scimSkipGroups = `  - model: authentik_providers_scim.scimmapping
    state: present
    identifiers:
      name: NAS SCIM without groups
    attrs:
      expression: |
        raise SkipObject
`

// renderSignIn writes the application of a service with its providers and the
// bindings that decide who may use it. The application learns which of its own
// capabilities the user has, and no other group of the NAS. title and launch are
// quoted already.
func renderSignIn(output io.Writer, service, publicHost string, signIn appmodel.SignIn, capabilities map[string]string, title, launch string) error {
	owner, ok := routerule.SignInOwner(signIn.Name)
	access := capabilities["access"]
	if _, own := routerule.OwnCapability(access, service); !ok || owner != service || !own {
		return errors.New("compiled sign-in does not belong to its service")
	}
	provider, backchannel := "null", " []"
	switch signIn.SSO {
	case "oidc":
		if err := renderOIDC(output, service, publicHost, signIn, capabilities); err != nil {
			return err
		}
		provider = fmt.Sprintf("!Find [authentik_providers_oauth2.oauth2provider, [client_id, %q]]", signIn.Name)
	case "ldap":
		name, err := renderLDAP(output, service, signIn)
		if err != nil {
			return err
		}
		provider = fmt.Sprintf("!Find [authentik_providers_ldap.ldapprovider, [name, %q]]", name)
	case "proxy-basic":
		name, err := renderProxyBasic(output, service, signIn)
		if err != nil {
			return err
		}
		provider = fmt.Sprintf("!Find [authentik_providers_proxy.proxyprovider, [name, %q]]", name)
	case "":
	default:
		return errors.New("compiled sign-in has an unknown mode")
	}
	if signIn.Scim != nil {
		name, err := renderScim(output, service, signIn)
		if err != nil {
			return err
		}
		backchannel = fmt.Sprintf("\n        - !Find [authentik_providers_scim.scimprovider, [name, %q]]", name)
	}
	if signIn.SSO == "" && signIn.Scim == nil {
		return errors.New("compiled sign-in does nothing")
	}
	if _, err := fmt.Fprintf(output, `  - model: authentik_core.application
    state: present
    identifiers:
      slug: %[1]q
    attrs:
      name: %[2]s
      meta_launch_url: %[3]s
      provider: %[4]s
      backchannel_providers:%[5]s
      policy_engine_mode: any
`, signIn.Name, title, launch, provider, backchannel); err != nil {
		return err
	}
	return nil
}

// retireUnused removes what an earlier version of the sign-in had and this one
// does not. It follows the application, which names the provider.
func retireUnused(output io.Writer, service string, signIn appmodel.SignIn) {
	if signIn.SSO != "oidc" {
		retireOIDC(output, signIn.Name)
	}
	if signIn.SSO != "ldap" {
		retireLDAP(output, service)
	}
	if signIn.SSO != "proxy-basic" {
		retireProxyBasic(output, service)
	}
	if signIn.Scim == nil {
		retireScim(output, service)
	}
}

func renderProxyBasic(output io.Writer, service string, signIn appmodel.SignIn) (name string, err error) {
	name, ok := routerule.ProxyBasicProvider(service)
	userAttr, passAttr, attrOK := routerule.BasicAuthAttributes(service)
	if !ok || !attrOK || signIn.Basic == nil {
		return "", errors.New("compiled sign-in has no valid proxy-basic target")
	}
	externalHost, err := blueprintLaunch(signIn.Basic.Host, "/")
	if err != nil {
		return "", errors.New("compiled sign-in has no safe proxy-basic hostname")
	}
	externalHost = strings.TrimSuffix(externalHost, "/")
	quotedHost, err := quotedBlueprint(externalHost)
	if err != nil {
		return "", err
	}
	// Proxy providers must list their scope mappings explicitly or Authentik
	// omits groups and user attributes (ak_proxy).
	_, err = fmt.Fprintf(output, `  - model: authentik_providers_proxy.proxyprovider
    state: present
    identifiers:
      name: %[1]q
    attrs:
      mode: forward_single
      external_host: %[2]s
      authentication_flow: !Find [authentik_flows.flow, [slug, default-authentication-flow]]
      authorization_flow: !Find [authentik_flows.flow, [slug, default-provider-authorization-implicit-consent]]
      invalidation_flow: !Find [authentik_flows.flow, [slug, default-invalidation-flow]]
      basic_auth_enabled: true
      basic_auth_user_attribute: %[3]q
      basic_auth_password_attribute: %[4]q
      intercept_header_auth: false
      property_mappings:
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-openid]]
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-email]]
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-profile]]
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-entitlements]]
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/proxy/scope-proxy]]
`, name, quotedHost, userAttr, passAttr)
	return name, err
}

func proxyBasicProviders(signIns map[string]appmodel.SignIn) []string {
	var names []string
	for _, service := range slices.Sorted(maps.Keys(signIns)) {
		if signIns[service].SSO != "proxy-basic" {
			continue
		}
		if name, ok := routerule.ProxyBasicProvider(service); ok {
			names = append(names, name)
		}
	}
	return names
}

// outpostConfig is required by the importer. The proxy outpost stops when
// authentik_host is missing; the units set the addresses in the environment.
const outpostConfig = `      config:
        authentik_host: ""
        log_level: info
`

func renderProxyBasicOutpost(output io.Writer, providers []string) {
	var list strings.Builder
	for _, name := range providers {
		fmt.Fprintf(&list, "        - !Find [authentik_providers_proxy.proxyprovider, [name, %q]]\n", name)
	}
	fmt.Fprintf(output, `  - model: authentik_outposts.outpost
    state: present
    identifiers:
      name: %[1]q
    attrs:
      type: proxy
      service_connection: null
%[5]s      providers:
%[2]s  - model: authentik_core.token
    state: present
    identifiers:
      identifier: %[3]q
    attrs:
      user: !Find [authentik_core.user, [name, "Outpost %[1]s Service-Account"]]
      intent: api
      expiring: false
      key: !Env %[4]s
`, proxyBasicOutpostName, list.String(), proxyBasicOutpostToken, proxyBasicOutpostEnv, outpostConfig)
}

func retireProxyBasicOutpost(output io.Writer) {
	fmt.Fprintf(output, `  - model: authentik_core.token
    state: absent
    identifiers:
      identifier: %[1]q
  - model: authentik_outposts.outpost
    state: absent
    identifiers:
      name: %[2]q
`, proxyBasicOutpostToken, proxyBasicOutpostName)
}

func renderLDAP(output io.Writer, service string, signIn appmodel.SignIn) (name string, err error) {
	name, ok := routerule.LDAPProvider(service)
	baseDN, dnOK := routerule.LDAPBaseDN(service)
	if !ok || !dnOK || signIn.LDAP == nil || signIn.LDAP.BaseDN != baseDN {
		return "", errors.New("compiled sign-in has no valid LDAP directory")
	}
	_, err = fmt.Fprintf(output, `  - model: authentik_providers_ldap.ldapprovider
    state: present
    identifiers:
      name: %[1]q
    attrs:
      base_dn: %[2]q
      authorization_flow: !Find [authentik_flows.flow, [slug, default-authentication-flow]]
      invalidation_flow: !Find [authentik_flows.flow, [slug, default-invalidation-flow]]
      bind_mode: direct
      search_mode: direct
      mfa_support: true
`, name, baseDN)
	return name, err
}

func ldapProviders(signIns map[string]appmodel.SignIn) []string {
	var names []string
	for _, service := range slices.Sorted(maps.Keys(signIns)) {
		if signIns[service].SSO != "ldap" {
			continue
		}
		if name, ok := routerule.LDAPProvider(service); ok {
			names = append(names, name)
		}
	}
	return names
}

func renderLDAPOutpost(output io.Writer, providers []string) {
	var list strings.Builder
	for _, name := range providers {
		fmt.Fprintf(&list, "        - !Find [authentik_providers_ldap.ldapprovider, [name, %q]]\n", name)
	}
	fmt.Fprintf(output, `  - model: authentik_outposts.outpost
    state: present
    identifiers:
      name: %[1]q
    attrs:
      type: ldap
      service_connection: null
%[5]s      providers:
%[2]s  - model: authentik_core.token
    state: present
    identifiers:
      identifier: %[3]q
    attrs:
      user: !Find [authentik_core.user, [name, "Outpost %[1]s Service-Account"]]
      intent: api
      expiring: false
      key: !Env %[4]s
`, ldapOutpostName, list.String(), ldapOutpostToken, ldapOutpostEnv, outpostConfig)
}

func retireLDAPOutpost(output io.Writer) {
	fmt.Fprintf(output, `  - model: authentik_core.token
    state: absent
    identifiers:
      identifier: %[1]q
  - model: authentik_outposts.outpost
    state: absent
    identifiers:
      name: %[2]q
`, ldapOutpostToken, ldapOutpostName)
}

func renderScim(output io.Writer, service string, signIn appmodel.SignIn) (name string, err error) {
	name, ok := routerule.ScimProvider(service)
	if !ok || signIn.Scim.Route == "" || !strings.HasPrefix(signIn.Scim.Path, "/") || strings.HasSuffix(signIn.Scim.Path, "/") {
		return "", errors.New("compiled sign-in has no place for SCIM")
	}
	_, err = fmt.Fprintf(output, `  - model: authentik_providers_scim.scimprovider
    state: present
    identifiers:
      name: %[1]q
    attrs:
      url: %[2]q
      token: !Env %[3]s
      auth_mode: token
      verify_certificates: true
      exclude_users_service_account: true
      compatibility_mode: default
      property_mappings:
        - !Find [authentik_providers_scim.scimmapping, [managed, goauthentik.io/providers/scim/user]]
      property_mappings_group:
        - !Find [authentik_providers_scim.scimmapping, [name, NAS SCIM without groups]]
`, name, appmodel.ScimURL(service), scimVariable(service))
	return name, err
}

func renderOIDC(output io.Writer, service, publicHost string, signIn appmodel.SignIn, capabilities map[string]string) error {
	var redirects strings.Builder
	for _, callback := range signIn.Callbacks {
		host := callback.Host
		if host == "" {
			host = publicHost
		}
		address, err := blueprintLaunch(host, callback.Path)
		if err != nil {
			return err
		}
		quoted, err := quotedBlueprint(address)
		if err != nil {
			return err
		}
		fmt.Fprintf(&redirects, "        - matching_mode: strict\n          url: %s\n", quoted)
	}
	if redirects.Len() == 0 {
		return errors.New("compiled sign-in has no address to return to")
	}
	var granted strings.Builder
	for _, id := range slices.Sorted(maps.Keys(capabilities)) {
		if _, own := routerule.OwnCapability(capabilities[id], service); !own {
			return errors.New("compiled sign-in names a foreign capability")
		}
		fmt.Fprintf(&granted, "%q: %q, ", id, capabilities[id])
	}
	_, err := fmt.Fprintf(output, `  - model: authentik_providers_oauth2.scopemapping
    state: present
    identifiers:
      name: %[1]q
    attrs:
      scope_name: profile
      expression: |
        capabilities = {%[2]s}
        administrator = ak_is_group_member(request.user, name=%[3]q)
        return {
            "name": request.user.name,
            "preferred_username": request.user.username,
            "nickname": request.user.username,
            "groups": [
                capability for capability, group in capabilities.items()
                if administrator or ak_is_group_member(request.user, name=group)
            ],
        }
  - model: authentik_providers_oauth2.oauth2provider
    state: present
    identifiers:
      client_id: %[1]q
    attrs:
      name: %[1]q
      client_type: confidential
      client_secret: !Env %[4]s
      grant_types:
        - authorization_code
        - refresh_token
      authorization_flow: !Find [authentik_flows.flow, [slug, default-provider-authorization-implicit-consent]]
      invalidation_flow: !Find [authentik_flows.flow, [slug, default-provider-invalidation-flow]]
      signing_key: !Find [authentik_crypto.certificatekeypair, [name, authentik Self-signed Certificate]]
      redirect_uris:
%[5]s      property_mappings:
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-openid]]
        - !Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-offline_access]]
        - !Find [authentik_providers_oauth2.scopemapping, [name, NAS verified email]]
        - !Find [authentik_providers_oauth2.scopemapping, [name, %[1]q]]
`, signIn.Name, granted.String(), nascommon.AdminGroup, secretVariable(service), redirects.String())
	return err
}

// retireSignIn removes what renderSignIn made. The application goes first,
// because it names the providers.
func retireSignIn(output io.Writer, name string) {
	fmt.Fprintf(output, `  - model: authentik_core.application
    state: absent
    identifiers:
      slug: %[1]q
`, name)
	retireOIDC(output, name)
	if service, ok := routerule.SignInOwner(name); ok {
		retireLDAP(output, service)
		retireProxyBasic(output, service)
		retireScim(output, service)
	}
}

func retireProxyBasic(output io.Writer, service string) {
	if name, ok := routerule.ProxyBasicProvider(service); ok {
		fmt.Fprintf(output, `  - model: authentik_providers_proxy.proxyprovider
    state: absent
    identifiers:
      name: %q
`, name)
	}
}

func retireLDAP(output io.Writer, service string) {
	if name, ok := routerule.LDAPProvider(service); ok {
		fmt.Fprintf(output, `  - model: authentik_providers_ldap.ldapprovider
    state: absent
    identifiers:
      name: %q
`, name)
	}
}

func retireOIDC(output io.Writer, name string) {
	fmt.Fprintf(output, `  - model: authentik_providers_oauth2.oauth2provider
    state: absent
    identifiers:
      client_id: %[1]q
  - model: authentik_providers_oauth2.scopemapping
    state: absent
    identifiers:
      name: %[1]q
`, name)
}

func retireScim(output io.Writer, service string) {
	if name, ok := routerule.ScimProvider(service); ok {
		fmt.Fprintf(output, `  - model: authentik_providers_scim.scimprovider
    state: absent
    identifiers:
      name: %q
`, name)
	}
}
