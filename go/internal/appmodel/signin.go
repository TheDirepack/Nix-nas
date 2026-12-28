package appmodel

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

// The network on which containers reach Authentik, and nothing else. Its address
// range is one for documentation, so no home network uses it, and the address of
// the host is known before the network exists. No service has such names, because
// an ID has no dot and does not start with a hyphen.
const (
	SignInNetwork = "nas-v2.sign-in"
	SignInUnit    = "nas-v2--sign-in.network"
	SignInSubnet  = "192.0.2.0/24"
	SignInAddress = "192.0.2.1"
)

// SignInBridge is a bridge like those of the interfaces, so the table
// nas-connections keeps its containers apart. No ID starts with a colon.
var SignInBridge = InterfaceBridge(":sign-in")

// CABundle holds the public authorities and that of the NAS. CABundleUnit
// writes it.
const (
	CABundle     = "/run/nas-caddy-ca/ca-bundle.crt"
	CABundleUnit = "nas-caddy-ca-export.service"
	// ContainerCABundle is where a container finds it.
	ContainerCABundle = "/etc/nas-ca-bundle.crt"
)

// CAVariables lead the programs of a container to the authorities. The images
// agree on no single name.
var CAVariables = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}

// SignInDirectory holds the key of the application sign-ins and what is derived
// from it. It belongs to the secrets that a lock removes.
const SignInDirectory = "/run/nas-secret-runtime/live/sign-in"

// ScimDoor is the port of Caddy on 127.0.0.1 that leads the SCIM requests of
// Authentik to the applications that take them. It follows the doors of the
// networks and of the sign-in.
const ScimDoor = 1017

// LDAPDoor is the privileged port on which the Authentik LDAP outpost answers
// host applications (127.0.0.1) and isolated containers (192.0.2.1).
const LDAPDoor = 1018

// ProxyBasicDoor is the privileged loopback port on which the V2 Authentik
// proxy outpost answers Caddy forward_auth for sso: proxy-basic hostname routes.
const ProxyBasicDoor = 1019

// SignIn is the derived sign-in of one application in Authentik.
type SignIn struct {
	// Name is the slug, the client ID and the name of the provider.
	Name string `json:"name"`
	// SSO is how users sign in. It is empty when Authentik only provisions the
	// accounts.
	SSO string `json:"sso,omitempty"`
	// Issuer is the address of the provider, which the application compares with
	// the one that Authentik names.
	Issuer string `json:"issuer,omitempty"`
	// File receives the variables that Environment names, or is empty when no
	// variables are delivered to the application (proxy-basic without SCIM).
	File      string           `json:"file,omitempty"`
	Callbacks []SignInCallback `json:"callbacks"`
	// LDAP is set when users sign in through the Authentik LDAP outpost.
	LDAP *SignInLDAP `json:"ldap,omitempty"`
	// Basic is set when the proxy sends HTTP Basic credentials from user attributes.
	Basic *SignInBasic `json:"basic,omitempty"`
	// Scim is set when Authentik creates the accounts of the application.
	Scim *SignInScim `json:"scim,omitempty"`
	// Container is set for an application that does not see the files of the NAS,
	// and so needs its certificate authority.
	Container bool `json:"container,omitempty"`
	// Isolated is set for a container with a network of its own. It reaches
	// Authentik over the sign-in network, under the public name in Host.
	Isolated bool   `json:"isolated,omitempty"`
	Host     string `json:"host,omitempty"`
	// Target is the container of a Compose application that signs users in.
	Target      string `json:"target,omitempty"`
	Environment struct {
		Issuer       string `json:"issuer,omitempty"`
		ClientID     string `json:"clientId,omitempty"`
		ClientSecret string `json:"clientSecret,omitempty"`
		LDAPURL      string `json:"ldapUrl,omitempty"`
		LDAPBaseDN   string `json:"ldapBaseDn,omitempty"`
		ScimToken    string `json:"scimToken,omitempty"`
	} `json:"environment"`
}

// SignInLDAP holds the address of the Authentik LDAP outpost and the base DN
// derived for this application.
type SignInLDAP struct {
	URL    string `json:"url"`
	BaseDN string `json:"baseDn"`
}

// SignInBasic names the single-hostname route of an application protected by
// Authentik proxy forward authentication with HTTP Basic credentials.
type SignInBasic struct {
	Route string `json:"route"`
	Host  string `json:"host"`
}

// SignInScim names where the SCIM requests of Authentik end: the target of a
// route of the application, below Path.
type SignInScim struct {
	Route string `json:"route"`
	Path  string `json:"path"`
}

// ScimURL is the address at which Authentik reaches the application: the
// loopback door of Caddy, below the ID of the service.
func ScimURL(service string) string {
	return "http://127.0.0.1:" + strconv.Itoa(ScimDoor) + "/" + service
}

// SignInCallback is an address to which Authentik may return the browser. An
// empty host is the name of the appliance.
type SignInCallback struct {
	Host string `json:"host"`
	Path string `json:"path"`
}

// NamedHost reports whether a hosts file can lead a public name elsewhere. A
// program connects to an address without asking.
func NamedHost(publicHost string) bool {
	host, _, _ := strings.Cut(publicHost, ":")
	return net.ParseIP(host) == nil
}

// Address splits the public name of the NAS for a container that needs both.
func (signIn SignIn) Address() (host, port string, err error) {
	if ok := identityrule.ValidPublicHost(signIn.Host); !ok {
		return "", "", errors.New("the appliance does not know its public name")
	}
	host, port, found := strings.Cut(signIn.Host, ":")
	if !found {
		port = "443"
	}
	return host, port, nil
}

// ContainerSignIn returns the sign-in of a container.
func (effective Network) ContainerSignIn(id, container string) (SignIn, bool) {
	signIn, found := effective.Derived.SignIns[id]
	return signIn, found && signIn.Container && signIn.Target == container
}
