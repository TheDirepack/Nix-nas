package appmodel

import (
	"errors"
	"net"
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

// SignIn is the derived sign-in of one application in Authentik.
type SignIn struct {
	// Name is the slug, the client ID and the name of the provider.
	Name string `json:"name"`
	// Issuer is the address of the provider, which the application compares with
	// the one that Authentik names.
	Issuer string `json:"issuer"`
	// File receives the variables that Environment names.
	File      string           `json:"file"`
	Callbacks []SignInCallback `json:"callbacks"`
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
		Issuer       string `json:"issuer"`
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
	} `json:"environment"`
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
