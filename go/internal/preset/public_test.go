package preset

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestPublicAddresses(t *testing.T) {
	for address, want := range map[string]bool{
		"185.199.108.133": true, "2606:50c0:8000::154": true, "::ffff:185.199.108.133": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "0.0.0.0": false, "::": false,
		"10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "fd00::1": false,
		"169.254.169.254": false, "fe80::1": false, "fe80::1%eth0": false, "100.64.0.1": false, "100.127.255.254": false,
		"224.0.0.1": false, "ff02::1": false, "255.255.255.255": false, "198.18.0.1": false,
		"64:ff9b::7f00:1": false, "2002:7f00:1::": false, "::7f00:1": false,
	} {
		if got := public(netip.MustParseAddr(address)); got != want {
			t.Errorf("public(%s) = %v, want %v", address, got, want)
		}
	}
}

func TestLinksToInternalServersAreRefusedBeforeARequest(t *testing.T) {
	asked := 0
	internal := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
	defer internal.Close()
	_, port, _ := strings.Cut(strings.TrimPrefix(internal.URL, "https://"), ":")
	c := NewCatalogue("https://catalogue.invalid")
	for _, link := range []string{internal.URL + "/x.yaml", "https://localhost:" + port + "/x.yaml", "https://[::ffff:127.0.0.1]:" + port + "/x.yaml"} {
		if _, err := c.Fetch(t.Context(), link); err == nil || !strings.Contains(err.Error(), "not on the internet") {
			t.Errorf("Fetch(%s) = %v, want a refusal", link, err)
		}
	}
	if asked != 0 {
		t.Fatalf("the internal server got %d requests", asked)
	}
}

// The configured catalogue may be in the LAN, but a link or a redirect from it
// to another internal server may not be followed.
func TestTheCatalogueMayBeInternalButMayNotLeadElsewhere(t *testing.T) {
	reached := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	catalogue := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer catalogue.Close()
	c := NewCatalogue(catalogue.URL)
	c.client.Transport.(*http.Transport).TLSClientConfig = catalogue.Client().Transport.(*http.Transport).TLSClientConfig
	_, err := c.List(t.Context())
	if err == nil || !strings.Contains(err.Error(), "not on the internet") {
		t.Fatalf("List = %v, want a refusal of the redirect", err)
	}
	if reached {
		t.Fatal("the redirect reached the internal server")
	}
}
