package systemd

import (
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestActivationBackendSocketProxydContract(t *testing.T) {
	for host, expected := range map[string]string{
		"127.0.0.1": "127.0.0.1:8080",
		"localhost": "localhost:8080",
		"::1":       "::1:8080",
		"[::1]":     "::1:8080",
	} {
		var route appmodel.Route
		route.Target.Type, route.Target.Host, route.Target.Port = "http", host, 8080
		got, err := activationBackend(route)
		if err != nil || got != expected {
			t.Errorf("backend for %q = %q, %v, want %q", host, got, err, expected)
		}
	}
	for _, host := range []string{"[::1", "::1]", "[]", "[::1]:8080", "[::::]"} {
		var route appmodel.Route
		route.Target.Type, route.Target.Host, route.Target.Port = "http", host, 8080
		if _, err := activationBackend(route); err == nil {
			t.Errorf("accepted malformed host %q", host)
		}
	}
}
