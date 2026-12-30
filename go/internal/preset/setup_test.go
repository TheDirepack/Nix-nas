package preset

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const withSetup = small + `setup:
  user: nas-admin
  requests:
    - {path: /ready}
    - {method: POST, path: /claim, json: {name: "@USER@", deep: [{password: "@PASSWORD@"}]}, keep: {code: auth_code}}
    - {method: POST, path: /token, form: {code: "@code@"}, keep: {token: access_token}}
    - {method: POST, path: /finish, headers: {Authorization: "Bearer @token@"}}
`

func TestSetupRefusesOtherTargets(t *testing.T) {
	if _, err := Parse([]byte(withSetup)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"no user":    {"  user: nas-admin\n", ""},
		"host":       {"path: /ready", "path: //example.org/"},
		"address":    {"path: /ready", `path: "http://example.org/"`},
		"relative":   {"path: /ready", `path: "@example.org/"`},
		"method":     {"{path: /ready}", "{path: /ready, method: DELETE}"},
		"two bodies": {"{path: /ready}", "{path: /ready, json: {}, form: {}}"},
		"keep":       {"keep: {code:", `keep: {"@":`},
		"field":      {"{path: /ready}", "{path: /ready, url: a}"},
	} {
		if _, err := Parse([]byte(strings.Replace(withSetup, change[0], change[1], 1))); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	route := func(name, kind, host string) compiledRoute {
		var r compiledRoute
		r.Route, r.Target.Type, r.Target.Host, r.Target.Port = name, kind, host, 1000
		return r
	}
	web, other := route("web", "http", "127.128.0.1"), route("api", "http", "192.0.2.1")
	if address, err := setupAddress("", []compiledRoute{web}); err != nil || address != "127.128.0.1:1000" {
		t.Error(address, err)
	}
	if _, err := setupAddress("web", []compiledRoute{other, web}); err != nil {
		t.Error(err)
	}
	for name, routes := range map[string][]compiledRoute{"": {web, other}, "api": {web, other}, "none": {web}, "web": {route("web", "https", "127.0.0.1")}} {
		if address, err := setupAddress(name, routes); err == nil {
			t.Errorf("%q leads to %s", name, address)
		}
	}
}

// application stands for one that takes its first administrator over HTTP.
func application(t *testing.T, claimed bool) (address string, password *string) {
	t.Helper()
	password = new(string)
	starting := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		status, answer := http.StatusOK, "{}"
		switch r.URL.Path {
		case "/ready":
			if starting {
				status, starting = http.StatusServiceUnavailable, false
			}
		case "/claim":
			var body struct {
				Name string
				Deep []struct{ Password string }
			}
			if json.Unmarshal(raw, &body) != nil || body.Name != "nas-admin" || len(body.Deep) != 1 || claimed {
				status = http.StatusForbidden
				break
			}
			// The code tries to become another field of the next request.
			claimed, *password, answer = true, body.Deep[0].Password, `{"auth_code": "a&b=\"c"}`
		case "/token":
			answer = `{"access_token": "t1"}`
			if string(raw) != "code=a%26b%3D%22c" {
				status = http.StatusBadRequest
			}
		case "/finish":
			if r.Header.Get("Authorization") != "Bearer t1" {
				status = http.StatusUnauthorized
			}
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://"), password
}

func TestSetupCreatesTheAdministrator(t *testing.T) {
	preset, err := Parse([]byte(withSetup))
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	installer := Installer{Root: t.TempDir(), Apps: t.TempDir(), Run: func(_ string, argv ...string) (nascommon.CommandResult, error) {
		commands = append(commands, strings.Join(argv, " "))
		return nascommon.CommandResult{}, nil
	}}
	if err := os.Mkdir(filepath.Join(installer.Apps, "notes"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := plan{Review: Review{ID: "notes", Name: "Notes"}, preset: preset,
		storage: map[string]resource{"data": {Dataset: "tank/nas/apps/notes/data", directory: "apps/notes/data"}, "media": {directory: "shares/media"}}}
	install := func(claimed bool) error {
		t.Helper()
		earlier, err := installer.earlierData(p)
		if err != nil {
			t.Fatal(err)
		}
		account, err := installer.prepareAdministrator(p, earlier)
		if err != nil {
			t.Fatal(err)
		}
		address, password := application(t, claimed)
		p.address, p.Administrator = address, nil
		err = installer.setUp(t.Context(), &p, account)
		if err == nil && *password != "" && *password != p.Administrator.Password {
			t.Error("the application got another password")
		}
		return err
	}

	if err := install(true); err == nil || !strings.Contains(err.Error(), "turned off") || len(commands) != 1 || commands[0] != control+" set notes off" {
		t.Fatalf("an application that somebody else owns stays on: %v, %v", err, commands)
	}
	if account, err := installer.Administrator("notes"); err != nil || account.Ready || p.Administrator != nil {
		t.Fatalf("%+v, %v", account, err)
	}

	if err := install(false); err != nil {
		t.Fatal(err)
	}
	first, err := installer.Administrator("notes")
	if err != nil || !first.Ready || first.User != "nas-admin" || len(first.Password) != 32 || *p.Administrator != first {
		t.Fatalf("%+v, %v", first, err)
	}
	if info, err := os.Stat(filepath.Join(installer.Apps, "notes", administratorFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode(), err)
	}

	// The data was deleted: the application has no administrator again.
	if err := install(false); err != nil || p.Administrator.Password == first.Password {
		t.Fatalf("the application was not claimed again: %v", err)
	}
	// The data is still there, and so is the account in it.
	kept := p.Administrator.Password
	data := filepath.Join(installer.Root, "apps/notes/data")
	if err := os.MkdirAll(filepath.Join(data, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := install(true); err != nil || p.Administrator.Password != kept {
		t.Fatalf("the earlier account is lost: %v", err)
	}
	if _, err := installer.Administrator("../notes"); err == nil {
		t.Error("a path was accepted as a name")
	}
}

func TestSetupStopsAtAnApplicationThatDoesNotAnswer(t *testing.T) {
	preset, err := Parse([]byte(withSetup))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.RedirectHandler("http://example.org/", http.StatusFound))
	address := strings.TrimPrefix(server.URL, "http://")
	if err := preset.Setup.run(t.Context(), address, Administrator{}, time.Hour, time.Hour); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("a redirect was followed: %v", err)
	}
	server.Close()
	if err := preset.Setup.run(t.Context(), address, Administrator{}, 10*time.Millisecond, time.Millisecond); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Error(err)
	}
}
