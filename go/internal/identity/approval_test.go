package identity

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

type sentRequest struct{ method, path, body string }

func recordingAuthentik(t *testing.T) (*AuthentikClient, *[]sentRequest) {
	t.Helper()
	var sent []sentRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		sent = append(sent, sentRequest{r.Method, r.URL.EscapedPath(), string(data)})
		fmt.Fprint(w, `{"pk": 9, "user_pk": 42, "username": "alice", "is_active": true}`)
	}))
	t.Cleanup(server.Close)
	return NewAuthentikClient(endpoint(server.URL+"/identity"), apiToken(testToken)), &sent
}

// approver turns the two results of a decision into its approval and fails
// the test for a refusal.
func approver(t *testing.T) func(*identityplan.Approval, identityplan.Refusal) *identityplan.Approval {
	return func(ap *identityplan.Approval, refusal identityplan.Refusal) *identityplan.Approval {
		t.Helper()
		if refusal != identityplan.Approved {
			t.Fatalf("refused: %v", refusal)
		}
		return ap
	}
}

func TestEveryAuthentikWriteSendsExactlyItsApprovedRequest(t *testing.T) {
	approved := approver(t)
	roles := roleNames()
	settings := ProviderSettings{Name: identityplan.PortalProvider}
	app := ApplicationSettings{Name: "n", Slug: identityplan.PortalSlug}
	pw := must(newPassword("p w"))
	key := apiToken("runtime-token-0123456789")
	for name, c := range map[string]struct {
		send func(*AuthentikClient) error
		want sentRequest
	}{
		"create group": {func(c *AuthentikClient) error {
			return c.CreateGroup(approved(newRead().ApproveGroup("nas_users", "nas_admin", "", roles, false, true)))
		}, sentRequest{"POST", "/identity/api/v3/core/groups/", `{"name":"nas_users","is_superuser":false,"attributes":{}}`}},
		"group flag": {func(c *AuthentikClient) error {
			return c.SetGroupSuperuser(approved(newRead().ApproveGroup("nas_admin", "nas_admin", "g_1", roles, true, false)))
		}, sentRequest{"PATCH", "/identity/api/v3/core/groups/g_1/", `{"is_superuser":true}`}},
		"bootstrap member": {func(c *AuthentikClient) error {
			return c.AddGroupUser(approved(newRead().ApproveBootstrapMember("nas_admin", "nas_admin", "g_1", "akadmin", "3", 0)))
		}, sentRequest{"POST", "/identity/api/v3/core/groups/g_1/add_user/", `{"pk":3}`}},
		"create provider": {func(c *AuthentikClient) error {
			_, err := c.CreateProxyProvider(approved(newRead().ApproveProvider(identityplan.CreateProvider, settings.Name, "")), settings)
			return err
		}, sentRequest{"POST", "/identity/api/v3/providers/proxy/", asJSON(t, settings)}},
		"update provider": {func(c *AuthentikClient) error {
			return c.UpdateProxyProvider(approved(newRead().ApproveProvider(identityplan.UpdateProvider, settings.Name, "11")), settings)
		}, sentRequest{"PATCH", "/identity/api/v3/providers/proxy/11/", asJSON(t, settings)}},
		"delete provider": {func(c *AuthentikClient) error {
			return c.DeleteProxyProvider(approved(newRead().ApproveProvider(identityplan.DeleteProvider, settings.Name, "11")))
		}, sentRequest{"DELETE", "/identity/api/v3/providers/proxy/11/", ``}},
		"create application": {func(c *AuthentikClient) error {
			return c.CreateApplication(approved(newRead().ApproveApplication(identityplan.CreateApplication, app.Slug)), app)
		}, sentRequest{"POST", "/identity/api/v3/core/applications/", asJSON(t, app)}},
		"update application": {func(c *AuthentikClient) error {
			return c.UpdateApplication(approved(newRead().ApproveApplication(identityplan.UpdateApplication, app.Slug)), app)
		}, sentRequest{"PATCH", "/identity/api/v3/core/applications/nas-portal/", asJSON(t, app)}},
		"delete application": {func(c *AuthentikClient) error {
			return c.DeleteApplication(approved(newRead().ApproveApplication(identityplan.DeleteApplication, app.Slug)))
		}, sentRequest{"DELETE", "/identity/api/v3/core/applications/nas-portal/", ``}},
		"update outpost": {func(c *AuthentikClient) error {
			return c.UpdateOutpost(approved(newRead().ApproveOutpost("7", true)), OutpostUpdate{Providers: []PK{pk(1)}})
		}, sentRequest{"PATCH", "/identity/api/v3/outposts/instances/7/", `{"providers":[1]}`}},
		"service account": {func(c *AuthentikClient) error {
			_, err := c.CreateServiceAccount(approved(newRead().ApproveServiceAccount("nas-automation", false)))
			return err
		}, sentRequest{"POST", "/identity/api/v3/core/users/service_account/", `{"name":"nas-automation","create_group":false,"expiring":false}`}},
		"role": {func(c *AuthentikClient) error {
			return c.AddRoleUser(approved(newRead().ApproveRoleGrant(AutomationRole, "r1", "nas-automation", "service_account", "42", true)))
		}, sentRequest{"POST", "/identity/api/v3/rbac/roles/r1/add_user/", `{"pk":42}`}},
		"create token": {func(c *AuthentikClient) error {
			return c.CreateToken(approved(newRead().ApproveToken(true, automationTokenIdentifier, "nas-automation", "service_account", "42", "", true)), "why")
		}, sentRequest{"POST", "/identity/api/v3/core/tokens/", `{"identifier":"nas-automation-api","intent":"api","user":42,"description":"why","expiring":false}`}},
		"token key": {func(c *AuthentikClient) error {
			return c.SetTokenKey(approved(newRead().ApproveToken(false, automationTokenIdentifier, "nas-automation", "service_account", "42", "42", true)), key)
		}, sentRequest{"POST", "/identity/api/v3/core/tokens/nas-automation-api/set_key/", `{"key":"runtime-token-0123456789"}`}},
		"create user": {func(c *AuthentikClient) error {
			_, err := c.CreateUser(approved(newRead().ApproveCreateUser("alice", true, false, false)), NewUser{Username: "alice", IsActive: true})
			return err
		}, sentRequest{"POST", "/identity/api/v3/core/users/", `{"username":"alice","path":"","type":"","name":"","email":"","is_active":true,"groups":null,"attributes":null}`}},
		"update user": {func(c *AuthentikClient) error {
			inactive := false
			return c.UpdateUser(approved(newRead().ApproveUpdateUser("alice", "5", false, false, []string{"bob"})), UserPatch{IsActive: &inactive})
		}, sentRequest{"PATCH", "/identity/api/v3/core/users/5/", `{"is_active":false}`}},
		"password": {func(c *AuthentikClient) error {
			return c.SetPassword(approved(newRead().ApprovePassword("alice", "5")), pw)
		}, sentRequest{"POST", "/identity/api/v3/core/users/5/set_password/", `{"password":"p w"}`}},
		"delete user": {func(c *AuthentikClient) error {
			return c.DeleteUser(approved(newRead().ApproveRetireBootstrap("1", "alice", []string{"alice"})))
		}, sentRequest{"DELETE", "/identity/api/v3/core/users/1/", ``}},
	} {
		client, sent := recordingAuthentik(t)
		noError(t, c.send(client))
		if len(*sent) != 1 || (*sent)[0] != c.want {
			t.Errorf("%s: sent %+v, want %+v", name, *sent, c.want)
		}
	}
}

func TestAnAuthentikWriteWithoutItsApprovalSendsNothing(t *testing.T) {
	approved := approver(t)
	client, sent := recordingAuthentik(t)
	spentOnce := approved(newRead().ApprovePassword("alice", "5"))
	noError(t, client.SetPassword(spentOnce, must(newPassword("one"))))
	passwordFor := func() *identityplan.Approval { return approved(newRead().ApprovePassword("alice", "5")) }
	userPatch := UserPatch{}
	for _, err := range map[string]error{
		"nil":            client.DeleteUser(nil),
		"spent":          client.SetPassword(spentOnce, must(newPassword("two"))),
		"other kind":     client.DeleteUser(passwordFor()),
		"other provider": client.UpdateProxyProvider(approved(newRead().ApproveProvider(identityplan.UpdateProvider, identityplan.PortalProvider, "1")), ProviderSettings{Name: identityplan.SetupProvider}),
		"other app":      client.CreateApplication(approved(newRead().ApproveApplication(identityplan.CreateApplication, identityplan.PortalSlug)), ApplicationSettings{Slug: identityplan.SetupSlug}),
		"other account": func() error {
			_, err := client.CreateUser(approved(newRead().ApproveCreateUser("alice", true, false, false)), NewUser{Username: "bob"})
			return err
		}(),
		"other provider create": func() error {
			_, err := client.CreateProxyProvider(approved(newRead().ApproveProvider(identityplan.CreateProvider, identityplan.PortalProvider, "")), ProviderSettings{Name: identityplan.SetupProvider})
			return err
		}(),
		"non-numeric member": client.AddGroupUser(approved(newRead().ApproveBootstrapMember("nas_admin", "nas_admin", "g", "akadmin", "abc", 0))),
		"update without":     client.UpdateUser(nil, userPatch),
	} {
		wantError(t, err, "Refusing a request")
	}
	if len(*sent) != 1 {
		t.Fatalf("requests = %+v", *sent)
	}
}

func TestARequestWithTheZeroTargetIsRefused(t *testing.T) {
	client, sent := recordingAuthentik(t)
	if _, err := client.write(identityplan.Target{}, "core/users/1/", http.MethodDelete, nil); err != errNoApproval {
		t.Fatalf("err = %v", err)
	}
	st := &SyncthingClient{base: endpoint("http://127.0.0.1:8384"), http: newHTTPDoer(),
		readKey: func() (secret.APIToken, error) { return apiToken(testToken), nil }}
	if err := st.write(identityplan.Target{}, "/rest/system/restart", http.MethodPost, nil); err != errNoApproval {
		t.Fatalf("err = %v", err)
	}
	if len(*sent) != 0 {
		t.Fatalf("requests = %+v", *sent)
	}
}

func recordingSyncthing(t *testing.T) (*SyncthingClient, *[]sentRequest) {
	t.Helper()
	var sent []sentRequest
	client := &SyncthingClient{base: endpoint("http://127.0.0.1:8384"),
		http: doerWith(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var data []byte
			if r.Body != nil {
				data, _ = io.ReadAll(r.Body)
			}
			sent = append(sent, sentRequest{r.Method, r.URL.Path, string(data)})
			return reply(200, `{}`), nil
		})),
		readKey: func() (secret.APIToken, error) { return apiToken(testToken), nil }}
	return client, &sent
}

func TestEverySyncthingWriteSendsExactlyItsApprovedRequest(t *testing.T) {
	approved := approver(t)
	folder, device := testFolder("alice", deviceAlice), testDevice(deviceAlice, "A")
	id := folder.ID.String()
	for name, c := range map[string]struct {
		send func(*SyncthingClient) error
		want sentRequest
	}{
		"put folder": {func(c *SyncthingClient) error {
			return c.PutFolder(approved(newRead().ApprovePutFolder(id, nil, nil)), folder)
		}, sentRequest{"PUT", "/rest/config/folders/" + id, asJSON(t, folder)}},
		"put device": {func(c *SyncthingClient) error {
			return c.PutDevice(approved(newRead().ApprovePutDevice(deviceAlice, nil, nil)), device)
		}, sentRequest{"PUT", "/rest/config/devices/" + deviceAlice, asJSON(t, device)}},
		"delete folder": {func(c *SyncthingClient) error {
			return c.DeleteFolder(approved(newRead().ApproveDeleteFolder(id, []string{id}, []string{id}, nil)))
		}, sentRequest{"DELETE", "/rest/config/folders/" + id, ``}},
		"delete device": {func(c *SyncthingClient) error {
			return c.DeleteDevice(approved(newRead().ApproveDeleteDevice(deviceAlice, []string{deviceAlice}, []string{deviceAlice}, nil)))
		}, sentRequest{"DELETE", "/rest/config/devices/" + deviceAlice, ``}},
		"restart": {func(c *SyncthingClient) error {
			return c.Restart(approved(newRead().ApproveRestart(true)))
		}, sentRequest{"POST", "/rest/system/restart", ``}},
	} {
		client, sent := recordingSyncthing(t)
		noError(t, c.send(client))
		if len(*sent) != 1 || (*sent)[0] != c.want {
			t.Errorf("%s: sent %+v, want %+v", name, *sent, c.want)
		}
	}
}

func TestASyncthingWriteWithoutItsApprovalSendsNothing(t *testing.T) {
	approved := approver(t)
	client, sent := recordingSyncthing(t)
	folder, other := testFolder("alice", deviceAlice), testFolder("bob", deviceAlice)
	deleteApproval := approved(newRead().ApproveDeleteFolder(folder.ID.String(), []string{folder.ID.String()}, []string{folder.ID.String()}, nil))
	noError(t, client.DeleteFolder(deleteApproval))
	for name, err := range map[string]error{
		"nil":    client.Restart(nil),
		"spent":  client.DeleteFolder(deleteApproval),
		"kind":   client.DeleteDevice(approved(newRead().ApproveRestart(true))),
		"folder": client.PutFolder(approved(newRead().ApprovePutFolder(folder.ID.String(), nil, nil)), other),
		"device": client.PutDevice(approved(newRead().ApprovePutDevice(deviceAlice, nil, nil)), testDevice(deviceBob, "B")),
	} {
		if err == nil {
			t.Errorf("%s: the request was sent", name)
		}
	}
	if len(*sent) != 1 {
		t.Fatalf("requests = %+v", *sent)
	}
}

// functionOf names the function or method that contains each call.
func callsIn(t *testing.T, file string, match func(*ast.CallExpr) bool) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	noError(t, err)
	var found []string
	for _, declaration := range parsed.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}
		name := function.Name.Name
		if function.Recv != nil && len(function.Recv.List) == 1 {
			receiver := function.Recv.List[0].Type
			if star, ok := receiver.(*ast.StarExpr); ok {
				receiver = star.X
			}
			if id, ok := receiver.(*ast.Ident); ok {
				name = id.Name + "." + name
			}
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok && match(call) {
				found = append(found, name)
			}
			return true
		})
	}
	return found
}

func selectorCall(name string) func(*ast.CallExpr) bool {
	return func(call *ast.CallExpr) bool {
		selector, ok := call.Fun.(*ast.SelectorExpr)
		return ok && selector.Sel.Name == name
	}
}

func TestOnlyApprovedWritesReachTheHTTPClients(t *testing.T) {
	if got := callsIn(t, "client.go", selectorCall("JSON")); !reflect.DeepEqual(got, []string{"AuthentikClient.get", "AuthentikClient.write"}) {
		t.Fatalf("Authentik requests are sent from %v", got)
	}
	if got := callsIn(t, "syncthing.go", selectorCall("JSON")); !reflect.DeepEqual(got, []string{"SyncthingClient.request"}) {
		t.Fatalf("Syncthing requests are sent from %v", got)
	}
	if got := callsIn(t, "syncthing.go", selectorCall("request")); !reflect.DeepEqual(got, []string{"SyncthingClient.get", "SyncthingClient.write"}) {
		t.Fatalf("Syncthing requests are built by %v", got)
	}
	for _, file := range []string{"client.go", "syncthing.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		noError(t, err)
		ast.Inspect(parsed, func(node ast.Node) bool {
			function, ok := node.(*ast.FuncDecl)
			if !ok || function.Body == nil || (function.Name.Name != "get") {
				return true
			}
			var methods []string
			ast.Inspect(function.Body, func(inner ast.Node) bool {
				if selector, ok := inner.(*ast.SelectorExpr); ok && strings.HasPrefix(selector.Sel.Name, "Method") {
					methods = append(methods, selector.Sel.Name)
				}
				return true
			})
			if !reflect.DeepEqual(methods, []string{"MethodGet"}) {
				t.Errorf("%s: get uses %v", file, methods)
			}
			return true
		})
	}
	// Whatever calls send, sendSecret or write either receives the target of
	// an approval or takes one itself.
	for _, file := range []string{"client.go", "syncthing.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		noError(t, err)
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil || function.Recv == nil || !strings.Contains(fmt.Sprint(function.Recv.List[0].Type), "Client") {
				continue
			}
			var writes, takes, receivesTarget bool
			for _, param := range function.Type.Params.List {
				if selector, ok := param.Type.(*ast.SelectorExpr); ok && selector.Sel.Name == "Target" {
					receivesTarget = true
				}
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				if selectorCall("send")(call) || selectorCall("write")(call) || selectorCall("sendSecret")(call) {
					writes = true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "take" {
					takes = true
				}
				return true
			})
			if writes && !takes && !receivesTarget {
				t.Errorf("%s writes without an approval", function.Name.Name)
			}
		}
	}
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestReadingsStartOnlyWhereTheStateWasJustRead(t *testing.T) {
	entries, err := os.ReadDir(".")
	noError(t, err)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), "_test.go") || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		minted := callsIn(t, entry.Name(), func(call *ast.CallExpr) bool {
			selector, ok := call.Fun.(*ast.SelectorExpr)
			return ok && selector.Sel.Name == "NewRead"
		})
		if len(minted) > 0 && entry.Name() != "guard.go" {
			t.Errorf("%s starts readings in %v", entry.Name(), minted)
		}
	}
}

func TestEverySyncthingRequestFollowsItsOwnRead(t *testing.T) {
	f := newST(t)
	f.api.restart = true
	f.api.folders["nas-old-backup"] = ObservedFolder{ID: "nas-old-backup", Path: "/old"}
	f.api.devices[devID(deviceBob)] = ObservedDevice{DeviceID: devID(deviceBob), Name: "Old"}
	f.writeState(ownedBy("", []string{"nas-old-backup"}, []string{deviceBob}))
	_, err := f.apply(desiredOf([]SyncthingFolder{testFolder("alice", deviceAlice), testFolder("carol", deviceAlice)},
		[]SyncthingDevice{testDevice(deviceAlice, "A")}))
	noError(t, err)
	reads := map[string]string{"DELETE folder": "GET folders", "PUT folder": "GET folders", "DELETE device": "GET devices", "PUT device": "GET devices"}
	requests := 0
	for i, call := range f.api.calls {
		for prefix, read := range reads {
			if strings.HasPrefix(call, prefix) {
				requests++
				if i == 0 || f.api.calls[i-1] != read {
					t.Errorf("%q does not follow %q: %v", call, read, f.api.calls)
				}
			}
		}
	}
	if requests != 5 {
		t.Fatalf("requests = %d in %v", requests, f.api.calls)
	}
}

func TestEveryAccountRequestFollowsItsOwnRead(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 7, "bob", true, "nas_users")
	plan := mustPlan(t, accountJSON(`password="one-secret"`)+","+accountJSON(`username="bob"`, `name="Bob"`, `email="bob@example.test"`, `password="two-secret"`))
	_, err := ApplyAccountPlan(f, cfg, plan, false)
	noError(t, err)
	fresh, requests := false, 0
	for _, call := range f.calls {
		switch {
		case call == "Users" || call == "Groups":
			fresh = true
		case strings.HasPrefix(call, "CreateUserBody"), strings.HasPrefix(call, "PasswordValue"):
		case strings.HasPrefix(call, "CreateUser "), strings.HasPrefix(call, "UpdateUser "), strings.HasPrefix(call, "SetPassword "):
			requests++
			if !fresh {
				t.Errorf("%q has no reading of its own: %v", call, f.calls)
			}
			fresh = false
		}
	}
	if requests != 4 {
		t.Fatalf("requests = %d in %v", requests, f.calls)
	}
}
