package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

var revisionText = strings.Repeat("a", 64)

const files = `{"revision":"REV","split":true,"files":[` +
	`{"application":"photos","document":{"services":{"photos":{"runtime":{"environment":{"DB_PASSWORD":"hunter2","PORT":"1"}},"credentials":[{"credential":"photos-db"}]}}}},` +
	`{"application":"shared","document":{"services":{"photos-2":{},"mail":{}}}},` +
	`{"application":"editable","document":{"credentials":{"db":{"path":"/run/nas-secrets/db","required":false}},"services":{"editable":{"name":"Before","credentials":[{"credential":"db"}]}}}}]}`

const status = `{"ok":true,"services":[{"id":"photos","units":[{"unit":"nas-v2-photos.target","role":"owner"}]},{"id":"mail","units":[]}]}`

// nas is a server with the operations of the appliance replaced.
type nas struct {
	t      *testing.T
	server *Server
	now    time.Time
	claims string
	status int
	mu     sync.Mutex // The overview runs its commands at the same time.
	ran    []string
	inputs []string
	audit  string
}

func start(t *testing.T, change func(*agents.Agent)) *nas {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	root := t.TempDir()
	n := &nas{t: t, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local), status: 200, audit: filepath.Join(root, "audit"),
		claims: `{"nas_agent":"helper","preferred_username":"ada","nas_administrator":true}`}
	if err := os.Mkdir(n.audit, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_AUDIT_ROOT", n.audit)
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	app := cockpitapi.New(cockpitapi.ConfigFromLookup(func(string) (string, bool) { return "", false }))
	app.Syslog = func(syslog.Priority, string) error { return nil }
	app.OperationFree = func(string) error { return nil }
	app.Runner = n.run
	n.server = &Server{Origin: "https://nas.example", AuthentikPath: "/identity", App: app, Now: func() time.Time { return n.now },
		Settings: filepath.Join(root, "agents.json"), Waiting: filepath.Join(root, "waiting"),
		Claims: func(_ context.Context, token string, into any) int {
			if token != "good" {
				return http.StatusUnauthorized
			}
			if err := json.Unmarshal([]byte(n.claims), into); err != nil {
				t.Error(err)
			}
			return n.status
		}}
	n.set(change)
	return n
}

// set stores the settings of an agent that has every tool, with a change.
func (n *nas) set(change func(*agents.Agent)) {
	n.t.Helper()
	agent := agents.Agent{Title: "Helper", Enabled: true, Redirects: []string{"http://localhost/callback"}, Mode: "apply",
		Applications: []string{"photos"}, Users: []string{"bob"}, Approval: []string{}, ChangesPerHour: 100, CallsPerMinute: 100, TokenMinutes: 15}
	for _, tool := range catalogue {
		agent.Tools = append(agent.Tools, tool.name)
	}
	if change != nil {
		change(&agent)
	}
	raw, err := json.Marshal(agents.Policy{SchemaVersion: 1, Agents: map[string]agents.Agent{"helper": agent}})
	if err != nil {
		n.t.Fatal(err)
	}
	_, revision, err := agents.Read(n.server.Settings)
	if err == nil {
		_, err = agents.Write(n.server.Settings, revision, raw)
	}
	if err != nil {
		n.t.Fatal(err)
	}
}

func (n *nas) run(argv []string, options nascommon.RunOptions) (nascommon.CommandResult, error) {
	command := strings.Join(argv, " ")
	n.mu.Lock()
	n.ran, n.inputs = append(n.ran, command), append(n.inputs, options.Input)
	n.mu.Unlock()
	answer := `{"ok":true}`
	switch {
	case command == "nas-managed-services-control document":
		answer = strings.ReplaceAll(files, "REV", revisionText)
	case command == "nas-managed-services-control status":
		answer = status
	case strings.HasPrefix(command, "nas-managed-services-control review-json-document"):
		answer = `{"ok":true,"review":[{"service":"photos","kind":"public","text":"opens to everyone"}]}`
	case strings.HasPrefix(command, "nas-managed-services-control"):
		answer = `{"ok":true,"status":{"services":["mail"]}}`
	case strings.HasPrefix(command, "systemctl show"):
		answer = "nas-v2-photos-db.service\n"
	case strings.HasPrefix(command, "journalctl"):
		answer = "a line\n"
	case command == "nas-identity-sync capabilities":
		answer = `{"users":[{"id":"ada"},{"id":"bob","token":"x"}]}`
	case command == "nas-identity-sync agent-change" && strings.Contains(options.Input, `"cockpit"`):
		return nascommon.CommandResult{ReturnCode: 1, Stderr: "An agent may not give this access"}, nil
	}
	return nascommon.CommandResult{Stdout: answer}, nil
}

func (n *nas) post(body string, change func(http.Header)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/mcp/helper", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer good")
	if change != nil {
		change(r.Header)
	}
	w := httptest.NewRecorder()
	n.server.ServeHTTP(w, r)
	return w
}

// call uses a tool as a client of the present revision does.
func (n *nas) call(tool, arguments string) (text string, failed bool) {
	n.t.Helper()
	w := n.post(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s,"_meta":{`+
		`"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, tool, arguments),
		func(h http.Header) {
			h.Set("MCP-Protocol-Version", revision)
			h.Set("Mcp-Method", "tools/call")
			h.Set("Mcp-Name", tool)
		})
	var answer struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &answer) != nil || len(answer.Result.Content) != 1 {
		n.t.Fatalf("%d %s", w.Code, w.Body)
	}
	return answer.Result.Content[0].Text, answer.Result.IsError
}

func (n *nas) refused(tool, arguments, reason string) {
	n.t.Helper()
	before := len(n.ran)
	if text, failed := n.call(tool, arguments); !failed || !strings.Contains(text, reason) {
		n.t.Errorf("%s %s: %v %s", tool, arguments, failed, text)
	}
	if len(n.ran) != before {
		n.t.Errorf("%s %s ran %q", tool, arguments, n.ran[before:])
	}
}

func (n *nas) works(tool, arguments string) string {
	n.t.Helper()
	text, failed := n.call(tool, arguments)
	if failed {
		n.t.Errorf("%s %s: %s", tool, arguments, text)
	}
	return text
}

func (n *nas) events() []audit.Event {
	n.t.Helper()
	history, err := audit.Read(100)
	if err != nil {
		n.t.Fatal(err)
	}
	return history.Events
}

func TestOnlyATokenOfThisAgentFromAnAdministratorIsGood(t *testing.T) {
	n := start(t, nil)
	const list = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if w := n.post(list, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, header := range []string{"", "Bearer bad", "Basic good", "Bearer"} {
		w := n.post(list, func(h http.Header) { h.Set("Authorization", header) })
		if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `resource_metadata="https://nas.example/.well-known/oauth-protected-resource/mcp/helper"`) {
			t.Errorf("%q: %d %v", header, w.Code, w.Header())
		}
	}
	if w := n.post(list, func(h http.Header) { h.Add("Authorization", "Bearer other") }); w.Code != 401 {
		t.Errorf("duplicate authorization: %d", w.Code)
	}
	for claims, want := range map[string]int{
		`{"nas_agent":"other","preferred_username":"ada","nas_administrator":true}`:   401,
		`{"nas_agent":"helper","preferred_username":"ada","nas_administrator":false}`: 401,
		`{"nas_agent":"helper","nas_administrator":true}`:                             401,
		`{"preferred_username":"ada","groups":["nas_admin"]}`:                         401,
	} {
		n.claims = claims
		if w := n.post(list, nil); w.Code != want {
			t.Errorf("%s: %d", claims, w.Code)
		}
	}
	n.status = 0
	if w := n.post(list, nil); w.Code != 503 {
		t.Errorf("without Authentik: %d", w.Code)
	}
	if w := n.post(list, func(h http.Header) { h.Set("Origin", "https://evil.example") }); w.Code != 403 {
		t.Errorf("another page: %d", w.Code)
	}
}

func TestARevokedAgentIsGoneAtOnce(t *testing.T) {
	n := start(t, nil)
	n.works("backups_verify", `{}`)
	n.set(func(agent *agents.Agent) { agent.Enabled = false })
	if w := n.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); w.Code != 404 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if err := os.WriteFile(n.server.Settings, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := n.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); w.Code != 503 {
		t.Fatalf("damaged settings: %d", w.Code)
	}
}

func TestMetadataNamesTheAuthorizationServer(t *testing.T) {
	n := start(t, nil)
	get := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		n.server.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	w := get("GET", Metadata+"helper")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"authorization_servers":["https://nas.example/identity/application/o/nas-mcp-helper/"]`) ||
		!strings.Contains(w.Body.String(), `"resource":"https://nas.example/mcp/helper"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for path, want := range map[string]int{Metadata + "other": 404, "/mcp/": 404, "/mcp/helper/x": 404, "/elsewhere": 404, "/mcp/helper": 405} {
		if w := get("GET", path); w.Code != want {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := get("POST", Metadata+"helper"); w.Code != 405 {
		t.Errorf("a post: %d", w.Code)
	}
}

func TestProtocol(t *testing.T) {
	n := start(t, nil)
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	headers := func(version, method, name string) func(http.Header) {
		return func(h http.Header) {
			h.Set("MCP-Protocol-Version", version)
			h.Set("Mcp-Method", method)
			h.Set("Mcp-Name", name)
		}
	}
	for _, c := range []struct {
		name, body string
		header     func(http.Header)
		status     int
		want       string
	}{
		{"discover", `{"jsonrpc":"2.0","id":"a","method":"server/discover","params":{` + meta + `}}`, headers(revision, "server/discover", ""), 200, `"supportedVersions":["2026-07-28"`},
		{"encoded header", `{"jsonrpc":"2.0","id":"a","method":"ping","params":{` + meta + `}}`, headers(revision, "=?base64?cGluZw==?=", ""), 200, `"result":{}`},
		{"other method in the header", `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{` + meta + `}}`, headers(revision, "ping", ""), 400, `-32020`},
		{"other tool in the header", `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"x",` + meta + `}}`, headers(revision, "tools/call", "y"), 400, `-32020`},
		{"no header", `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{` + meta + `}}`, nil, 400, `-32020`},
		{"no meta", `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`, headers(revision, "tools/list", ""), 400, `-32602`},
		{"malformed version", `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":12}}}`, nil, 400, `-32602`},
		{"null version", `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":null}}}`, nil, 400, `-32602`},
		{"unknown version", `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`, headers("2030-01-01", "tools/list", ""), 400, `"requested":"2030-01-01"`},
		{"older handshake", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, nil, 200, `"protocolVersion":"2025-06-18"`},
		{"unknown handshake", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-01-01"}}`, nil, 200, `"protocolVersion":"2025-11-25"`},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil, 202, ``},
		{"unknown method", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, nil, 404, `-32601`},
		{"unknown tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}`, nil, 200, `-32602`},
		{"no JSON", `{`, nil, 400, `-32700`},
		{"batch", `[]`, nil, 400, `-32600`},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, nil, 400, `-32600`},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, nil, 400, `-32600`},
		{"too large", strings.Repeat(" ", maxBody+1), nil, 413, ``},
	} {
		if w := n.post(c.body, c.header); w.Code != c.status || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
}

func TestTheModeLimitsEveryTool(t *testing.T) {
	const valid = `{"application":"photos","revision":"REV","document":{"services":{"photos":{}}},"mode":"off","user":"bob","capability":"access"}`
	for mode, most := range map[string]int{"read": 0, "preview": 1} {
		n := start(t, func(agent *agents.Agent) { agent.Mode = mode })
		for _, tool := range Catalogue() {
			rank := slices.Index([]string{"reads", "previews", "changes"}, tool.Effect)
			if rank < 0 {
				t.Fatalf("%+v", tool)
			}
			if rank <= most {
				continue
			}
			all, chosen := map[string]any{}, map[string]any{}
			if err := json.Unmarshal([]byte(strings.Replace(valid, "REV", revisionText, 1)), &all); err != nil {
				t.Fatal(err)
			}
			for _, entry := range catalogue {
				if entry.name == tool.Name {
					for _, field := range entry.fields {
						if value, ok := all[field.name]; ok {
							chosen[field.name] = value
						}
						if field.choices != nil {
							chosen[field.name] = field.choices[0]
						}
					}
				}
			}
			raw, _ := json.Marshal(chosen)
			n.refused(tool.Name, string(raw), "its mode does not allow")
		}
		if w := n.post(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil); strings.Contains(w.Body.String(), `"readOnlyHint":false`) {
			t.Errorf("%s: it was offered a change: %s", mode, w.Body)
		}
	}
}

func TestTargetsAndGrantedTools(t *testing.T) {
	n := start(t, func(agent *agents.Agent) {
		agent.Tools = slices.DeleteFunc(agent.Tools, func(name string) bool { return name == "storage_scrub" })
	})
	n.refused("storage_scrub", `{}`, "does not have this tool")
	n.refused("applications_mode", `{"application":"mail","mode":"off"}`, "none of its targets")
	n.refused("accounts_disable", `{"user":"ada"}`, "none of its targets")
	n.refused("access_grant", `{"user":"bob","application":"mail","capability":"access"}`, "none of its targets")
	n.refused("applications_review", `{"application":"photos","revision":"`+revisionText+`","document":{"services":{"photos":{},"mail":{}}}}`, "none of its targets")
	n.refused("applications_mode", `{"application":"photos","mode":"always; reboot"}`, "not valid")
	n.refused("applications_mode", `{"application":"photos"}`, "missing")
	n.refused("applications_mode", `{"application":"photos","mode":"off","force":true}`, "no argument")
	n.refused("applications_mode", `[]`, "one object")
	n.refused("accounts_disable", `{"user":"akadmin"}`, "not valid")
	n.refused("applications_remove", `{"application":"photos","revision":"x"}`, "not valid")
	n.refused("accounts_create", `{"user":"bob","name":"a\nb"}`, "not valid")
	n.refused("applications_apply", `{"application":"photos","revision":"`+revisionText+`","document":"x"}`, "must be an object")
	n.refused("applications_apply", `{"application":"photos","revision":"`+revisionText+`","document":{"services":{"photos":{"a":[{"b":"[redacted]"}]}}}}`, "withheld")

	if text := n.works("applications_list", `{}`); strings.Contains(text, "mail") || !strings.Contains(text, "photos") {
		t.Error(text)
	}
	if text := n.works("accounts_list", `{}`); strings.Contains(text, "ada") || !strings.Contains(text, `"token":"[redacted]"`) {
		t.Error(text)
	}
	n.works("applications_mode", `{"application":"photos","mode":"off"}`)
	if last := n.ran[len(n.ran)-1]; last != "nas-managed-services-control set photos off" {
		t.Error(last)
	}
}

func TestADocumentHidesSecretsAndOtherApplications(t *testing.T) {
	n := start(t, func(agent *agents.Agent) { agent.Applications = []string{"photos", "shared", "new"} })
	text := n.works("applications_document", `{"application":"photos"}`)
	if strings.Contains(text, "hunter2") || !strings.Contains(text, `"credential":"photos-db"`) || !strings.Contains(text, `"PORT":"1"`) {
		t.Error(text)
	}
	if text, failed := n.call("applications_document", `{"application":"shared"}`); !failed || strings.Contains(text, "mail") {
		t.Error(text)
	}
	if text, failed := n.call("applications_remove", `{"application":"shared","revision":"`+revisionText+`"}`); !failed || !strings.Contains(text, "no target") {
		t.Error(text)
	}
	if text := n.works("applications_document", `{"application":"new"}`); !strings.Contains(text, `"exists":false`) {
		t.Error(text)
	}
	if text := n.works("applications_logs", `{"application":"photos"}`); !strings.Contains(text, "a line") {
		t.Error(text)
	}
	if last := n.ran[len(n.ran)-1]; !strings.HasSuffix(last, "--unit=nas-v2-photos-db.service --unit=nas-v2-photos.target") {
		t.Error(last)
	}
}

func TestAnApprovedCallRunsOnce(t *testing.T) {
	n := start(t, nil)
	const arguments = `{"application":"photos","revision":"REV","document":{"services":{"photos":{"n":1}}}}`
	content := strings.Replace(arguments, "REV", revisionText, 1)
	applied := func() (count int) {
		for _, command := range n.ran {
			if strings.HasPrefix(command, "nas-managed-services-control replace-json-document") {
				count++
			}
		}
		return count
	}
	for range 2 {
		if text, failed := n.call("applications_apply", content); !failed || !strings.Contains(text, "waits for an administrator") || !strings.Contains(text, "opens to everyone") {
			t.Fatal(text)
		}
	}
	waiting, err := agents.List(n.server.Waiting, n.now)
	if err != nil || len(waiting) != 1 || waiting[0].Person != "ada" || applied() != 0 {
		t.Fatalf("%+v %v %d", waiting, err, applied())
	}
	if _, err := agents.Decide(n.server.Waiting, waiting[0].ID, true, n.now); err != nil {
		t.Fatal(err)
	}
	if text, failed := n.call("applications_apply", strings.Replace(content, `"n":1`, `"n":2`, 1)); !failed || applied() != 0 {
		t.Fatalf("the approval ran another file: %s", text)
	}
	if text := n.works("applications_apply", content); strings.Contains(text, "mail") || applied() != 1 {
		t.Fatalf("%s %d", text, applied())
	}
	if _, failed := n.call("applications_apply", content); !failed || applied() != 1 {
		t.Fatal("the approval worked twice")
	}
	outcomes := map[audit.Outcome]int{}
	for _, event := range n.events() {
		outcomes[event.Outcome]++
		if event.Via != "agent helper" || !slices.Equal(event.Users, []string{"ada"}) || event.Target != "photos" {
			t.Errorf("%+v", event)
		}
	}
	if outcomes[audit.Waiting] != 3 || outcomes[audit.Done] != 1 {
		t.Errorf("%v", outcomes)
	}
}

func TestSettingsCanAskForApproval(t *testing.T) {
	n := start(t, func(agent *agents.Agent) { agent.Approval = []string{"storage_snapshot"} })
	n.refused("storage_snapshot", `{}`, "waits for an administrator")
	n.works("storage_scrub", `{}`)
	waiting, err := agents.List(n.server.Waiting, n.now)
	if err != nil || len(waiting) != 1 {
		t.Fatal(waiting, err)
	}
	if _, err := agents.Decide(n.server.Waiting, waiting[0].ID, false, n.now); err != nil {
		t.Fatal(err)
	}
	n.refused("storage_snapshot", `{}`, "refused this call")
}

func TestAccountsStayBelowTheAdministrator(t *testing.T) {
	n := start(t, func(agent *agents.Agent) { agent.Applications = []string{"*"} })
	n.works("accounts_create", `{"user":"bob","name":"Bob"}`)
	n.works("access_revoke", `{"user":"bob","application":"photos","capability":"access"}`)
	if last := n.inputs[len(n.inputs)-1]; last != `{"action":"revoke","user":"bob","application":"photos","capability":"access"}` {
		t.Error(last)
	}
	// The identity command holds the ceiling, also after an approval.
	if text, failed := n.call("access_revoke", `{"user":"bob","application":"cockpit","capability":"admin"}`); !failed || !strings.Contains(text, "may not give") {
		t.Error(text)
	}
	if last := n.events()[0]; last.Outcome != audit.Failed || last.Target != "cockpit bob admin" {
		t.Errorf("%+v", last)
	}
}

func TestLimitsOfTimeAndNumber(t *testing.T) {
	n := start(t, func(agent *agents.Agent) {
		agent.ChangesPerHour, agent.CallsPerMinute, agent.From, agent.To = 1, 4, 8, 13
	})
	n.works("storage_scrub", `{}`)
	n.refused("storage_scrub", `{}`, "no changes left")
	n.works("accounts_list", `{}`)
	n.works("accounts_list", `{}`)
	n.refused("accounts_list", `{}`, "no calls left")
	n.now = n.now.Add(time.Minute)
	n.works("accounts_list", `{}`)
	n.now = n.now.Add(time.Hour)
	n.refused("accounts_list", `{}`, "may not work at this hour")
	n.now = n.now.Add(22 * time.Hour)
	n.works("storage_scrub", `{}`)
	if last := n.events()[0]; last.Outcome != audit.Started || last.Action != "storage_scrub" {
		t.Errorf("%+v", last)
	}
}

func TestStatusTools(t *testing.T) {
	n := start(t, nil)
	for tool, want := range map[string]string{
		"status_overview": `"protectedReady"`, "backups_status": `"backup"`, "updates_status": `"update"`, "status_changes": `"events"`,
	} {
		if text := n.works(tool, `{}`); !strings.Contains(text, want) {
			t.Errorf("%s: %s", tool, text)
		}
	}
	if text, failed := n.call("updates_preview", `{}`); !failed || !strings.Contains(text, "Configuration directory") {
		t.Error(text)
	}
}

func TestRedactSensitiveArrayValues(t *testing.T) {
	input := object{"tokens": []any{"password", []any{"nested"}, object{"value": "another"}}, "items": []any{"visible"}}
	data, err := json.Marshal(redact(input))
	if err != nil || string(data) != `{"items":["visible"],"tokens":["[redacted]",["[redacted]"],{"value":"[redacted]"}]}` {
		t.Fatalf("%s, %v", data, err)
	}
}

func TestRedactSensitiveObjects(t *testing.T) {
	input := object{"secret": object{"raw": "private"}, "tokens": object{"admin": "another"}, "public": object{"raw": "visible"}}
	data, err := json.Marshal(redact(input))
	if err != nil || string(data) != `{"public":{"raw":"visible"},"secret":{"raw":"[redacted]"},"tokens":{"admin":"[redacted]"}}` {
		t.Fatalf("%s, %v", data, err)
	}
}

func TestDecideOnFreshServer(t *testing.T) {
	server := Server{Waiting: t.TempDir()}
	facts := agentrule.Call{
		Mode: agentrule.ModeApply, Effect: agentrule.Changes, Granted: true, InTarget: true, InTime: true, Asks: true,
	}
	from := caller{name: "helper", agent: agents.Agent{ChangesPerHour: 1}}
	verdict, err := server.decide(from, facts, agents.Waiting{}, time.Now())
	if err != nil || verdict != agentrule.Wait {
		t.Fatalf("got verdict %v, error %v", verdict, err)
	}
}

func TestCredentialReferencesSurviveDocumentEdit(t *testing.T) {
	n := start(t, func(agent *agents.Agent) { agent.Applications = []string{"editable"} })
	var result struct {
		Revision string
		Document json.RawMessage
	}
	if err := json.Unmarshal([]byte(n.works("applications_document", `{"application":"editable"}`)), &result); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(result.Document), `"name":"Before"`, `"name":"After"`, 1)
	if !strings.Contains(edited, `"path":"/run/nas-secrets/db"`) || !strings.Contains(edited, `"required":false`) ||
		strings.Contains(edited, "[redacted]") {
		t.Fatalf("credential reference changed: %s", edited)
	}
	arguments := fmt.Sprintf(`{"application":"editable","revision":%q,"document":%s}`, result.Revision, edited)
	if text, failed := n.call("applications_apply", arguments); !failed || !strings.Contains(text, "waits for an administrator") {
		t.Fatalf("approval: %s", text)
	}
	waiting, err := agents.List(n.server.Waiting, n.now)
	if err != nil || len(waiting) != 1 {
		t.Fatalf("approval: %+v, %v", waiting, err)
	}
	if _, err := agents.Decide(n.server.Waiting, waiting[0].ID, true, n.now); err != nil {
		t.Fatal(err)
	}
	n.works("applications_apply", arguments)
	for i, command := range n.ran {
		if strings.HasPrefix(command, "nas-managed-services-control replace-json-document") &&
			strings.Contains(n.inputs[i], `"name":"After"`) && strings.Contains(n.inputs[i], `"path":"/run/nas-secrets/db"`) {
			return
		}
	}
	t.Fatal("the edited document did not reach the application controller")
}

func TestRedactKeepsBooleansAndNull(t *testing.T) {
	raw, err := json.Marshal(redact(object{"secret": object{"allow": true, "missing": nil}, "token": false}))
	if err != nil || string(raw) != `{"secret":{"allow":true,"missing":null},"token":false}` {
		t.Fatalf("%s, %v", raw, err)
	}
}
