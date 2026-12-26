package identity

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminEventsLeaveOutTheNASItself(t *testing.T) {
	event := `{"created":"2026-12-26T10:00:00.5Z","action":"model_updated","user":{"username":"%s"},"context":%s}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.URL.Path != "/identity/api/v3/events/events/" || len(query["actions"]) != len(adminActions) || query.Get("ordering") != "-created" {
			t.Errorf("request %s", r.URL)
		}
		if query.Get("page") == "2" {
			fmt.Fprintf(w, `{"results":[`+event+`],"pagination":{"next":0}}`, "ada", `{"username":"bob"}`)
			return
		}
		fmt.Fprintf(w, `{"results":[`+event+`,`+event+`,`+event+`],"pagination":{"next":2}}`,
			"nas-automation", "{}", "", "{}", "ada", `{"model":{"model_name":"group","name":"nas_admin"}}`)
	}))
	defer server.Close()
	events, err := NewAuthentikClient(endpoint(server.URL+"/identity"), apiToken(testToken)).AdminEvents()
	noError(t, err)
	if len(events) != 2 || events[0].Target != "group nas_admin" || events[1].Target != "bob" || events[0].User != "ada" {
		t.Fatalf("%+v", events)
	}
}
