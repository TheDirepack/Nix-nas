// Package mcp answers agents, programs that manage the NAS over the Model
// Context Protocol. Every tool runs an operation that the appliance has anyway,
// and only within the limits that an administrator set for the agent.
package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

const (
	// Endpoint is the address of an agent without its name.
	Endpoint = "/mcp/"
	// Metadata is where a client finds the authorization server of an agent.
	Metadata = "/.well-known/oauth-protected-resource" + Endpoint

	maxBody = 1 << 20
)

// Server answers the requests of every agent.
type Server struct {
	// Origin is https:// and the name of the NAS.
	Origin string
	// AuthentikPath is the path of Authentik below Origin.
	AuthentikPath string
	// Claims asks Authentik for the claims of an access token and returns the
	// status of the answer, or 0.
	Claims func(ctx context.Context, token string, into any) int
	// Settings and Waiting are the places of package agents.
	Settings, Waiting string
	App               *cockpitapi.App
	Now               func() time.Time

	settings agents.PolicyCache
	mu       sync.Mutex
	// calls and changes hold the times of the last ones, by agent.
	calls, changes map[string][]time.Time
	pendingChanges map[string]int
}

// caller is an agent that works for a person, as the token says.
type caller struct {
	name, person string
	agent        agents.Agent
}

func reply(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, r *http.Request) {
	name, isMetadata := strings.CutPrefix(r.URL.Path, Metadata)
	if !isMetadata {
		var ok bool
		if name, ok = strings.CutPrefix(r.URL.Path, Endpoint); !ok {
			http.NotFound(writer, r)
			return
		}
	}
	// Another page in the browser of the person must not reach the server.
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.Origin {
		http.Error(writer, "this origin may not use the server", http.StatusForbidden)
		return
	}
	// The settings are read for each request, so a change counts at once.
	policy, err := s.settings.Read(s.Settings)
	if err != nil {
		log.Printf("the settings are not readable: %q", err.Error())
		http.Error(writer, "the settings of the agents are not readable", http.StatusServiceUnavailable)
		return
	}
	agent, known := policy.Agents[name]
	issuer, named := authentik.AgentIssuer(s.Origin, s.AuthentikPath, name)
	if !known || !agent.Enabled || !named {
		http.NotFound(writer, r)
		return
	}
	if isMetadata {
		if r.Method != http.MethodGet {
			writer.Header().Set("Allow", http.MethodGet)
			http.Error(writer, "use GET", http.StatusMethodNotAllowed)
			return
		}
		reply(writer, http.StatusOK, object{
			"resource": s.Origin + Endpoint + name, "resource_name": agent.Title, "authorization_servers": []string{issuer},
			"scopes_supported": []string{"openid", authentik.AgentScope}, "bearer_methods_supported": []string{"header"},
		})
		return
	}
	if r.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		http.Error(writer, "use POST", http.StatusMethodNotAllowed)
		return
	}
	from, status := s.authenticate(r, name, agent)
	if status != http.StatusOK {
		if status == http.StatusUnauthorized {
			writer.Header().Set("WWW-Authenticate",
				`Bearer resource_metadata="`+s.Origin+Metadata+name+`", scope="openid `+authentik.AgentScope+`"`)
		}
		http.Error(writer, http.StatusText(status), status)
		return
	}
	s.answer(writer, r, from)
}

// authenticate finds the person behind the token. Only the client of this agent
// gives tokens with its name, so a token for anything else is refused.
func (s *Server) authenticate(r *http.Request, name string, agent agents.Agent) (caller, int) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return caller{}, http.StatusUnauthorized
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, ", \t") {
		return caller{}, http.StatusUnauthorized
	}
	var claims struct {
		Agent         string `json:"nas_agent"`
		Person        string `json:"preferred_username"`
		Administrator bool   `json:"nas_administrator"`
	}
	status := s.Claims(r.Context(), token, &claims)
	switch identityrule.AccessToken(status, claims.Agent == name && setuprule.ValidUsername(claims.Person), claims.Administrator) {
	case identityrule.CockpitAdmin:
		return caller{name: name, person: claims.Person, agent: agent}, http.StatusOK
	case identityrule.CockpitRefused:
		return caller{}, http.StatusUnauthorized
	case identityrule.CockpitUnknown:
	}
	return caller{}, http.StatusServiceUnavailable
}

func (s *Server) answer(writer http.ResponseWriter, r *http.Request, from caller) {
	body, err := io.ReadAll(http.MaxBytesReader(writer, r.Body, maxBody))
	if err != nil {
		http.Error(writer, "the request is too large or incomplete", http.StatusRequestEntityTooLarge)
		return
	}
	message, failed := parseRequest(body)
	if failed == nil {
		failed = message.admit(r.Header)
	}
	if failed == nil && message.ID == nil {
		writer.WriteHeader(http.StatusAccepted)
		return
	}
	var result object
	if failed == nil {
		// A change that has begun ends also when the agent hangs up.
		result, failed = s.dispatch(from, message)
	}
	answer := object{"jsonrpc": "2.0", "id": message.ID}
	if failed != nil {
		answer["error"] = failed
		reply(writer, failed.status, answer)
		return
	}
	answer["result"] = result
	reply(writer, http.StatusOK, answer)
}

func (s *Server) dispatch(from caller, message request) (object, *failure) {
	switch message.Method {
	case "server/discover":
		return discovery(), nil
	case "initialize":
		return handshake(message.Params.ProtocolVersion), nil
	case "ping":
		return object{}, nil
	case "tools/list":
		return object{"resultType": "complete", "tools": offered(from.agent), "ttlMs": cacheMillis, "cacheScope": "private"}, nil
	case "tools/call":
		for _, tool := range catalogue {
			if tool.name == message.Params.Name {
				return s.call(from, tool, message.Params.Arguments), nil
			}
		}
		return nil, &failure{status: http.StatusOK, Code: codeParams, Message: "unknown tool"}
	}
	return nil, &failure{status: http.StatusNotFound, Code: codeMethod, Message: "unknown method"}
}
