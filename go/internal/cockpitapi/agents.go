package cockpitapi

import (
	"encoding/json"
	"errors"
	"os/exec"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// AgentsView is what the page Agents shows.
type AgentsView struct {
	// Enabled says that this NAS has the MCP server.
	Enabled  bool          `json:"enabled"`
	Settings agents.Policy `json:"settings"`
	Revision string        `json:"revision"`
	// Error says why the stored settings are not usable. No agent works then.
	Error   string           `json:"error,omitempty"`
	Tools   json.RawMessage  `json:"tools"`
	Waiting []agents.Waiting `json:"waiting"`
	// Host is the name of the NAS in the address of an agent.
	Host string `json:"host"`
}

// Agents returns the settings of the agents and the calls that wait.
func (a *App) Agents() (AgentsView, error) {
	view := AgentsView{Settings: agents.Policy{SchemaVersion: 1, Agents: map[string]agents.Agent{}}, Tools: json.RawMessage("[]"),
		Waiting: []agents.Waiting{}, Host: a.Cfg.PublicHost}
	tools, err := a.runChecked([]string{"nas-mcp", "--tools"}, nascommon.RunOptions{Timeout: seconds(30)})
	if errors.Is(err, exec.ErrNotFound) {
		return view, nil
	}
	if err != nil {
		return AgentsView{}, err
	}
	if !json.Valid([]byte(tools.Stdout)) {
		return AgentsView{}, errors.New("nas-mcp gave no list of its tools")
	}
	view.Enabled, view.Tools = true, json.RawMessage(tools.Stdout)
	if view.Waiting, err = agents.List(a.Cfg.AgentsWaiting, time.Now()); err != nil {
		return AgentsView{}, err
	}
	settings, revision, err := agents.Read(a.Cfg.Agents)
	view.Revision = revision
	if err != nil && revision == "" {
		return AgentsView{}, err
	}
	if err != nil {
		view.Error = err.Error()
		return view, nil
	}
	view.Settings = settings
	return view, nil
}

// SetAgents replaces the settings that revision names, and gives each agent its
// client in Authentik. A new limit counts at once, also without Authentik.
func (a *App) SetAgents(revision, settings string) (map[string]any, error) {
	stored, err := agents.Write(a.Cfg.Agents, revision, []byte(settings))
	if err != nil {
		return nil, err
	}
	const unit = "nas-managed-services-authentik-reconcile.service"
	if _, err := a.runChecked([]string{"systemctl", "start", "--no-block", unit}, nascommon.RunOptions{Timeout: seconds(60)}); err != nil {
		return nil, &UncertainError{"The settings are stored, but Authentik did not get them: " + err.Error()}
	}
	return map[string]any{"ok": true, "revision": stored}, nil
}

// AnswerAgent approves or denies a call that waits.
func (a *App) AnswerAgent(id string, approve bool) (map[string]any, error) {
	if !inputrule.Exact(id, inputrule.LowerHex, 32) {
		return nil, errors.New("Invalid identifier of a call")
	}
	if _, err := agents.Decide(a.Cfg.AgentsWaiting, id, approve, time.Now()); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

// AgentCall names a call that waits for the audit log.
func (a *App) AgentCall(id string) string {
	calls, _ := agents.List(a.Cfg.AgentsWaiting, time.Now())
	for _, call := range calls {
		if call.ID == id {
			return call.Agent + " " + call.Tool + " " + call.Target
		}
	}
	return id
}
