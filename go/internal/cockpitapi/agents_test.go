package cockpitapi

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func TestAgentsSettingsAndAnswers(t *testing.T) {
	host := &fakeHost{}
	app := New(Config{Agents: filepath.Join(t.TempDir(), "agents.json"), AgentsWaiting: t.TempDir(), PublicHost: "nas.example"})
	app.Runner = host.run
	host.on([]string{"nas-mcp"}, nascommon.CommandResult{}, &exec.Error{Name: "nas-mcp", Err: exec.ErrNotFound})
	if view, err := app.Agents(); err != nil || view.Enabled {
		t.Fatalf("%+v %v", view, err)
	}
	host.on([]string{"nas-mcp"}, nascommon.CommandResult{Stdout: `[{"name":"status_overview"}]`}, nil)
	view, err := app.Agents()
	if err != nil || !view.Enabled || view.Host != "nas.example" || len(view.Settings.Agents) != 0 {
		t.Fatalf("%+v %v", view, err)
	}

	const settings = `{"schemaVersion":1,"agents":{}}`
	host.on([]string{"systemctl"}, nascommon.CommandResult{ReturnCode: 1, Stderr: "no"}, nil)
	if _, err := app.SetAgents(view.Revision, settings); !errors.As(err, new(*UncertainError)) {
		t.Fatalf("%v", err)
	}
	if _, err := app.SetAgents(view.Revision, settings); !errors.Is(err, agents.ErrStale) {
		t.Fatalf("%v", err)
	}
	host.on([]string{"systemctl"}, nascommon.CommandResult{}, nil)
	if view, err = app.Agents(); err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetAgents(view.Revision, settings); err != nil {
		t.Fatal(err)
	}

	call, err := agents.NewCall("helper", "ada", "storage_scrub", "tank", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := agents.Ask(app.Cfg.AgentsWaiting, call, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if name := app.AgentCall(id); name != "helper storage_scrub tank" {
		t.Error(name)
	}
	if _, err := app.AnswerAgent(id, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{id, "../" + id, strings.Repeat("0", 32)} {
		if _, err := app.AnswerAgent(id, true); err == nil {
			t.Errorf("%s got an answer", id)
		}
	}

	// A damaged file stays replaceable.
	if err := os.WriteFile(app.Cfg.Agents, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if view, err = app.Agents(); err != nil || view.Error == "" || len(view.Waiting) != 1 {
		t.Fatalf("%+v %v", view, err)
	}
	if _, err := app.SetAgents(view.Revision, settings); err != nil {
		t.Fatal(err)
	}
}
