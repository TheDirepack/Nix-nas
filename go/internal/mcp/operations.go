package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/identity"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	commandTime = 2 * time.Minute
	logLines    = "200"
	maxLog      = 256 << 10
)

// plain turns a result into JSON values without secrets.
func plain(value any) (object, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result object
	if err := json.Unmarshal(raw, &result); err != nil || result == nil {
		return nil, errors.New("the operation gave no readable result")
	}
	return redact(result).(object), nil
}

// parts returns some fields of the overview of the Cockpit page.
func (s *Server) parts(names ...string) (object, error) {
	overview, err := s.App.Overview()
	if err != nil {
		return nil, err
	}
	all, err := plain(overview)
	if err != nil {
		return nil, err
	}
	result := object{}
	for _, name := range names {
		result[name] = all[name]
	}
	return result, nil
}

func overview(s *Server, _ agents.Agent, _ arguments) (object, error) {
	return s.parts("host", "protectedReady", "health", "operations", "storage")
}

func backups(s *Server, _ agents.Agent, _ arguments) (object, error) { return s.parts("backup") }

func updates(s *Server, _ agents.Agent, _ arguments) (object, error) { return s.parts("update") }

func changes(s *Server, _ agents.Agent, _ arguments) (object, error) {
	view, err := s.App.Audit()
	if err != nil {
		return nil, err
	}
	return plain(view)
}

// services returns the status of the targets of the agent.
func (s *Server) services(agent agents.Agent) ([]any, error) {
	status, err := plain(s.App.ManagedServices())
	if err != nil {
		return nil, err
	}
	if status["ok"] != true {
		return nil, fmt.Errorf("the applications have no status: %v", status["error"])
	}
	all, _ := status["services"].([]any)
	return slices.DeleteFunc(all, func(service any) bool {
		row, _ := service.(object)
		id, _ := row["id"].(string)
		return id == "" || !agent.MayTouch(id)
	}), nil
}

func listApplications(s *Server, agent agents.Agent, _ arguments) (object, error) {
	services, err := s.services(agent)
	return object{"applications": services}, err
}

// file returns the file of an application. Each service in it must be a target.
func (s *Server) file(agent agents.Agent, id string) (object, string, error) {
	raw, err := s.App.Services(cockpitapi.ServicesDocument())
	if err != nil {
		return nil, "", err
	}
	var state struct {
		Revision string `json:"revision"`
		Split    bool   `json:"split"`
		Files    []struct {
			Application string `json:"application"`
			Document    object `json:"document"`
			Error       string `json:"error"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, "", errors.New("the application files are not readable")
	}
	if !state.Split {
		return nil, "", errors.New("this NAS keeps all applications in one file; an administrator has to split it in Cockpit first")
	}
	for _, file := range state.Files {
		if file.Application != id {
			continue
		}
		if file.Error != "" {
			return nil, "", fmt.Errorf("the file of %s is damaged; an administrator has to repair it", id)
		}
		if !touches(agent, file.Document) {
			return nil, "", fmt.Errorf("the file of %s also holds an application that is no target of this agent", id)
		}
		return file.Document, state.Revision, nil
	}
	return nil, state.Revision, nil
}

func readDocument(s *Server, agent agents.Agent, a arguments) (object, error) {
	content, revision, err := s.file(agent, a.text(fieldApplication))
	if err != nil {
		return nil, err
	}
	result := object{"revision": revision, "exists": content != nil}
	if content != nil {
		result["document"] = redactDocument(content)
	}
	return result, nil
}

func owned(s *Server, agent agents.Agent, a arguments) ([]string, error) {
	_, _, err := s.file(agent, a.text(fieldApplication))
	return nil, err
}

func (a arguments) content() (string, error) {
	raw, err := json.Marshal(a[fieldDocument])
	return string(raw), err
}

// change runs an operation of the applications. Its result leaves out the state
// of every other application.
func (s *Server) change(request cockpitapi.ServicesRequest, err error) (object, error) {
	if err != nil {
		return nil, err
	}
	raw, err := s.App.Services(request)
	if err != nil {
		return nil, err
	}
	result, err := plain(raw)
	delete(result, "status")
	return result, err
}

func review(s *Server, agent agents.Agent, a arguments) (object, error) {
	if _, err := owned(s, agent, a); err != nil {
		return nil, err
	}
	content, err := a.content()
	if err != nil {
		return nil, err
	}
	return s.change(cockpitapi.ServicesReview(a.text(fieldRevision), a.text(fieldApplication), content, true))
}

// reviewed returns the access that a new version of a file adds.
func reviewed(s *Server, agent agents.Agent, a arguments) ([]string, error) {
	result, err := review(s, agent, a)
	if err != nil {
		return nil, err
	}
	facts := []string{}
	added, _ := result["review"].([]any)
	for _, fact := range added {
		row, _ := fact.(object)
		facts = append(facts, fmt.Sprintf("%v: %v", row["service"], row["text"]))
	}
	return facts, nil
}

func apply(s *Server, _ agents.Agent, a arguments) (object, error) {
	content, err := a.content()
	if err != nil {
		return nil, err
	}
	return s.change(cockpitapi.ServicesReplace(a.text(fieldRevision), a.text(fieldApplication), content, true))
}

func remove(s *Server, _ agents.Agent, a arguments) (object, error) {
	return s.change(cockpitapi.ServicesRemove(a.text(fieldRevision), a.text(fieldApplication)))
}

func setMode(s *Server, _ agents.Agent, a arguments) (object, error) {
	return s.change(cockpitapi.ServicesMode(a.text(fieldApplication), a.text(fieldMode)))
}

func update(s *Server, _ agents.Agent, a arguments) (object, error) {
	return s.change(cockpitapi.ServicesUpdate(a.text(fieldApplication), a.text(fieldMode)))
}

// command runs a program of the appliance and returns its output.
func (s *Server) command(argv []string, options nascommon.RunOptions) (string, error) {
	options.Timeout, options.ShowErrors = commandTime, true
	result, err := s.App.Runner(argv, options)
	if err != nil {
		return "", err
	}
	if result.ReturnCode != 0 {
		return "", fmt.Errorf("%s failed: %s", argv[0], strings.TrimSpace(result.Stderr))
	}
	return result.Stdout, nil
}

// logs reads the journal of the units of one application, which its status
// names, and of the containers that belong to them.
func logs(s *Server, agent agents.Agent, a arguments) (object, error) {
	services, err := s.services(agent)
	if err != nil {
		return nil, err
	}
	argv := []string{"journalctl", "--no-pager", "--output=short-iso", "--lines=" + logLines}
	for _, service := range services {
		row := service.(object)
		if row["id"] != a.text(fieldApplication) {
			continue
		}
		units, _ := row["units"].([]any)
		for _, entry := range units {
			unit, _ := entry.(object)["unit"].(string)
			if _, err := syspath.NewUnit(unit); err != nil {
				continue
			}
			members, err := s.command([]string{"systemctl", "show", "--property=ConsistsOf", "--value", "--", unit}, nascommon.RunOptions{})
			if err != nil {
				return nil, err
			}
			for _, name := range append(strings.Fields(members), unit) {
				member, err := syspath.NewUnit(name)
				if err != nil {
					return nil, fmt.Errorf("systemd returned an invalid member for %s: %w", unit, err)
				}
				argv = append(argv, "--unit="+member.String())
			}
		}
	}
	if len(argv) == 4 {
		return nil, errors.New("this application does not run on the NAS")
	}
	text, err := s.command(argv, nascommon.RunOptions{MaxOutputBytes: maxLog})
	return object{"log": text}, err
}

func (s *Server) identity(input string, words ...string) (object, error) {
	text, err := s.command(append([]string{"nas-identity-sync"}, words...), nascommon.RunOptions{HasInput: input != "", Input: input})
	if err != nil {
		return nil, err
	}
	return plain(json.RawMessage(text))
}

func listAccounts(s *Server, agent agents.Agent, _ arguments) (object, error) {
	report, err := s.identity("", "capabilities")
	if err != nil {
		return nil, err
	}
	all, _ := report["users"].([]any)
	return object{"accounts": slices.DeleteFunc(all, func(user any) bool {
		row, _ := user.(object)
		id, _ := row["id"].(string)
		return id == "" || !agent.MayManage(id)
	})}, nil
}

func accountChange(action string) func(*Server, agents.Agent, arguments) (object, error) {
	return func(s *Server, _ agents.Agent, a arguments) (object, error) {
		input, err := json.Marshal(identity.AgentChange{
			Action: action, User: a.text(fieldUser), Name: a.text(fieldName), Email: a.text(fieldEmail),
			Application: a.text(fieldApplication), Capability: a.text(fieldCapability),
		})
		if err != nil {
			return nil, err
		}
		return s.identity(string(input), "agent-change")
	}
}

func job(name string) func(*Server, agents.Agent, arguments) (object, error) {
	return func(s *Server, _ agents.Agent, _ arguments) (object, error) {
		action, err := cockpitapi.NewActionName(name)
		if err != nil {
			return nil, err
		}
		_, err = s.App.RunAction(action)
		return object{"started": name}, err
	}
}

func systemUpdate(verb string) func(*Server, agents.Agent, arguments) (object, error) {
	return func(s *Server, _ agents.Agent, _ arguments) (object, error) {
		operation, err := cockpitapi.NewUpdateOperation(verb)
		if err != nil {
			return nil, err
		}
		_, err = s.App.UpdateControl(operation)
		return object{"started": verb}, err
	}
}
