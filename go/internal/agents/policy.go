// Package agents keeps what the administrator set for each agent, a program
// that manages the NAS over MCP, and the calls that wait for a person.
package agents

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// Path is the one place of the settings.
const Path = "/var/lib/nas-control/agents/agents.json"

// Every matches each application, or each account, that an agent may touch.
const Every = "*"

const (
	maxAgents   = 32
	maxText     = 200
	maxList     = 256
	maxDocument = 1 << 20
)

// Agent is one program and its limits.
type Agent struct {
	Title   string `json:"title"`
	Enabled bool   `json:"enabled"`
	// Redirects are the addresses to which Authentik returns a sign-in.
	Redirects []string `json:"redirects"`
	// Mode is read, preview or apply.
	Mode  string   `json:"mode"`
	Tools []string `json:"tools"`
	// Applications and Users are the targets, or "*".
	Applications []string `json:"applications"`
	Users        []string `json:"users"`
	// Approval lists the tools whose every call waits for a person.
	Approval       []string `json:"approval"`
	ChangesPerHour int      `json:"changesPerHour"`
	CallsPerMinute int      `json:"callsPerMinute"`
	// From and To are hours of the day; equal ones are the whole day.
	From int `json:"from"`
	To   int `json:"to"`
	// TokenMinutes is how long an access token of Authentik lasts.
	TokenMinutes int `json:"tokenMinutes"`
}

// Policy holds every agent by its name.
type Policy struct {
	SchemaVersion int              `json:"schemaVersion"`
	Agents        map[string]Agent `json:"agents"`
}

var modes = map[string]agentrule.Mode{
	"read": agentrule.ModeRead, "preview": agentrule.ModePreview, "apply": agentrule.ModeApply,
}

// ModeOf returns the mode of a validated agent, and reading for any other.
func (agent Agent) ModeOf() agentrule.Mode { return modes[agent.Mode] }

func contains(list []string, name string) bool {
	return slices.Contains(list, name) || slices.Contains(list, Every)
}

// MayTouch reports whether an application is a target of the agent.
func (agent Agent) MayTouch(application string) bool {
	return contains(agent.Applications, application)
}

// MayManage reports whether an account is a target of the agent.
func (agent Agent) MayManage(user string) bool { return contains(agent.Users, user) }

// Revision names the content of the settings. Without a file it is that of no
// content.
func revision(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// Read returns the settings and their revision. Without a file no agent exists.
func Read(path string) (Policy, string, error) {
	raw, err := statefile.Read(path, false)
	if err != nil {
		return Policy{}, "", err
	}
	if raw == nil {
		return Policy{SchemaVersion: 1, Agents: map[string]Agent{}}, revision(nil), nil
	}
	policy, err := Parse(raw)
	return policy, revision(raw), err
}

// Parse reads complete settings and refuses every unknown field. It does not
// know the tools: a tool that a newer version no longer has grants nothing.
func Parse(raw []byte) (Policy, error) {
	if len(raw) > maxDocument {
		return Policy{}, errors.New("the settings of the agents are too large")
	}
	var policy Policy
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return Policy{}, fmt.Errorf("the settings of the agents are not valid: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Policy{}, errors.New("the settings of the agents have more than one value")
	}
	return policy, policy.validate()
}

func (policy Policy) validate() error {
	if policy.SchemaVersion != 1 || policy.Agents == nil {
		return errors.New("the settings of the agents have an unknown version")
	}
	if len(policy.Agents) > maxAgents {
		return fmt.Errorf("at most %d agents are possible", maxAgents)
	}
	for name, agent := range policy.Agents {
		// The longest name in Authentik is that of the client.
		if !routerule.ValidID(name) || len(name) > 40 {
			return fmt.Errorf("%q is no name for an agent: use up to 40 lowercase letters, digits and dashes, and begin with a letter", name)
		}
		if err := agent.validate(); err != nil {
			return fmt.Errorf("agent %s: %w", name, err)
		}
	}
	return nil
}

func (agent Agent) validate() error {
	if strings.TrimSpace(agent.Title) == "" || len(agent.Title) > maxText || strings.ContainsFunc(agent.Title, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("the title must have 1 to 200 characters on one line")
	}
	if _, known := modes[agent.Mode]; !known {
		return errors.New("the mode must be read, preview or apply")
	}
	for _, list := range [][]string{agent.Redirects, agent.Tools, agent.Applications, agent.Users, agent.Approval} {
		if list == nil || len(list) > maxList {
			return fmt.Errorf("each list must be present and have at most %d entries", maxList)
		}
	}
	if len(agent.Redirects) == 0 {
		return errors.New("an agent needs the address to which its sign-in returns")
	}
	for _, address := range agent.Redirects {
		if !validRedirect(address) {
			return fmt.Errorf("%q is no address for a sign-in: use https, or http on localhost", address)
		}
	}
	for _, application := range agent.Applications {
		if application != Every && !routerule.ValidID(application) {
			return fmt.Errorf("%q is no name of an application", application)
		}
	}
	for _, user := range agent.Users {
		if user != Every && (!setuprule.ValidUsername(user) || identityrule.Reserved(user)) {
			return fmt.Errorf("%q is no account that an agent may manage", user)
		}
	}
	for _, limit := range []struct {
		name         string
		value, least int
		most         int
	}{
		{"changes per hour", agent.ChangesPerHour, 0, 1000}, {"calls per minute", agent.CallsPerMinute, 1, 600},
		{"first hour", agent.From, 0, 23}, {"last hour", agent.To, 0, 23}, {"minutes of a token", agent.TokenMinutes, 5, 60},
	} {
		if limit.value < limit.least || limit.value > limit.most {
			return fmt.Errorf("the %s must be %d to %d", limit.name, limit.least, limit.most)
		}
	}
	return nil
}

// validRedirect admits an address on the web, or a program on the computer of
// the person. Any other address would get the code of a sign-in in the clear.
func validRedirect(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil || len(address) > 512 || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.String() != address {
		return false
	}
	host := parsed.Hostname()
	return host != "" && (parsed.Scheme == "https" || parsed.Scheme == "http" && (host == "localhost" || host == "127.0.0.1"))
}

// ErrStale means that someone else changed the settings.
var ErrStale = errors.New("the settings of the agents changed since the page was loaded")

// Write replaces the settings that expected names.
func Write(path, expected string, raw []byte) (string, error) {
	policy, err := Parse(raw)
	if err != nil {
		return "", err
	}
	lock, err := lockDirectory(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer lock.Close()
	current, err := statefile.Read(path, false)
	if err != nil {
		return "", err
	}
	if revision(current) != expected {
		return "", ErrStale
	}
	encoded, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return "", err
	}
	encoded = append(encoded, '\n')
	return revision(encoded), statefile.WritePrivate(path, encoded)
}

// lockDirectory keeps other writers of a directory away until the file closes.
func lockDirectory(directory string) (*os.File, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(directory, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- a fixed directory of root
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// Hour reports whether the agent may work now.
func (agent Agent) Hour(now time.Time) bool {
	return agentrule.InHours(agent.From, agent.To, now.Hour())
}
