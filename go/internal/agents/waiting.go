package agents

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// WaitingDirectory holds the calls that wait. A restart of the NAS or of the
// server forgets them, which refuses them.
const WaitingDirectory = "/run/nas-mcp/waiting"

const (
	// waitingTime is how long a person has, and then the agent to call again.
	waitingTime = time.Hour
	// maxWaiting bounds the open questions of one agent.
	maxWaiting = 20
)

// Waiting is one call that needs a person.
type Waiting struct {
	ID     string `json:"id"`
	Agent  string `json:"agent"`
	Person string `json:"person"`
	Tool   string `json:"tool"`
	// Target names the application or account for the records.
	Target string `json:"target"`
	// Arguments are what the agent sent, and Reasons why it has to wait.
	Arguments json.RawMessage  `json:"arguments"`
	Reasons   []string         `json:"reasons"`
	Answer    agentrule.Answer `json:"answer"`
	Expires   int64            `json:"expires"`
}

// NewCall describes a call. Its arguments get one spelling, so that two equal
// calls are the same one.
func NewCall(agent, person, tool, target string, arguments any, reasons []string) (Waiting, error) {
	raw, err := json.Marshal(arguments)
	return Waiting{Agent: agent, Person: person, Tool: tool, Target: target, Arguments: raw, Reasons: reasons}, err
}

func (call Waiting) same(other Waiting) bool {
	return call.Agent == other.Agent && call.Person == other.Person && call.Tool == other.Tool && string(call.Arguments) == string(other.Arguments)
}

// List returns the calls that wait and have not expired, the oldest first.
func List(directory string, now time.Time) ([]Waiting, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return []Waiting{}, nil
	}
	if err != nil {
		return nil, err
	}
	calls := []Waiting{}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !inputrule.Exact(id, inputrule.LowerHex, 32) {
			continue
		}
		var call Waiting
		if err := statefile.ReadDescriptor(filepath.Join(directory, entry.Name()), &call); err != nil || call.ID != id {
			return nil, fmt.Errorf("the waiting call %s is damaged", id)
		}
		if now.Unix() < call.Expires {
			calls = append(calls, call)
		} else if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(calls, func(a, b Waiting) int { return cmp.Or(cmp.Compare(a.Expires, b.Expires), cmp.Compare(a.ID, b.ID)) })
	return calls, nil
}

func (call Waiting) path(directory string) string { return filepath.Join(directory, call.ID+".json") }

func (call Waiting) store(directory string) error {
	raw, err := json.Marshal(call)
	if err != nil {
		return err
	}
	return statefile.WritePrivate(call.path(directory), raw)
}

// Spend reports whether a person approved this very call. It removes the
// approval, so the same call needs a new one.
func Spend(directory string, call Waiting, now time.Time) (bool, error) {
	lock, err := lockDirectory(directory)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	calls, err := List(directory, now)
	if err != nil {
		return false, err
	}
	for _, other := range calls {
		if agentrule.Spend(other.Answer, other.same(call), now.Unix(), other.Expires) {
			return true, statefile.Remove(other.path(directory))
		}
	}
	return false, nil
}

// ErrDenied means that a person refused the call.
var ErrDenied = errors.New("an administrator refused this call")

// Ask stores a call for a person and returns its ID. The same call asks once:
// asked says that it was the first time.
func Ask(directory string, call Waiting, now time.Time) (id string, asked bool, err error) {
	lock, err := lockDirectory(directory)
	if err != nil {
		return "", false, err
	}
	defer lock.Close()
	calls, err := List(directory, now)
	if err != nil {
		return "", false, err
	}
	open := 0
	for _, other := range calls {
		if other.same(call) {
			if other.Answer == agentrule.Denied {
				return "", false, ErrDenied
			}
			return other.ID, false, nil
		}
		if other.Agent == call.Agent {
			open++
		}
	}
	if open >= maxWaiting {
		return "", false, errors.New("too many calls of this agent wait for an administrator")
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", false, err
	}
	call.ID, call.Answer, call.Expires = hex.EncodeToString(random), agentrule.Open, now.Add(waitingTime).Unix()
	return call.ID, true, call.store(directory)
}

// Decide stores what a person said about a waiting call.
func Decide(directory, id string, approve bool, now time.Time) (Waiting, error) {
	lock, err := lockDirectory(directory)
	if err != nil {
		return Waiting{}, err
	}
	defer lock.Close()
	calls, err := List(directory, now)
	if err != nil {
		return Waiting{}, err
	}
	for _, call := range calls {
		if call.ID != id {
			continue
		}
		if call.Answer != agentrule.Open {
			return Waiting{}, errors.New("this call has an answer already")
		}
		call.Answer = agentrule.Denied
		if approve {
			// The agent gets the full time to call again.
			call.Answer, call.Expires = agentrule.Approved, now.Add(waitingTime).Unix()
		}
		return call, call.store(directory)
	}
	return Waiting{}, errors.New("this call no longer waits")
}
