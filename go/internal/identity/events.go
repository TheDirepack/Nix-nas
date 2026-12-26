package identity

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

// AdminEvent is a change of accounts or settings that Authentik recorded.
type AdminEvent struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Action string    `json:"action"`
	Target string    `json:"target"`
}

// adminActions are the events that change something. The rest, such as every
// sign-in, stays in the interface of Authentik.
var adminActions = []string{
	"model_created", "model_updated", "model_deleted", "user_write", "password_set",
	"secret_view", "secret_rotate", "impersonation_started", "impersonation_ended",
}

// eventPages bounds the search: the NAS itself causes some of the events.
const eventPages = 3

// AdminEvents returns the newest changes that a person made in Authentik.
func (c *AuthentikClient) AdminEvents() ([]AdminEvent, error) {
	query := url.Values{"ordering": {"-created"}, "page_size": {"100"}, "actions": adminActions}
	result := []AdminEvent{}
	for page := 1; page <= eventPages; page++ {
		query.Set("page", strconv.Itoa(page))
		raw, err := c.get("events/events/?" + query.Encode())
		if err != nil {
			return nil, err
		}
		var reply struct {
			Results []struct {
				Created time.Time `json:"created"`
				Action  string    `json:"action"`
				User    struct {
					Username string `json:"username"`
				} `json:"user"`
				Context struct {
					Model struct {
						Kind string `json:"model_name"`
						Name string `json:"name"`
					} `json:"model"`
					Username string `json:"username"`
				} `json:"context"`
			} `json:"results"`
			Pagination struct {
				Next float64 `json:"next"`
			} `json:"pagination"`
		}
		if err := decodeLenient(raw, &reply); err != nil || reply.Results == nil {
			return nil, syncErr("Authentik did not return a list of events")
		}
		for _, event := range reply.Results {
			name := event.User.Username
			if name == "" || name == identityrule.AutomationUser || strings.HasPrefix(name, "ak-outpost-") {
				continue
			}
			target := strings.TrimSpace(event.Context.Model.Kind + " " + event.Context.Model.Name)
			if target == "" {
				target = event.Context.Username
			}
			result = append(result, AdminEvent{Time: event.Created, User: name, Action: event.Action, Target: target})
		}
		if reply.Pagination.Next == 0 {
			break
		}
	}
	return result, nil
}
