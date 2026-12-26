package cockpitapi

import (
	"encoding/json"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
)

const maxAuditEvents = 1000

// AuditView is what the page Changes shows. Authentik keeps its own record,
// which this view only reads: it holds the events, or an error.
type AuditView struct {
	Events    []audit.Event   `json:"events"`
	Damaged   int             `json:"damaged"`
	Authentik json.RawMessage `json:"authentik"`
}

// Audit returns the newest changes of the appliance and of Authentik.
func (a *App) Audit() (AuditView, error) {
	history, err := a.Changes()
	if err != nil {
		return AuditView{}, err
	}
	events, err := a.commandDocument([]string{"nas-identity-sync", "admin-events"}, true, seconds(40), nil)
	if err != nil {
		return AuditView{}, err
	}
	return AuditView{Events: history.Events, Damaged: history.Damaged, Authentik: events}, nil
}
