package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/grantrule"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// Caller is an application that asks for changes of others. The socket on which
// the request came proves its ID.
type Caller struct {
	Control
	ID string
}

// The reasons why a request is refused, apart from a failed change.
var (
	ErrLocked    = errors.New("the NAS is locked")
	ErrForbidden = errors.New("no grant opens this")
	ErrUnknown   = errors.New("no such application")
	ErrConflict  = errors.New("the request does not fit the present state")
)

func refuse(reason error, format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", reason, fmt.Sprintf(format, arguments...))
}

type createGrant struct {
	Template     string
	MaxInstances int
}

type useGrant struct {
	Service string
	Actions []string
}

// declared is the part of an application in the desired state that decides
// about requests.
type declared struct {
	Name, Creator, Template string
	Enabled                 *bool
	Interfaces              map[string]appmodel.Interface
	Connections             []appmodel.Connection
	Grants                  struct {
		Create []createGrant
		Use    []useGrant
	}
}

// scene is the desired state at the time of one request. A grant that was taken
// away is gone with the next request.
type scene struct {
	services map[string]declared
	revision string
}

func (caller Caller) scene() (scene, error) {
	if info, err := os.Stat(caller.ready); err != nil || !info.Mode().IsRegular() {
		return scene{}, ErrLocked
	}
	snapshot, err := desiredstate.Read(caller.Options.Spec)
	if err != nil {
		return scene{}, err
	}
	document, err := snapshot.Document()
	if err != nil {
		return scene{}, err
	}
	raw, err := json.Marshal(document["services"])
	if err != nil {
		return scene{}, err
	}
	result := scene{revision: snapshot.Revision()}
	if err := json.Unmarshal(raw, &result.services); err != nil {
		return scene{}, err
	}
	self, known := result.services[caller.ID]
	if !known || !appmodel.Enabled(self.Enabled) || len(self.Grants.Create)+len(self.Grants.Use) == 0 {
		return scene{}, ErrForbidden
	}
	return result, nil
}

func (state scene) grant(caller, template string) (createGrant, bool) {
	for _, grant := range state.services[caller].Grants.Create {
		if grant.Template == template {
			grant.MaxInstances = max(grant.MaxInstances, 1)
			return grant, true
		}
	}
	return createGrant{}, false
}

// created counts the applications that the caller made from a template.
func (state scene) created(caller, template string) int {
	count := 0
	for _, service := range state.services {
		if grantrule.Owns(caller, service.Creator) && service.Template == template {
			count++
		}
	}
	return count
}

func (state scene) claimed(id string) bool {
	for _, service := range state.services {
		if service.Creator == id {
			return true
		}
	}
	return false
}

func (state scene) answer(caller string, action grantrule.Action, id string) error {
	service, known := state.services[id]
	var actions []string
	for _, grant := range state.services[caller].Grants.Use {
		if grant.Service == id {
			actions = grant.Actions
		}
	}
	switch grantrule.Manage(action, known, grantrule.Owns(caller, service.Creator),
		slices.Contains(actions, "inspect"), slices.Contains(actions, "start")) {
	case grantrule.Allowed:
		return nil
	case grantrule.Refused:
		return refuse(ErrForbidden, "%s belongs to someone else", id)
	case grantrule.Hidden: // reported below
	}
	return refuse(ErrUnknown, "%s", id)
}

// Endpoint is where the caller reaches an interface of another application.
type Endpoint struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
}

// Application is what a caller learns about an application.
type Application struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Template string `json:"template,omitempty"`
	Owned    bool   `json:"owned"`
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	// State and Level are the words and the colour that Cockpit shows.
	State string `json:"state"`
	Level string `json:"level"`
	// Interfaces are only those that the firewall opens for the caller.
	Interfaces []Endpoint `json:"interfaces"`
}

func (state scene) endpoints(caller, id string) []Endpoint {
	service := state.services[id]
	owned := grantrule.Owns(caller, service.Creator) && len(state.services[caller].Grants.Create) != 0
	result := []Endpoint{}
	for _, name := range slices.Sorted(maps.Keys(service.Interfaces)) {
		connected := slices.ContainsFunc(state.services[caller].Connections, func(connection appmodel.Connection) bool {
			return connection.Service == id && connection.Interface == name
		})
		if offer := service.Interfaces[name]; owned || connected {
			result = append(result, Endpoint{name, offer.Protocol, appmodel.InterfaceHost(id, name), offer.Port})
		}
	}
	return result
}

// Template is an application that the caller may copy.
type Template struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	MaxInstances int    `json:"maxInstances"`
	Instances    int    `json:"instances"`
}

// Overview is everything that a caller may see.
type Overview struct {
	Templates    []Template    `json:"templates"`
	Applications []Application `json:"applications"`
}

// List returns the grants of the caller and the applications that they open.
func (caller Caller) List(ctx context.Context) (Overview, error) {
	state, err := caller.scene()
	if err != nil {
		return Overview{}, err
	}
	result := Overview{Templates: []Template{}}
	for _, grant := range state.services[caller.ID].Grants.Create {
		grant, _ = state.grant(caller.ID, grant.Template)
		result.Templates = append(result.Templates, Template{ID: grant.Template, Title: state.services[grant.Template].Name,
			MaxInstances: grant.MaxInstances, Instances: state.created(caller.ID, grant.Template)})
	}
	var visible []string
	for id := range state.services {
		if state.answer(caller.ID, grantrule.Inspect, id) == nil {
			visible = append(visible, id)
		}
	}
	slices.Sort(visible)
	result.Applications, _, err = caller.view(ctx, state, visible)
	return result, err
}

// Inspect returns one application.
func (caller Caller) Inspect(ctx context.Context, id string) (Application, error) {
	state, err := caller.scene()
	if err == nil {
		err = state.answer(caller.ID, grantrule.Inspect, id)
	}
	if err != nil {
		return Application{}, err
	}
	application, _, err := caller.one(ctx, state, id)
	return application, err
}

func (caller Caller) one(ctx context.Context, state scene, id string) (Application, []string, error) {
	views, units, err := caller.view(ctx, state, []string{id})
	if err != nil {
		return Application{}, nil, err
	}
	return views[0], units, nil
}

// view describes applications, and returns the units that start the last one.
func (caller Caller) view(ctx context.Context, state scene, ids []string) ([]Application, []string, error) {
	result, units := []Application{}, []string(nil)
	if len(ids) == 0 {
		return result, nil, nil
	}
	status, err := caller.Status(ctx)
	if err != nil {
		return nil, nil, err
	}
	rows, ok := status["services"].([]editor.Object)
	if !ok {
		return nil, nil, errors.New("application status is missing its services")
	}
	for _, id := range ids {
		service := state.services[id]
		application := Application{ID: id, Title: service.Name, Template: service.Template,
			Owned: grantrule.Owns(caller.ID, service.Creator), Enabled: appmodel.Enabled(service.Enabled),
			State: "Status unavailable", Level: "warning", Interfaces: state.endpoints(caller.ID, id)}
		for _, row := range rows {
			if row["id"] != id {
				continue
			}
			application.Running = row["running"] == true
			application.State = editor.String(row["stateLabel"], application.State)
			application.Level = editor.String(row["statusLevel"], application.Level)
			units = nil
			serviceUnits, ok := row["units"].([]editor.Object)
			if !ok {
				return nil, nil, fmt.Errorf("application status is missing the units of %s", id)
			}
			for _, unit := range serviceUnits {
				if unit["role"] == editor.RoleOwner || unit["role"] == editor.RoleReadiness {
					units = append(units, editor.String(unit["unit"], ""))
				}
			}
		}
		result = append(result, application)
	}
	return result, units, nil
}

// oplock exports its token for child commands through the process environment.
var applicationMutation sync.Mutex

// request holds the operation lock during work, and reads the desired state
// after it has the lock.
func (caller Caller) request(target string, work func(scene) error) (err error) {
	// Without a grant, a caller must not even keep the lock busy.
	if _, err := caller.scene(); err != nil {
		return err
	}
	if !applicationMutation.TryLock() {
		return &oplock.OperationBusyError{Message: "another application request is changing the NAS"}
	}
	defer applicationMutation.Unlock()
	operation, err := oplock.Acquire("managed-services", runtime, oplock.Options{Target: caller.ID + ": " + target, Record: true})
	if err != nil {
		return err
	}
	defer func() {
		operation.Ended(err)
		operation.Release()
	}()
	state, err := caller.scene()
	if err != nil {
		return err
	}
	return work(state)
}

// CreateRequest asks for a copy of a template. The caller chooses the name, so
// a repeated request finds the application of the first one.
type CreateRequest struct {
	Template string `json:"template"`
	Name     string `json:"name"`
	editor.Settings
}

// instanceID joins the creator and the name so that no two pairs give one ID:
// the last two hyphens end the creator. An ID also names the data on the pool,
// which stays when an administrator removes the application.
func instanceID(creator, name string) (string, error) {
	id := creator + "--" + name
	if !routerule.ValidID(name) || strings.Contains(name, "--") || len(id) > 63 {
		return "", refuse(ErrConflict, "a name has lowercase letters, digits and single hyphens, starts with a letter, and has at most %d characters", max(0, 63-2-len(creator)))
	}
	return id, nil
}

// Create makes an application that the caller then owns.
func (caller Caller) Create(ctx context.Context, request CreateRequest) (result Application, err error) {
	id, err := instanceID(caller.ID, request.Name)
	if err != nil {
		return result, err
	}
	err = caller.request("create "+request.Template+" "+id, func(state scene) error {
		grant, granted := state.grant(caller.ID, request.Template)
		existing, taken := state.services[id]
		mine := grantrule.Owns(caller.ID, existing.Creator) && existing.Template == request.Template
		switch grantrule.Create(granted, taken, mine, state.claimed(id), state.created(caller.ID, request.Template), grant.MaxInstances) {
		case grantrule.CreateNew:
			instance := &editor.Instance{ID: id, Creator: caller.ID, Template: request.Template, Settings: request.Settings}
			if _, err := editor.Review(caller.Options, state.revision, instance.Instantiate); err != nil {
				return refuse(ErrConflict, "%v", err)
			}
			if err := caller.createInstance(ctx, state, instance); err != nil {
				return err
			}
		case grantrule.CreateExisting:
			// An earlier request can have ended between the file and the apply.
			if err := caller.settle(ctx); err != nil {
				return err
			}
		case grantrule.CreateNotGranted:
			return refuse(ErrForbidden, "template %s", request.Template)
		case grantrule.CreateTaken:
			return refuse(ErrConflict, "%s belongs to someone else or to another template", id)
		case grantrule.CreateClaimed:
			return refuse(ErrConflict, "%s still has applications of a creator that is gone; an administrator must give them away first", id)
		case grantrule.CreateFull:
			return refuse(ErrConflict, "the grant allows %d applications from %s", grant.MaxInstances, request.Template)
		}
		if state, err = caller.scene(); err == nil {
			result, _, err = caller.one(ctx, state, id)
		}
		return err
	})
	return result, err
}

func (caller Caller) createInstance(ctx context.Context, state scene, instance *editor.Instance) (err error) {
	keep := false
	var finishers []func(bool) error
	defer func() { err = finishInstanceStorage(finishers, instance.ID, keep, err) }()
	for _, place := range instance.Storage {
		finish, makeErr := caller.restore.MakeSibling(ctx, place.Previous, place.Next)
		if finish != nil {
			finishers = append(finishers, finish)
		}
		if makeErr != nil {
			return fmt.Errorf("the storage of %s could not be made: %w", instance.ID, makeErr)
		}
	}
	err = caller.save(ctx, state, instance.Instantiate)
	keep = err == nil || errors.As(err, new(editor.UncertainError))
	return err
}

func finishInstanceStorage(finishers []func(bool) error, id string, keep bool, err error) error {
	var cleanup error
	for _, finish := range slices.Backward(finishers) {
		cleanup = errors.Join(cleanup, finish(!keep))
	}
	switch {
	case cleanup == nil:
		return err
	case !keep:
		return errors.Join(err, fmt.Errorf("could not clean up storage: %w", cleanup))
	case err == nil:
		return outcome.Committed("storage for "+id, cleanup)
	default:
		return errors.Join(err, fmt.Errorf("could not finish storage preparation: %w", cleanup))
	}
}

// settle applies the desired state if the last apply was not for it.
func (caller Caller) settle(ctx context.Context) error {
	status, err := caller.Status(ctx)
	if err != nil {
		return err
	}
	if revisions, _ := status["revisions"].(map[string]any); revisions["applied"] == revisions["desired"] {
		return nil
	}
	_, err = caller.complete(ctx, map[string]any{}, false)
	return err
}

// save writes and applies a change. The change is gone after a failed apply, so
// it cannot make later ones fail, which belong to other applications.
func (caller Caller) save(ctx context.Context, state scene, change editor.Change) error {
	result, err := editor.Save(caller.Options, state.revision, change)
	if errors.As(err, new(editor.UncertainError)) {
		return err
	}
	if err != nil {
		return refuse(ErrConflict, "%v", err)
	}
	if _, err := caller.complete(ctx, result, false); err != nil {
		return caller.awaitReturn(ctx, err)
	}
	return nil
}

// Update changes the settings of an application that the caller owns.
func (caller Caller) Update(ctx context.Context, id string, settings editor.Settings) (Application, error) {
	return caller.manage(ctx, "update", grantrule.Update, id, func(state scene) error {
		return caller.save(ctx, state, editor.EditInstance(id, settings, nil))
	})
}

// manage does the work if the rules admit the action.
func (caller Caller) manage(ctx context.Context, name string, action grantrule.Action, id string, work func(scene) error) (result Application, err error) {
	if !routerule.ValidID(id) {
		return result, refuse(ErrUnknown, "invalid ID")
	}
	err = caller.request(name+" "+id, func(state scene) error {
		if err := state.answer(caller.ID, action, id); err != nil {
			return err
		}
		if err := work(state); err != nil {
			return err
		}
		if state, err = caller.scene(); err == nil {
			result, _, err = caller.one(ctx, state, id)
		}
		return err
	})
	return result, err
}

// Start starts an application and waits until it is ready. One that is off is
// turned on, but only by its owner: an administrator turned the others off.
func (caller Caller) Start(ctx context.Context, id string) (Application, error) {
	return caller.manage(ctx, "start", grantrule.Start, id, func(state scene) error {
		service, enabled := state.services[id], true
		if !appmodel.Enabled(service.Enabled) {
			if !grantrule.Owns(caller.ID, service.Creator) {
				return refuse(ErrConflict, "an administrator turned %s off", id)
			}
			if err := caller.save(ctx, state, editor.EditInstance(id, editor.Settings{}, &enabled)); err != nil {
				return err
			}
		}
		return caller.units(ctx, id, "start")
	})
}

// Stop turns an application off. Its definition and its data stay, and it
// still counts for the grant.
func (caller Caller) Stop(ctx context.Context, id string) (Application, error) {
	return caller.manage(ctx, "stop", grantrule.Stop, id, func(state scene) error {
		enabled := false
		return caller.save(ctx, state, editor.EditInstance(id, editor.Settings{}, &enabled))
	})
}

// Restart restarts an application that is on.
func (caller Caller) Restart(ctx context.Context, id string) (Application, error) {
	return caller.manage(ctx, "restart", grantrule.Restart, id, func(state scene) error {
		if !appmodel.Enabled(state.services[id].Enabled) {
			return refuse(ErrConflict, "%s is off", id)
		}
		return caller.units(ctx, id, "restart")
	})
}

func (caller Caller) units(ctx context.Context, id, verb string) error {
	state, err := caller.scene()
	if err != nil {
		return err
	}
	_, units, err := caller.one(ctx, state, id)
	if err != nil {
		return err
	}
	if len(units) == 0 {
		return refuse(ErrConflict, "%s is not applied yet", id)
	}
	_, err = caller.systemd(ctx, 5*time.Minute, append([]string{verb, "--"}, units...)...)
	return err
}
