package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

var workerOutput io.Writer = os.Stdout

// @ trusted
// @ decreases _
func runWorker(name string, request payload) error {
	return execute(cockpitapi.New(cockpitapi.ConfigFromEnv()), name, request)
}

// execute runs one allow-listed action in-process and prints its JSON
// result. Each payload is converted into the worker's validated types here,
// so the worker never sees an unchecked string.
//
// @ trusted
// @ decreases _
func execute(app *cockpitapi.App, name string, request payload) error {
	var result any
	var err error
	switch p := request.(type) {
	case emptyPayload:
		switch name {
		case "overview":
			result, err = app.Overview()
		case "operations":
			result, err = app.Operations()
		case "first-start-status":
			result, err = app.FirstStartStatus()
		case "services-document":
			result, err = app.Services(cockpitapi.ServicesDocument())
		default:
			err = errors.New("Unsupported worker action")
		}
	case jobPayload:
		var id cockpitapi.JobID
		if id, err = cockpitapi.NewJobID(p.id); err == nil {
			result, err = app.FirstStartJobStatus(id)
		}
	case jobActionPayload:
		var action cockpitapi.ActionName
		if action, err = cockpitapi.NewActionName(p.name); err == nil {
			result, err = app.RunAction(action)
		}
	case operationPayload:
		switch name {
		case "source-control":
			var operation cockpitapi.SourceOperation
			if operation, err = cockpitapi.NewSourceOperation(p.Operation); err == nil {
				result, err = app.SourceControl(operation)
			}
		case "update-control":
			var operation cockpitapi.UpdateOperation
			if operation, err = cockpitapi.NewUpdateOperation(p.Operation); err == nil {
				result, err = app.UpdateControl(operation)
			}
		default:
			err = errors.New("Unsupported worker action")
		}
	case reconcilePayload:
		var note cockpitapi.Note
		if note, err = cockpitapi.NewNote(p.Note); err == nil {
			result, err = app.ReconcileFirstStart(note)
		}
	case modePayload:
		result, err = services(app)(cockpitapi.ServicesMode(p.service, p.mode))
	case replacePayload:
		switch name {
		case "services-replace":
			result, err = services(app)(cockpitapi.ServicesReplace(p.revision, p.application, p.content, p.json))
		case "services-review":
			result, err = services(app)(cockpitapi.ServicesReview(p.revision, p.application, p.content, p.json))
		default:
			err = errors.New("Unsupported worker action")
		}
	case removePayload:
		result, err = services(app)(cockpitapi.ServicesRemove(p.revision, p.application))
	case splitPayload:
		result, err = services(app)(cockpitapi.ServicesSplit(p.revision))
	case socketPayload:
		if err = hardening.DisableDumps(); err != nil {
			return fmt.Errorf("unable to disable process dumps: %w", err)
		}
		return app.Serve(p.path)
	default:
		err = errors.New("Unsupported worker action")
	}
	if err != nil {
		return err
	}
	text, err := nascommon.MarshalIndentJSON(result)
	if err != nil {
		return err
	}
	_, err = workerOutput.Write(text)
	return err
}

// services runs a request for the V2 desired state unless it was refused.
//
// @ trusted
// @ decreases _
func services(app *cockpitapi.App) func(cockpitapi.ServicesRequest, error) (json.RawMessage, error) {
	return func(request cockpitapi.ServicesRequest, err error) (json.RawMessage, error) {
		if err != nil {
			return nil, err
		}
		return app.Services(request)
	}
}
