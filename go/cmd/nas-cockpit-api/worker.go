package main

import (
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
	case servicePayload:
		var id cockpitapi.ServiceID
		var mode cockpitapi.ServiceMode
		if id, err = cockpitapi.NewServiceID(p.id); err == nil {
			if mode, err = cockpitapi.NewServiceMode(p.mode); err == nil {
				result, err = app.SetManagedService(id, mode)
			}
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
	case firstStartPayload:
		var submission cockpitapi.FirstStartRequest
		submission, err = cockpitapi.NewFirstStartRequest(p.Password, p.Administrator, p.PlanDigest, p.Devices,
			p.AllowDestructive, p.ConfirmPasswordReapply, p.EncryptStorage)
		if err == nil {
			result, err = app.StartFirstStart(submission)
		}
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
