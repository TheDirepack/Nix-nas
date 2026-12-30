package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// processWorker runs a request in this process.
type processWorker struct{}

// @ requires uid == 0 && admits(name, request)
func (processWorker) run(name string, request payload /*@, ghost uid int @*/) (err error) {
	app := cockpitapi.New(cockpitapi.ConfigFromEnv())
	if !changes(name) {
		return execute(app, os.Stdout, name, request)
	}
	entry := audit.Request(name, target(app, request))
	err = execute(app, os.Stdout, name, request)
	entry.End(outcome(name, err))
	return err
}

// changes says which actions the audit log gets. An action that is not listed
// here counts as a change. The download of the password database changes
// nothing, but hands out a copy.
//
// @ ensures !res ==> isReading(name)
// @ decreases
func changes(name string) (res bool) {
	switch name {
	case "overview", "operations", "first-start-status", "first-start-job-status", "source-control",
		"services-document", "services-review", "disks", "disks-review", "ca-certificate", "audit", "metrics", "agents", "presets", "preset-review", "serve":
		return false
	}
	return true
}

// @ ghost
// @ pure
// @ decreases
// @ func isReading(name string) bool {
// @ 	return name == "overview" || name == "operations" || name == "first-start-status" ||
// @ 		name == "first-start-job-status" || name == "source-control" || name == "services-document" ||
// @ 		name == "services-review" || name == "disks" || name == "disks-review" ||
// @ 		name == "ca-certificate" || name == "audit" || name == "metrics" || name == "agents" ||
// @ 		name == "presets" || name == "preset-review" || name == "serve"
// @ }

// target names what a request works on. It never holds the text of a document.
//
// @ decreases _
func target(app *cockpitapi.App, request payload) string {
	switch p := request.(type) {
	case jobActionPayload:
		return p.name
	case operationPayload:
		return p.Operation
	case modePayload:
		return p.service + " " + p.mode
	case replacePayload:
		return p.application
	case removePayload:
		return p.application
	case disksPayload:
		return cockpitapi.DisksTarget(p.request)
	case diskPayload:
		return p.path
	case answerPayload:
		if p.approve {
			return "approve " + app.AgentCall(p.id)
		}
		return "deny " + app.AgentCall(p.id)
	case presetPayload:
		return cockpitapi.PresetTarget(p.source)
	}
	return ""
}

// outcome is that of the request. Some requests only start a unit.
//
// @ decreases _
func outcome(name string, err error) audit.Outcome {
	switch {
	case err == nil && (name == "action" || name == "update-control"):
		return audit.Started
	case err == nil:
		return audit.Done
	case isUncertain(err):
		return audit.Unknown
	}
	return audit.Failed
}

// execute runs one allow-listed action in-process and prints its JSON
// result. Each payload is converted into the worker's validated types here,
// so the worker never sees an unchecked string.
//
// @ requires out != nil && admits(name, request)
func execute(app *cockpitapi.App, out io.Writer, name string, request payload) (err error) {
	if socket, ok := request.(socketPayload); ok {
		if err := hardening.DisableDumps(); err != nil {
			return fmt.Errorf("unable to disable process dumps: %w", err)
		}
		return app.Serve(socket.path)
	}
	result, err := handle(app, name, request)
	if err != nil {
		return err
	}
	text, err := nascommon.MarshalIndentJSON(result)
	if err != nil {
		return err
	}
	_, err = out.Write(text)
	return err
}

// handle has a handler for every admitted request.
//
// @ requires admits(name, request) && typeOf(request) != type[socketPayload]
func handle(app *cockpitapi.App, name string, request payload) (result any, err error) {
	switch p := request.(type) {
	case emptyPayload:
		switch name {
		case "overview":
			return app.Overview()
		case "operations":
			return app.Operations()
		case "first-start-status":
			return app.FirstStartStatus()
		case "services-document":
			return app.Services(cockpitapi.ServicesDocument())
		case "database-copy":
			return app.DatabaseCopy()
		case "ca-certificate":
			return app.CACertificate()
		case "update-keep":
			return app.UpdateKeep()
		case "disks":
			return app.DisksOverview()
		case "audit":
			return app.Audit()
		case "agents":
			return app.Agents()
		case "presets":
			return app.Presets()
		}
	case jobPayload:
		id, err := cockpitapi.NewJobID(p.id)
		if err != nil {
			return nil, err
		}
		return app.FirstStartJobStatus(id)
	case jobActionPayload:
		action, err := cockpitapi.NewActionName(p.name)
		if err != nil {
			return nil, err
		}
		return app.RunAction(action)
	case operationPayload:
		if name == "source-control" {
			operation, err := cockpitapi.NewSourceOperation(p.Operation)
			if err != nil {
				return nil, err
			}
			return app.SourceControl(operation)
		}
		if name == "metrics" {
			span, err := cockpitapi.NewMetricsRange(p.Operation)
			if err != nil {
				return nil, err
			}
			return app.Metrics(span)
		}
		operation, err := cockpitapi.NewUpdateOperation(p.Operation)
		if err != nil {
			return nil, err
		}
		return app.UpdateControl(operation)
	case reconcilePayload:
		note, err := cockpitapi.NewNote(p.Note)
		if err != nil {
			return nil, err
		}
		return app.ReconcileFirstStart(note)
	case modePayload:
		if name == "services-update" {
			change, err := cockpitapi.ServicesUpdate(p.service, p.mode)
			return runServices(app, change, err)
		}
		change, err := cockpitapi.ServicesMode(p.service, p.mode)
		return runServices(app, change, err)
	case replacePayload:
		if name == "services-review" {
			change, err := cockpitapi.ServicesReview(p.revision, p.application, p.content, p.json)
			return runServices(app, change, err)
		}
		change, err := cockpitapi.ServicesReplace(p.revision, p.application, p.content, p.json)
		return runServices(app, change, err)
	case removePayload:
		change, err := cockpitapi.ServicesRemove(p.revision, p.application)
		return runServices(app, change, err)
	case splitPayload:
		change, err := cockpitapi.ServicesSplit(p.revision)
		return runServices(app, change, err)
	case disksPayload:
		change, err := cockpitapi.NewDisksRequest(p.request)
		if err != nil {
			return nil, err
		}
		if name == "disks-review" {
			return app.DisksReview(change)
		}
		return app.DisksChange(change)
	case diskPayload:
		return app.DisksStopTest(p.path)
	case agentsPayload:
		return app.SetAgents(p.revision, p.settings)
	case answerPayload:
		return app.AnswerAgent(p.id, p.approve)
	case presetPayload:
		preset, err := cockpitapi.NewPreset(p.source, p.text)
		if err != nil {
			return nil, err
		}
		if name == "preset-install" {
			return app.InstallPreset(preset, p.reviewed)
		}
		return app.ReviewPreset(preset)
	}
	// @ assert false
	return nil, errors.New("Unsupported worker action")
}

// runServices sends a change of the V2 desired state unless it was refused.
func runServices(app *cockpitapi.App, change cockpitapi.ServicesRequest, refused error) (any, error) {
	if refused != nil {
		return nil, refused
	}
	return app.Services(change)
}
