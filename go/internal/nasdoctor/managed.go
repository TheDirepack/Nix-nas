package nasdoctor

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"time"
)

func (d *Doctor) platformPath() string {
	if info, err := os.Stat(d.cfg.Platform); err == nil && info != nil {
		return d.cfg.Platform
	}
	return d.cfg.PlatformFallback
}

// diagnosticError is an expected compiler or host-inventory failure.
type diagnosticError struct{ message string }

func (e *diagnosticError) Error() string { return e.message }

// compileManaged runs the V2 compiler over the desired state and returns the
// effective document it reports.
func (d *Doctor) compileManaged() (json.RawMessage, error) {
	args := []string{d.cfg.CompilerPath, "compile-snapshot", "--schema", d.cfg.ManagedSchema}
	if info, err := os.Stat(d.platformPath()); err == nil && info.Mode().IsRegular() {
		args = append(args, "--platform", d.platformPath())
	} else {
		args = append(args, "--no-platform")
	}
	if _, err := os.Stat(d.cfg.ManagedSpec); err != nil {
		return nil, err
	}
	result, err := d.run(append(args, "--spec", d.cfg.ManagedSpec), 30*time.Second)
	if err != nil {
		return nil, err
	}
	if result.ReturnCode == 124 {
		return nil, &diagnosticError{"Managed Services V2 compiler timed out"}
	}
	if result.ReturnCode != 0 {
		message := strings.TrimSpace(result.Stderr)
		var failure struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(message), &failure) == nil && failure.Error.Message != "" {
			message = failure.Error.Message
		}
		if message == "" {
			message = "Managed Services V2 compiler failed"
		}
		return nil, &diagnosticError{message}
	}
	var report struct {
		Effective json.RawMessage `json:"effective"`
	}
	if err := json.Unmarshal([]byte(result.Stdout), &report); err != nil || len(report.Effective) == 0 || string(report.Effective) == "null" {
		return nil, &diagnosticError{"Managed Services V2 compiler returned an invalid report"}
	}
	return report.Effective, nil
}

// effectiveView is the part of an effective document the doctor reports.
type effectiveView struct {
	Generation json.RawMessage            `json:"generation"`
	Services   map[string]json.RawMessage `json:"services"`
}

func decodeEffective(raw []byte) (effectiveView, any, error) {
	var view effectiveView
	if err := json.Unmarshal(raw, &view); err != nil {
		return effectiveView{}, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var whole any
	if err := decoder.Decode(&whole); err != nil {
		return effectiveView{}, nil, err
	}
	if _, isObject := whole.(map[string]any); !isObject {
		return effectiveView{}, nil, errors.New("top-level value is not an object")
	}
	return view, whole, nil
}

func generationText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "None"
	}
	return string(raw)
}

func (d *Doctor) managedServicesCheck() Check {
	const id = "runtime.managed-services"
	expectedRaw, err := d.compileManaged()
	var diagnostic *diagnosticError
	switch {
	case errors.Is(err, fs.ErrNotExist) && d.lifecycle() != unlocked:
		return check(id, Info, "The desired state of the applications is readable while the NAS is unlocked").observed(MissingObservation)
	case errors.As(err, &diagnostic):
		return check(id, Critical, "Managed Services V2 desired state is invalid for this host").detail(err.Error()).
			remediation("Repair the application file shown by nas-managed-services-control document, then reconcile")
	case err != nil:
		return check(id, Critical, "Managed Services V2 authority or installed validation metadata is unreadable").detail(err.Error())
	}
	expected, expectedWhole, err := decodeEffective(expectedRaw)
	if err != nil {
		return check(id, Critical, "Managed Services V2 desired state is invalid for this host").
			detail("Managed Services V2 compiler returned an invalid report")
	}
	raw, err := os.ReadFile(d.cfg.Effective)
	if errors.Is(err, fs.ErrNotExist) {
		return check(id, Warning, "Managed Services V2 effective state is absent").detail(d.cfg.Effective).
			remediation("Run nas-managed-services-control reconcile")
	}
	var effective effectiveView
	var effectiveWhole any
	if err == nil {
		effective, effectiveWhole, err = decodeEffective(raw)
	}
	if err != nil {
		return check(id, Critical, "Managed Services V2 effective state is unreadable").
			detail(fmt.Sprintf("%s: %v", d.cfg.Effective, err)).
			remediation("Run nas-managed-services-control reconcile after repairing the runtime state")
	}
	if !reflect.DeepEqual(effectiveWhole, expectedWhole) {
		return check(id, Critical, "Managed Services V2 effective state does not match the desired state and current host inventory").
			detail(fmt.Sprintf("desiredGeneration=%s, effectiveGeneration=%s", generationText(expected.Generation), generationText(effective.Generation))).
			remediation("Run nas-managed-services-control reconcile; if drift remains, inspect the finite compiler/reconciler")
	}
	return check(id, OK, fmt.Sprintf("Managed Services V2 authority is valid and reconciled (%d services)", len(expected.Services))).
		detail(d.cfg.ManagedSpec)
}

// applicationStatus is the part of the status of Managed Services V2 that the
// doctor reports. nas-v2 derives it; the doctor does not repeat its rules.
type applicationStatus struct {
	Error    string `json:"error"`
	Services []struct {
		ID          string   `json:"id"`
		Label       string   `json:"label"`
		Problems    []string `json:"problems"`
		Credentials []struct {
			Problem string `json:"problem"`
		} `json:"credentials"`
		Milestones struct {
			Converged string `json:"converged"`
		} `json:"milestones"`
	} `json:"services"`
	Authentik struct {
		Outcome     string `json:"outcome"`
		Observation struct {
			LastError string `json:"lastError"`
		} `json:"observation"`
	} `json:"authentikProjection"`
}

func (d *Doctor) applicationStatus() (status applicationStatus, err error) {
	result, err := d.run([]string{d.cfg.CompilerPath, "control", "status"}, time.Minute)
	if err == nil && result.ReturnCode != 0 {
		err = errors.New(strings.TrimSpace(result.Stderr))
	}
	if err == nil {
		err = json.Unmarshal([]byte(result.Stdout), &status)
	}
	return status, err
}

// lockedCredentials names what the applications wait for on a locked NAS. An
// encrypted NAS cannot read its applications then, so there may be no answer.
func (d *Doctor) lockedCredentials() string {
	status, err := d.applicationStatus()
	if err != nil {
		return ""
	}
	var found []string
	for _, service := range status.Services {
		for _, credential := range service.Credentials {
			if credential.Problem != "" {
				found = append(found, cmp.Or(service.Label, service.ID)+": "+credential.Problem)
			}
		}
	}
	return strings.Join(found, "; ")
}

// applicationChecks reports the applications and their access rules.
func (d *Doctor) applicationChecks() (applications, access Check) {
	applications = check("services.applications", OK, "").in("services")
	access = check("identity.applications", OK, "Authentik has the access rules of the applications").in("identity")
	if d.lifecycle() != unlocked {
		applications.Status, applications.Summary = Info, "Applications run while the NAS is unlocked"
		if d.lifecycle() == locked {
			applications = applications.detail(d.lockedCredentials())
		}
		access.Status, access.Summary = Info, "The access rules of the applications are written while the NAS is unlocked"
		return applications.observed(MissingObservation), access.observed(MissingObservation)
	}
	status, err := d.applicationStatus()
	if err != nil {
		applications.Status, applications.Summary = Indeterminate, "The state of the applications is unknown"
		access.Status, access.Summary = Indeterminate, "The state of the access rules is unknown"
		return applications.detail(err.Error()), access.detail(err.Error())
	}

	var problems, unseen []string
	if status.Error != "" {
		problems = append(problems, status.Error)
	}
	for _, service := range status.Services {
		name := cmp.Or(service.Label, service.ID)
		if len(service.Problems) != 0 {
			problems = append(problems, name+": "+strings.Join(service.Problems, ", "))
		} else if service.Milestones.Converged != "yes" {
			unseen = append(unseen, name)
		}
	}
	switch {
	case len(problems) != 0:
		applications.Status, applications.Summary = Warning, "An application needs attention"
		applications = applications.detail(strings.Join(problems, "; ")).remediation("See Managed services in Cockpit, or run nas-managed-services-control status")
	case len(unseen) != 0:
		applications.Status, applications.Summary = Indeterminate, "The state of an application is unknown"
		applications = applications.detail(strings.Join(unseen, ", "))
	default:
		applications.Summary = fmt.Sprintf("%d application(s) reached their desired state", len(status.Services))
	}

	switch outcome := status.Authentik.Outcome; outcome {
	case "converged":
	case "applying", "retrying":
		access.Status, access.Summary = Info, "The access rules of the applications are being written"
		access = access.observed(MissingObservation)
	case "generation-not-observed", "superseded":
		access.Status, access.Summary = Warning, "Authentik has the access rules of an earlier state"
		access = access.observed(StaleObservation).remediation("Read journalctl -u nas-managed-services-authentik-reconcile")
	case "exhausted", "failed":
		access.Status, access.Summary = Warning, "The access rules of the applications could not be written"
		access = access.detail(status.Authentik.Observation.LastError).remediation("Read journalctl -u nas-managed-services-authentik-reconcile")
	default:
		access.Status, access.Summary = Indeterminate, "The state of the access rules is unknown"
	}
	return applications, access
}
