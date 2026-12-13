package cockpitapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Documents produced by trusted appliance commands are decoded once into the
// typed fields the worker interprets. The original JSON is kept so the UI
// still receives every field; fields the worker adds are merged by name.

type field struct {
	Name  string
	Value any
}

// withFields returns object with the named members set or replaced.
func withFields(object json.RawMessage, fields ...field) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(object, &members); err != nil || members == nil {
		return nil, errors.New("not a JSON object")
	}
	for _, f := range fields {
		encoded, err := marshalPlain(f.Value)
		if err != nil {
			return nil, err
		}
		members[f.Name] = encoded
	}
	return marshalPlain(members)
}

func marshalPlain(value any) (json.RawMessage, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buffer.Bytes()), nil
}

func mustMarshal(value any) json.RawMessage {
	raw, err := marshalPlain(value)
	if err != nil {
		panic(err)
	}
	return raw
}

func isJSONObject(text []byte) bool {
	trimmed := bytes.TrimSpace(text)
	return len(trimmed) > 0 && trimmed[0] == '{' && json.Valid(trimmed)
}

// ManagedJob is an enabled, verified V2 job with a compiled owner unit.
type ManagedJob struct {
	ID    ServiceID
	Owner syspath.Unit
}

// ManagedStatus is nas-managed-services-control status.
type ManagedStatus struct {
	raw   json.RawMessage
	jobs  []ManagedJob
	units []syspath.Unit
}

func (m ManagedStatus) MarshalJSON() ([]byte, error) {
	if m.raw == nil {
		return []byte("null"), nil
	}
	return m.raw, nil
}

func (m ManagedStatus) Jobs() []ManagedJob { return m.jobs }

type managedWire struct {
	OK       *bool `json:"ok"`
	Services *[]struct {
		ID               string `json:"id"`
		WorkloadKind     string `json:"workloadKind"`
		Managed          bool   `json:"managed"`
		Effective        bool   `json:"effective"`
		Verified         bool   `json:"verified"`
		Available        bool   `json:"available"`
		RuntimeAvailable bool   `json:"runtimeAvailable"`
		Units            []struct {
			Unit string `json:"unit"`
			Role string `json:"role"`
		} `json:"units"`
	} `json:"services"`
}

func failedManaged(message string) ManagedStatus {
	return ManagedStatus{raw: mustMarshal(map[string]any{"ok": false, "error": message, "services": []any{}})}
}

// parseManagedStatus decodes the status document; every failure is returned
// as the message the Cockpit page shows.
func parseManagedStatus(text string) (ManagedStatus, error) {
	if !json.Valid([]byte(text)) {
		return ManagedStatus{}, errors.New("Managed Services V2 status returned invalid JSON")
	}
	var wire managedWire
	if err := json.Unmarshal([]byte(text), &wire); err != nil || wire.Services == nil {
		return ManagedStatus{}, errors.New("Managed Services V2 status has no service list")
	}
	ok := wire.OK == nil || *wire.OK
	raw, err := withFields(json.RawMessage(text), field{"ok", ok})
	if err != nil {
		return ManagedStatus{}, errors.New("Managed Services V2 status has no service list")
	}
	status := ManagedStatus{raw: raw}
	for _, service := range *wire.Services {
		var owner *syspath.Unit
		for _, unit := range service.Units {
			valid, err := syspath.NewUnit(unit.Unit)
			if err != nil {
				continue
			}
			status.units = append(status.units, valid)
			if owner == nil && unit.Role == "owner" {
				owner = &valid
			}
		}
		id, err := NewServiceID(service.ID)
		if err != nil || owner == nil || service.WorkloadKind != "job" || !service.Managed || !service.Effective ||
			!service.Verified || !service.Available || !service.RuntimeAvailable {
			continue
		}
		status.jobs = append(status.jobs, ManagedJob{id, *owner})
	}
	sort.SliceStable(status.jobs, func(i, j int) bool { return status.jobs[i].ID.String() < status.jobs[j].ID.String() })
	return status, nil
}

// PreparedStart is nas-setup prepare-first-start.
type PreparedStart struct {
	raw                 json.RawMessage
	Status              string
	Message             string
	Error               string
	PlanDigest          string
	RequiresDestructive bool
	Devices             []string
	CompletedAt         *int64
}

func (p PreparedStart) MarshalJSON() ([]byte, error) { return p.raw, nil }

func (p PreparedStart) Complete() bool { return isCompleteStatus(p.Status) }

type preparedWire struct {
	Status              string `json:"status"`
	Message             string `json:"message"`
	Error               string `json:"error"`
	PlanDigest          string `json:"planDigest"`
	RequiresDestructive bool   `json:"requiresDestructiveConfirmation"`
	CompletedAt         *int64 `json:"completedAt"`
	Storage             struct {
		Devices []string `json:"devices"`
	} `json:"storage"`
}

func parsePreparedStart(raw json.RawMessage) (PreparedStart, error) {
	var wire preparedWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return PreparedStart{}, errors.New("First-start storage device plan is invalid")
	}
	return PreparedStart{
		raw: raw, Status: wire.Status, Message: wire.Message, Error: wire.Error, PlanDigest: wire.PlanDigest,
		RequiresDestructive: wire.RequiresDestructive, Devices: wire.Storage.Devices, CompletedAt: wire.CompletedAt,
	}, nil
}

// JobStatus is a first-start job report.
type JobStatus struct {
	raw    json.RawMessage
	ID     JobID
	Status string
}

func (j JobStatus) MarshalJSON() ([]byte, error) { return j.raw, nil }

func (j JobStatus) terminal() bool {
	return j.Status == "failed" || j.Status == "cancelled" || isCompleteStatus(j.Status)
}

func isCompleteStatus(status string) bool {
	return status == "complete" || status == "complete-unverified"
}

func (j JobStatus) merge(fields ...field) (JobStatus, error) {
	raw, err := withFields(j.raw, fields...)
	if err != nil {
		return JobStatus{}, err
	}
	return JobStatus{raw: raw, ID: j.ID, Status: j.Status}, nil
}

// UpdateStatus is nas-update --status --json plus manual-recovery evidence.
type UpdateStatus struct {
	raw          json.RawMessage
	blockers     *[]blocker
	errorMessage string
}

type blocker struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (u UpdateStatus) MarshalJSON() ([]byte, error) { return u.raw, nil }

func parseUpdateStatus(raw json.RawMessage) UpdateStatus {
	var wire struct {
		Blockers *[]blocker `json:"applyBlockers"`
		Error    string     `json:"error"`
	}
	status := UpdateStatus{raw: raw}
	if json.Unmarshal(raw, &wire) == nil {
		status.blockers, status.errorMessage = wire.Blockers, wire.Error
	}
	return status
}

func (u UpdateStatus) applyAdmission() error {
	if u.blockers == nil {
		detail := "status did not report apply admission"
		if u.errorMessage != "" {
			detail = u.errorMessage
		}
		return fmt.Errorf("Update apply is unavailable: nas-update status is unavailable (%s)", detail)
	}
	if len(*u.blockers) == 0 {
		return nil
	}
	messages := ""
	for i, b := range *u.blockers {
		text := b.Message
		if text == "" {
			text = b.Code
		}
		if text == "" {
			text = "unknown blocker"
		}
		if i > 0 {
			messages += "; "
		}
		messages += text
	}
	return errors.New("Update apply is unavailable: " + messages)
}
