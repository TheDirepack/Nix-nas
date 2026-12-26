package editor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/history"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func Inspect(path, schemaPath string) (map[string]any, error) {
	snapshot, err := desiredstate.Read(path)
	if err != nil {
		return nil, fmt.Errorf("unable to read the desired authority: %w", err)
	}
	schema, err := compiler.ReadSchema(schemaPath)
	if err != nil {
		return nil, err
	}
	if _, err := appspec.LoadSchema(bytes.NewReader(schema)); err != nil {
		return nil, err
	}
	files := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(snapshot.Files)) {
		file := map[string]any{"application": strings.TrimSuffix(name, ".yaml"), "yaml": string(snapshot.Files[name])}
		// The editor can repair a broken file only if it can open it.
		if content, err := appspec.Parse(snapshot.Files[name]); err != nil {
			file["error"] = err.Error()
		} else {
			file["document"] = editableDocument(content)
		}
		files = append(files, file)
	}
	result := map[string]any{"ok": true, "authority": path, "revision": snapshot.Revision(), "split": snapshot.Split,
		"files": files, "ignored": snapshot.Ignored, "schema": json.RawMessage(schema)}
	if document, err := snapshot.Document(); err != nil {
		result["error"] = err.Error()
	} else {
		result["document"] = editableDocument(document)
	}
	if !snapshot.Split {
		result["yaml"] = files[0]["yaml"]
	}
	return result, nil
}

// editableDocument keeps non-default retired settings so an operator can correct them.
func editableDocument(document map[string]any) map[string]any {
	if migrated, err := appspec.RetireBackupRemote(document); err == nil {
		return migrated
	}
	return document
}

type Object = map[string]any

func statusMap(value any) Object {
	result, _ := value.(Object)
	return result
}

func statusList(value any) []any {
	result, _ := value.([]any)
	return result
}

func String(value any, fallback string) string {
	if s, ok := value.(string); ok {
		return s
	}
	return fallback
}

func desiredMode(service Object) string {
	if service["enabled"] == false {
		return "off"
	}
	if statusMap(service["workload"])["activation"] == "on-demand" {
		return "on-demand"
	}
	return "always"
}

func allowedModes(service Object) []string {
	workload := statusMap(service["workload"])
	idleSecondsValue := workload["idleSeconds"]
	idle, ok := idleSecondsValue.(json.Number)
	if ok && workload["kind"] == "daemon" {
		if seconds, err := idle.Int64(); err == nil && seconds > 0 {
			return []string{"off", "on-demand", "always"}
		}
	}
	return []string{"off", "always"}
}

func subsetEqual(actual, desired any) bool {
	if expected, ok := desired.(Object); ok {
		provided := statusMap(actual)
		if provided == nil {
			return false
		}
		for key, value := range expected {
			got, present := provided[key]
			if !present || !subsetEqual(got, value) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(actual, desired)
}

func nativeOwnerUnit(id string, runtime, workload Object) string {
	if workload["kind"] == "session" {
		return "nas-v2-session-" + id + ".target"
	}
	switch runtime["type"] {
	case "systemd":
		return String(runtime["unit"], "")
	case "compose":
		return "nas-v2-" + id + ".target"
	default:
		return "nas-v2-" + id + ".service"
	}
}

// withoutSignIn drops the credential that the compiler adds for a sign-in. No
// other credential has a dot in its ID.
func withoutSignIn(service Object) Object {
	credentials := statusList(service["credentials"])
	if credentials == nil {
		return service
	}
	result := maps.Clone(service)
	result["credentials"] = slices.DeleteFunc(slices.Clone(credentials), func(attachment any) bool {
		return strings.Contains(String(statusMap(attachment)["credential"], ""), ".")
	})
	return result
}

// withoutDevices drops the GPU requests, which the compiler replaces by the
// devices of this appliance.
func withoutDevices(service Object) Object {
	result := maps.Clone(service)
	if resources := maps.Clone(statusMap(service["resources"])); resources != nil {
		delete(resources, "accelerators")
		result["resources"] = resources
	}
	return result
}

func serviceStatusUnits(id string, desired, active, metadata Object) []Object {
	if active == nil || !subsetEqual(withoutSignIn(active), withoutDevices(desired)) || metadata == nil {
		return nil
	}
	runtime, workload := statusMap(active["runtime"]), statusMap(active["workload"])
	owner := nativeOwnerUnit(id, runtime, workload)
	if _, err := syspath.NewUnit(owner); err != nil || metadata["ownerUnit"] != owner ||
		metadata["type"] != runtime["type"] || metadata["managed"] != active["managed"] {
		return nil
	}
	units := []Object{{"unit": owner, "role": RoleOwner}}
	if workload["kind"] == "job" {
		for index := range statusList(workload["schedules"]) {
			units = append(units, Object{"unit": fmt.Sprintf("nas-v2-timer-%s-%d.timer", id, index), "role": roleSchedule})
		}
	}
	if desiredMode(active) == "on-demand" {
		for _, route := range slices.Sorted(maps.Keys(statusMap(active["routes"]))) {
			if name, err := appmodel.ActivationName(id, route); err == nil {
				units = append(units, Object{"unit": "nas-v2-activate-" + name + ".socket", "role": RoleActivation})
			}
		}
	}
	if active["readiness"] != nil {
		units = append(units, Object{"unit": appmodel.ReadinessUnit(id), "role": RoleReadiness})
	}
	return units
}

// ReadEffective returns the generated state at path and the revision of the
// desired state that it was compiled from, or nothing if it is not readable.
func ReadEffective(path string) (Object, string) {
	if path == "" {
		return nil, ""
	}
	file, err := os.Open(path) // #nosec G304 G703 -- caller explicitly selects the generated effective state
	if err != nil {
		return nil, ""
	}
	defer file.Close()
	var value Object
	decoder := json.NewDecoder(io.LimitReader(file, 64<<20))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF || value["schemaVersion"] != json.Number("3") {
		return nil, ""
	}
	return value, String(statusMap(value["provenance"])["desiredSha256"], "")
}

func effectiveStatus(value, desiredServices Object) (Object, Object) {
	services := statusMap(value["services"])
	runtimes := statusMap(statusMap(value["derived"])["runtime"])
	want := slices.Sorted(maps.Keys(desiredServices))
	if !slices.Equal(want, slices.Sorted(maps.Keys(services))) || !slices.Equal(want, slices.Sorted(maps.Keys(runtimes))) {
		return nil, nil
	}
	return services, runtimes
}

// Credential is a credential that an application cannot start without.
type Credential struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	// Problem says why the application cannot use it now.
	Problem string `json:"problem,omitempty"`
}

func requiredCredentials(service, credentials Object) []*Credential {
	found := []*Credential{}
	for _, value := range statusList(service["credentials"]) {
		id := String(statusMap(value)["credential"], "")
		entry := statusMap(credentials[id])
		if entry != nil && entry["required"] != false {
			found = append(found, &Credential{ID: id, Path: String(entry["path"], "")})
		}
	}
	return found
}

func Status(path, schemaPath, effectivePath string) (map[string]any, error) {
	snapshot, err := desiredstate.Read(path)
	if err != nil {
		return nil, fmt.Errorf("unable to read the desired authority: %w", err)
	}
	document, broken := snapshot.Document()
	if broken != nil {
		// The other applications keep their rows while one file is repaired.
		readable := snapshot
		readable.Files = maps.Clone(snapshot.Files)
		maps.DeleteFunc(readable.Files, func(_ string, content []byte) bool {
			_, err := appspec.Parse(content)
			return err != nil
		})
		if document, err = readable.Document(); err != nil || len(readable.Files) == 0 {
			return nil, broken
		}
	}
	services := statusMap(document["services"])
	if services == nil {
		return nil, errors.New("managed services authority is missing its services mapping")
	}
	schema, err := compiler.LoadSchema(schemaPath)
	if err != nil {
		return nil, err
	}
	document, err = appspec.RetireBackupRemote(document)
	if err != nil {
		return nil, err
	}
	normalized, err := schema.Normalize(document)
	if err != nil {
		return nil, fmt.Errorf("managed services authority is structurally invalid: %w", err)
	}
	// Match JSON numeric representations, including the compiler's integer defaults.
	converted, err := json.Marshal(normalized["services"])
	if err != nil {
		return nil, err
	}
	var expected Object
	decoder := json.NewDecoder(bytes.NewReader(converted))
	decoder.UseNumber()
	if err := decoder.Decode(&expected); err != nil {
		return nil, err
	}
	generated, published := ReadEffective(effectivePath)
	var active, runtime Object
	if published == snapshot.Revision() {
		active, runtime = effectiveStatus(generated, expected)
	}
	rows := []Object{}
	for _, id := range slices.Sorted(maps.Keys(services)) {
		service, running := statusMap(services[id]), statusMap(active[id])
		units := serviceStatusUnits(id, statusMap(expected[id]), running, statusMap(runtime[id]))
		verified := units != nil
		var mode any
		var enabled bool
		workload := statusMap(service["workload"])
		if verified {
			mode = desiredMode(running)
			enabled = running["enabled"] == true
			workload = statusMap(running["workload"])
		} else {
			units = []Object{}
		}
		rows = append(rows, Object{
			"id": id, "label": String(service["name"], id),
			"description": String(service["description"], ""), "requestedMode": desiredMode(service),
			"effectiveMode": mode, "effective": enabled, "available": verified, "runtimeAvailable": verified,
			"verified": verified, "managed": service["managed"] != false, "workloadKind": workload["kind"],
			"allowedModes": allowedModes(service), "idleSeconds": workload["idleSeconds"], "units": units,
			"credentials": requiredCredentials(statusMap(expected[id]), statusMap(normalized["credentials"])),
		})
	}
	result := map[string]any{"ok": true, "schemaVersion": document["schemaVersion"], "authority": path, "services": rows,
		"revisions": map[string]any{"desired": snapshot.Revision(), "published": history.NullRevision(published)}}
	if broken != nil {
		result["error"] = broken.Error()
	}
	return result, nil
}

// The units of an application by what they do for it.
const (
	RoleOwner      = "owner"
	roleSchedule   = "schedule"
	RoleContainer  = "container"
	RoleActivation = "activation"
	RoleReadiness  = "readiness"
)
