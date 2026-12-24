package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

const (
	maxJSONInput = 128 * 1024
	// The V2 desired state may be 16 MiB, and JSON escapes its line ends.
	maxServicesInput = 34 << 20
)

type payload interface {
	isPayload()
}

type emptyPayload struct{}

func (emptyPayload) isPayload() {}

type jobPayload struct{ id string }
type jobActionPayload struct{ name string }
type socketPayload struct{ path string }

func (jobPayload) isPayload()       {}
func (jobActionPayload) isPayload() {}
func (socketPayload) isPayload()    {}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires len(args) == 1
// @ ensures err == nil ==> res != nil
func parseJob(args []string, _ io.Reader) (res payload, err error) {
	if !inputrule.Exact(args[0], inputrule.LowerHex, 24) {
		return nil, errors.New("Invalid first-start job identifier")
	}
	return jobPayload{args[0]}, nil
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires len(args) == 1
// @ ensures err == nil ==> res != nil
func parseJobAction(args []string, _ io.Reader) (res payload, err error) {
	if !routerule.ValidID(args[0]) {
		return nil, errors.New("Unknown action: invalid V2 job identifier")
	}
	return jobActionPayload{args[0]}, nil
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures err == nil ==> res != nil
func parseSocket(args []string, _ io.Reader) (res payload, err error) {
	if len(args) != 0 {
		return socketPayload{args[0]}, nil
	}
	path, ok := os.LookupEnv("NAS_SETUP_SOCKET")
	if !ok {
		path = "/run/nas-setup-api/setup.sock"
	}
	return socketPayload{path}, nil
}

type jsonObject map[string]json.RawMessage

// @ requires 0 < limit && limit <= maxServicesInput
// @ ensures err == nil ==> res != nil
func readObject(input io.Reader, limit int) (res jsonObject, err error) {
	data, err := io.ReadAll(io.LimitReader(input, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("JSON request exceeds the input limit")
	}
	// @ assert len(data) <= limit
	if len(data) == 0 {
		return jsonObject{}, nil
	}
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, errors.New("Invalid JSON request")
	}
	object, err := decodeObject(data)
	if err != nil || object == nil {
		return nil, errors.New("JSON request must be an object")
	}
	return object, nil
}

// @ trusted
// @ decreases _
func decodeObject(data []byte) (res jsonObject, err error) {
	var object jsonObject
	err = json.Unmarshal(data, &object)
	return object, err
}

// @ trusted
// @ ensures len(raw) > 0 ==> ok
// @ ensures ok ==> len(raw) > 0 && forall j int :: { &raw[j] } 0 <= j && j < len(raw) ==> acc(&raw[j], _)
// @ decreases _
func (o jsonObject) field(name string) (raw json.RawMessage, ok bool) {
	raw, ok = o[name]
	return raw, ok
}

// @ trusted
// @ requires acc(out)
// @ ensures acc(out)
// @ decreases _
func decodeString(raw []byte, out *string) (err error) {
	return json.Unmarshal(raw, out)
}

// @ ensures err == nil ==> res != ""
func (o jsonObject) requiredString(field string, limit int) (res string, err error) {
	var value /*@@@*/ string
	if raw, ok := o.field(field); ok {
		if raw[0] != '"' || decodeString(raw, &value) != nil ||
			utf8.RuneCountInString(value) > limit || strings.ContainsRune(value, 0) {
			return "", fmt.Errorf("%s must be a string no longer than %d characters", field, limit)
		}
	}
	if value == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	return value, nil
}

type operationPayload struct {
	Operation string `json:"operation"`
}

type reconcilePayload struct {
	Note string `json:"note"`
}

func (operationPayload) isPayload() {}
func (reconcilePayload) isPayload() {}

func parseSourceControl(_ []string, input io.Reader) (payload, error) {
	return parseOperation("source-control", input)
}

func parseUpdateControl(_ []string, input io.Reader) (payload, error) {
	return parseOperation("update", input)
}

func parseOperation(surface string, input io.Reader) (payload, error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	op, err := o.requiredString("operation", 32)
	if err != nil {
		return nil, err
	}
	allowed := []string{"status", "diff", "log"}
	if surface == "update" {
		allowed = []string{"preview", "sync", "apply"}
	}
	if !slices.Contains(allowed, op) {
		return nil, fmt.Errorf("Unsupported %s operation", surface)
	}
	return operationPayload{op}, nil
}

func parseReconcile(_ []string, input io.Reader) (payload, error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	note, err := o.requiredString("note", 2048)
	return reconcilePayload{note}, err
}

type modePayload struct{ service, mode string }
type replacePayload struct {
	revision, application, content string
	json                           bool
}
type removePayload struct{ revision, application string }
type splitPayload struct{ revision string }

func (modePayload) isPayload()    {}
func (replacePayload) isPayload() {}
func (removePayload) isPayload()  {}
func (splitPayload) isPayload()   {}

func parseServicesMode(_ []string, input io.Reader) (payload, error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	service, err := o.requiredString("service", 64)
	if err != nil {
		return nil, err
	}
	mode, err := o.requiredString("mode", 16)
	return modePayload{service, mode}, err
}

// parseServicesReplace takes the text of an application file as yaml, or its
// values as document. Without an application, the request replaces everything.
func parseServicesReplace(_ []string, input io.Reader) (payload, error) {
	o, err := readObject(input, maxServicesInput)
	if err != nil {
		return nil, err
	}
	var request replacePayload
	if request.revision, err = o.requiredString("revision", 64); err != nil {
		return nil, err
	}
	if _, named := o.field("application"); named {
		if request.application, err = o.requiredString("application", 64); err != nil {
			return nil, err
		}
	}
	document, isJSON := o.field("document")
	if _, isYAML := o.field("yaml"); isYAML == isJSON {
		return nil, errors.New("Send either yaml or document")
	}
	if !isJSON {
		request.content, err = o.requiredString("yaml", maxServicesInput)
		return request, err
	}
	if document[0] != '{' {
		return nil, errors.New("document must be an object")
	}
	request.content, request.json = string(document), true
	return request, nil
}

func parseServicesRemove(_ []string, input io.Reader) (payload, error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	revision, err := o.requiredString("revision", 64)
	if err != nil {
		return nil, err
	}
	application, err := o.requiredString("application", 64)
	return removePayload{revision, application}, err
}

func parseServicesSplit(_ []string, input io.Reader) (payload, error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	revision, err := o.requiredString("revision", 64)
	return splitPayload{revision}, err
}

var actions = map[string]action{
	"overview":               {},
	"operations":             {},
	"first-start-status":     {},
	"first-start-job-status": {[]string{"job_id"}, parseJob},
	"first-start-reconcile":  {parse: parseReconcile},
	"action":                 {[]string{"name"}, parseJobAction},
	"source-control":         {parse: parseSourceControl},
	"update-control":         {parse: parseUpdateControl},
	"services-document":      {},
	"services-set":           {parse: parseServicesMode},
	"services-replace":       {parse: parseServicesReplace},
	"services-review":        {parse: parseServicesReplace},
	"services-remove":        {parse: parseServicesRemove},
	"services-split":         {parse: parseServicesSplit},
	"serve":                  {[]string{"[--socket-path SOCKET_PATH]"}, parseSocket},
}
