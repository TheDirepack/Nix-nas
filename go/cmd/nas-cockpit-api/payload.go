package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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

// @ ensures err == nil ==> admits("first-start-job-status", res)
func parseJob(id string) (res payload, err error) {
	if !inputrule.Exact(id, inputrule.LowerHex, 24) {
		return nil, errors.New("Invalid first-start job identifier")
	}
	return jobPayload{id}, nil
}

// @ ensures err == nil ==> admits("action", res)
func parseJobAction(name string) (res payload, err error) {
	if !routerule.ValidID(name) {
		return nil, errors.New("Unknown action: invalid V2 job identifier")
	}
	return jobActionPayload{name}, nil
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures err == nil ==> typeOf(res) == type[socketPayload]
func parseSocket(args []string) (res payload, err error) {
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

/*@
pred (o jsonObject) Mem() {
	acc(o, _) && forall k string :: { o[k] } k elem domain(o) ==> acc(readable(o[k]), _)
}

pred readable(b []byte) {
	forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], _)
}
@*/

// @ requires 0 < limit && limit <= maxServicesInput
// @ ensures err == nil ==> res != nil && res.Mem()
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
		res = jsonObject{}
		// @ fold res.Mem()
		return res, nil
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
// @ ensures err == nil && res != nil ==> res.Mem()
// @ decreases _
func decodeObject(data []byte) (res jsonObject, err error) {
	var object jsonObject
	err = json.Unmarshal(data, &object)
	return object, err
}

// field returns the text of one member. A decoded value is never empty.
//
// @ requires acc(o.Mem(), _)
// @ ensures ok ==> len(raw) > 0 && forall j int :: { &raw[j] } 0 <= j && j < len(raw) ==> acc(&raw[j], _)
// @ decreases
func (o jsonObject) field(name string) (raw json.RawMessage, ok bool) {
	// @ unfold acc(o.Mem(), _)
	raw, ok = o[name]
	// @ ghost if ok {
	// @ 	unfold acc(readable(raw), _)
	// @ }
	return raw, ok && len(raw) > 0
}

// @ trusted
// @ requires acc(out)
// @ ensures acc(out)
// @ decreases _
func decodeString(raw []byte, out *string) (err error) {
	return json.Unmarshal(raw, out)
}

// @ requires acc(o.Mem(), _)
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

// operationAllowed lists the operations of the actions that take one.
//
// @ pure
// @ decreases
func operationAllowed(name, operation string) bool {
	return name == "source-control" && (operation == "status" || operation == "diff" || operation == "log") ||
		name == "update-control" && (operation == "preview" || operation == "sync" || operation == "apply") ||
		name == "metrics" && (operation == "6h" || operation == "24h" || operation == "7d" || operation == "30d")
}

// @ requires name == "source-control" || name == "update-control" || name == "metrics"
// @ ensures err == nil ==> admits(name, res)
func parseOperation(name string, input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	op, err := o.requiredString("operation", 32)
	if err != nil {
		return nil, err
	}
	if !operationAllowed(name, op) {
		label := name
		if label == "update-control" {
			label = "update"
		}
		return nil, fmt.Errorf("Unsupported %s operation", label)
	}
	return operationPayload{op}, nil
}

// @ ensures err == nil ==> typeOf(res) == type[reconcilePayload]
func parseReconcile(input io.Reader) (res payload, err error) {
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
type disksPayload struct{ request string }
type diskPayload struct{ path string }
type agentsPayload struct{ revision, settings string }
type answerPayload struct {
	id      string
	approve bool
}

// presetPayload has either the source of a preset or its text.
type presetPayload struct{ source, text, reviewed string }

func (modePayload) isPayload()    {}
func (replacePayload) isPayload() {}
func (removePayload) isPayload()  {}
func (splitPayload) isPayload()   {}
func (disksPayload) isPayload()   {}
func (diskPayload) isPayload()    {}
func (agentsPayload) isPayload()  {}
func (answerPayload) isPayload()  {}
func (presetPayload) isPayload()  {}

// @ ensures err == nil ==> typeOf(res) == type[modePayload]
func parseServicesMode(input io.Reader) (res payload, err error) {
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
//
// @ ensures err == nil ==> typeOf(res) == type[replacePayload]
func parseServicesReplace(input io.Reader) (res payload, err error) {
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

// @ ensures err == nil ==> typeOf(res) == type[removePayload]
func parseServicesRemove(input io.Reader) (res payload, err error) {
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

// @ ensures err == nil ==> typeOf(res) == type[splitPayload]
func parseServicesSplit(input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	revision, err := o.requiredString("revision", 64)
	return splitPayload{revision}, err
}

// @ ensures err == nil ==> typeOf(res) == type[disksPayload]
func parseDisks(input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	request, ok := o.field("request")
	if !ok || request[0] != '{' {
		return nil, errors.New("request must be an object")
	}
	return disksPayload{string(request)}, nil
}

// @ ensures err == nil ==> typeOf(res) == type[diskPayload]
func parseDisk(input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	path, err := o.requiredString("disk", 1024)
	return diskPayload{path}, err
}

// parseAgents takes the complete settings of the agents.
//
// @ ensures err == nil ==> typeOf(res) == type[agentsPayload]
func parseAgents(input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxServicesInput)
	if err != nil {
		return nil, err
	}
	revision, err := o.requiredString("revision", 64)
	if err != nil {
		return nil, err
	}
	settings, ok := o.field("settings")
	if !ok || settings[0] != '{' {
		return nil, errors.New("settings must be an object")
	}
	return agentsPayload{revision, string(settings)}, nil
}

// @ ensures err == nil ==> typeOf(res) == type[answerPayload]
func parseAnswer(input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxJSONInput)
	if err != nil {
		return nil, err
	}
	id, err := o.requiredString("id", 32)
	if err != nil {
		return nil, err
	}
	answer, err := o.requiredString("answer", 8)
	if err == nil && answer != "approve" && answer != "deny" {
		err = errors.New("answer must be approve or deny")
	}
	return answerPayload{id, answer == "approve"}, err
}

// parsePreset takes the source of a preset or its text. An installation also
// names the review that the administrator saw.
//
// @ ensures err == nil ==> typeOf(res) == type[presetPayload]
// @ ensures err == nil && name == "preset-install" ==> res.(presetPayload).reviewed != ""
func parsePreset(name string, input io.Reader) (res payload, err error) {
	o, err := readObject(input, maxServicesInput)
	if err != nil {
		return nil, err
	}
	var request presetPayload
	if _, isText := o.field("text"); isText {
		request.text, err = o.requiredString("text", 1<<20)
	} else {
		request.source, err = o.requiredString("source", 2048)
	}
	if err != nil {
		return nil, err
	}
	if name == "preset-install" {
		if request.reviewed, err = o.requiredString("reviewed", 64); err != nil {
			return nil, err
		}
	}
	return request, nil
}

/*@
// admits ties each action to the one payload that its handler takes.
ghost
pure
decreases
func admits(name string, request payload) bool {
	return (name == "overview" || name == "operations" || name == "first-start-status" || name == "services-document" || name == "disks" || name == "database-copy" || name == "ca-certificate" || name == "update-keep" || name == "audit" || name == "agents" || name == "presets") ? typeOf(request) == type[emptyPayload] :
		name == "first-start-job-status" ? typeOf(request) == type[jobPayload] && inputrule.ExactSpec(request.(jobPayload).id, inputrule.LowerHex, 24) :
		name == "first-start-reconcile" ? typeOf(request) == type[reconcilePayload] :
		name == "action" ? typeOf(request) == type[jobActionPayload] && routerule.IDSpec(request.(jobActionPayload).name) :
		(name == "source-control" || name == "update-control" || name == "metrics") ? typeOf(request) == type[operationPayload] && operationAllowed(name, request.(operationPayload).Operation) :
		(name == "services-set" || name == "services-update") ? typeOf(request) == type[modePayload] :
		(name == "services-replace" || name == "services-review") ? typeOf(request) == type[replacePayload] :
		name == "services-remove" ? typeOf(request) == type[removePayload] :
		name == "services-split" ? typeOf(request) == type[splitPayload] :
		(name == "disks-review" || name == "disks-change") ? typeOf(request) == type[disksPayload] :
		name == "disks-stop-test" ? typeOf(request) == type[diskPayload] :
		name == "agents-set" ? typeOf(request) == type[agentsPayload] :
		name == "agents-answer" ? typeOf(request) == type[answerPayload] :
		name == "preset-review" ? typeOf(request) == type[presetPayload] :
		name == "preset-install" ? typeOf(request) == type[presetPayload] && request.(presetPayload).reviewed != "" :
		name == "serve" && typeOf(request) == type[socketPayload]
}
@*/

// parseRequest reads the payload of an allow-listed action.
//
// @ requires isAction(name)
// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires name != "serve" ==> len(args) == arity(name)
// @ ensures err == nil ==> admits(name, res)
func parseRequest(name string, args []string, stdin io.Reader) (res payload, err error) {
	switch name {
	case "first-start-job-status":
		return parseJob(args[0])
	case "action":
		return parseJobAction(args[0])
	case "serve":
		return parseSocket(args)
	case "first-start-reconcile":
		return parseReconcile(stdin)
	case "source-control", "update-control", "metrics":
		return parseOperation(name, stdin)
	case "services-set", "services-update":
		return parseServicesMode(stdin)
	case "services-replace", "services-review":
		return parseServicesReplace(stdin)
	case "services-remove":
		return parseServicesRemove(stdin)
	case "services-split":
		return parseServicesSplit(stdin)
	case "disks-review", "disks-change":
		return parseDisks(stdin)
	case "disks-stop-test":
		return parseDisk(stdin)
	case "agents-set":
		return parseAgents(stdin)
	case "agents-answer":
		return parseAnswer(stdin)
	case "preset-review", "preset-install":
		return parsePreset(name, stdin)
	}
	return emptyPayload{}, nil
}
