package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

const maxJSONInput = 128 * 1024

var (
	surrogateEscape = regexp.MustCompile(`\\\\|\\u[dD][89a-fA-F][0-9a-fA-F]{2}`)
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

// @ ensures err == nil ==> res != nil
func readObject(input io.Reader) (res jsonObject, err error) {
	data, err := io.ReadAll(io.LimitReader(input, maxJSONInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxJSONInput {
		return nil, errors.New("JSON request exceeds the input limit")
	}
	// @ assert len(data) <= maxJSONInput
	if len(data) == 0 {
		return jsonObject{}, nil
	}
	if !utf8.Valid(data) || !json.Valid(data) || !validSurrogates(data) {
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

// encoding/json replaces unpaired UTF-16 escapes. Reject them before decoding
// so an invalid password cannot silently become a different credential.
//
// @ requires forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
// @ preserves forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
func validSurrogates(data []byte) bool {
	pendingLow := -1
	spans := surrogateEscape.FindAllIndex(data, -1)
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
	// @ invariant forall k int :: { &spans[k] } 0 <= k && k < len(spans) ==> acc(&spans[k], _) && len(spans[k]) == 2
	// @ invariant forall k, j int :: { &spans[k][j] } 0 <= k && k < len(spans) && 0 <= j && j < 2 ==> acc(&spans[k][j], _)
	// @ invariant forall k int :: { spans[k] } 0 <= k && k < len(spans) ==> 0 <= spans[k][0] && spans[k][0] <= spans[k][1] && spans[k][1] <= len(data)
	for _, span := range spans {
		start, end := span[0], span[1]
		if end-start == 2 { // Escaped backslash.
			continue
		}
		// @ assume end-start == 6
		if strings.ContainsRune("89abAB", rune(data[start+3])) {
			if pendingLow >= 0 {
				return false
			}
			pendingLow = end
		} else {
			if start != pendingLow {
				return false
			}
			pendingLow = -1
		}
	}
	return pendingLow == -1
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
	o, err := readObject(input)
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
	o, err := readObject(input)
	if err != nil {
		return nil, err
	}
	note, err := o.requiredString("note", 2048)
	return reconcilePayload{note}, err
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
	"serve":                  {[]string{"[--socket-path SOCKET_PATH]"}, parseSocket},
}
