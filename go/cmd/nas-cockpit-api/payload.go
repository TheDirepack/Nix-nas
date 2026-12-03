package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
)

const maxJSONInput = 128 * 1024

var (
	jobID           = regexp.MustCompile("^[0-9a-f]{24}$")
	serviceID       = regexp.MustCompile("^[a-z][a-z0-9-]{0,63}$")
	surrogateEscape = regexp.MustCompile(`\\\\|\\u[dD][89a-fA-F][0-9a-fA-F]{2}`)
)

type payload interface {
	// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
	workerInput() (args []string, stdin []byte)
}

type emptyPayload struct{}

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (emptyPayload) workerInput() (args []string, stdin []byte) { return nil, nil }

type jobPayload struct{ id string }
type jobActionPayload struct{ name string }
type servicePayload struct{ id, mode string }
type socketPayload struct{ path string }

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p jobPayload) workerInput() (args []string, stdin []byte) { return []string{p.id}, nil }

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p jobActionPayload) workerInput() (args []string, stdin []byte) {
	return []string{p.name}, nil
}

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p servicePayload) workerInput() (args []string, stdin []byte) {
	return []string{p.id, p.mode}, nil
}

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p socketPayload) workerInput() (args []string, stdin []byte) { return []string{p.path}, nil }

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires len(args) == 1
// @ ensures err == nil ==> res != nil
func parseJob(args []string, _ io.Reader) (res payload, err error) {
	if !jobID.MatchString(args[0]) {
		return nil, errors.New("Invalid first-start job identifier")
	}
	return jobPayload{args[0]}, nil
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires len(args) == 1
// @ ensures err == nil ==> res != nil
func parseJobAction(args []string, _ io.Reader) (res payload, err error) {
	if !serviceID.MatchString(args[0]) {
		return nil, errors.New("Unknown action: invalid V2 job identifier")
	}
	return jobActionPayload{args[0]}, nil
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires len(args) == 2
// @ ensures err == nil ==> res != nil
func parseService(args []string, _ io.Reader) (res payload, err error) {
	if !serviceID.MatchString(args[0]) {
		return nil, errors.New("Invalid Managed Services V2 service identifier")
	}
	return servicePayload{args[0], args[1]}, nil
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

// @ requires secretInput ==> acc(hardening.DumpsDisabled(), _)
// @ ensures err == nil ==> res != nil
func readObject(input io.Reader /*@, ghost secretInput bool @*/) (res jsonObject, err error) {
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
// @ ensures acc(out) && (err == nil ==> forall j int :: { &(*out)[j] } 0 <= j && j < len(*out) ==> acc(&(*out)[j]))
// @ decreases _
func decodeStrings(raw []byte, out *[]string) (err error) {
	return json.Unmarshal(raw, out)
}

// @ trusted
// @ requires acc(out)
// @ ensures acc(out)
// @ decreases _
func decodeString(raw []byte, out *string) (err error) {
	return json.Unmarshal(raw, out)
}

// @ ensures res ==> forall j int :: { s[j] } 0 <= j && j < len(s) ==> '0' <= s[j] && s[j] <= '9' || 'a' <= s[j] && s[j] <= 'f'
// @ decreases
func lowerHex(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> '0' <= s[j] && s[j] <= '9' || 'a' <= s[j] && s[j] <= 'f'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !('0' <= s[i] && s[i] <= '9' || 'a' <= s[i] && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// encoding/json replaces unpaired UTF-16 escapes. Reject them before decoding
// so an invalid password cannot silently become a different credential.
//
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

// The setup worker owns the administrator credential schema and validation.
type firstStartPayload struct {
	Password               string          `json:"password"`
	Administrator          json.RawMessage `json:"administrator"`
	PlanDigest             string          `json:"planDigest"`
	Devices                []string        `json:"devices"`
	AllowDestructive       bool            `json:"allowDestructiveStorage"`
	ConfirmPasswordReapply bool            `json:"confirmPasswordReapply"`
	EncryptStorage         bool            `json:"encryptStorage"`
}

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p operationPayload) workerInput() (args []string, stdin []byte) {
	return nil, encodePayload(p)
}

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p reconcilePayload) workerInput() (args []string, stdin []byte) {
	return nil, encodePayload(p)
}

// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j])
func (p firstStartPayload) workerInput() (args []string, stdin []byte) {
	return nil, encodePayload(p)
}

// @ trusted
// @ decreases _
func encodePayload(request payload) []byte {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	// Only encodable field types and previously validated JSON reach this encoder.
	if err := encoder.Encode(request); err != nil {
		panic(err)
	}
	return body.Bytes()
}

func parseSourceControl(_ []string, input io.Reader) (payload, error) {
	return parseOperation("source-control", input)
}

func parseUpdateControl(_ []string, input io.Reader) (payload, error) {
	return parseOperation("update", input)
}

func parseOperation(surface string, input io.Reader) (payload, error) {
	o, err := readObject(input /*@, false @*/)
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
	o, err := readObject(input /*@, false @*/)
	if err != nil {
		return nil, err
	}
	note, err := o.requiredString("note", 2048)
	return reconcilePayload{note}, err
}

// @ ensures err == nil ==> res != nil
func parseFirstStart(_ []string, input io.Reader) (res payload, err error) {
	if err := hardening.DisableDumps(); err != nil {
		return nil, fmt.Errorf("unable to disable process dumps: %w", err)
	}
	o, err := readObject(input /*@, true @*/)
	if err != nil {
		return nil, err
	}
	administrator, _ := o.field("administrator")
	p /*@@@*/ := firstStartPayload{Administrator: administrator, EncryptStorage: true, Devices: []string{}}
	p.Password, err = o.requiredString("password", 4096)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(p.Password, "\r\n") {
		return nil, errors.New("KeePassXC database password must be a single line")
	}
	p.PlanDigest, err = o.requiredString("planDigest", 64)
	if err != nil {
		return nil, err
	}
	if len(p.PlanDigest) != 64 || !lowerHex(p.PlanDigest) {
		return nil, errors.New("Invalid first-start plan digest")
	}
	// @ assert len(p.PlanDigest) == 64
	if raw, ok := o.field("devices"); ok {
		if raw[0] != '[' || decodeStrings(raw, &p.Devices) != nil || len(p.Devices) > 256 {
			return nil, errors.New("devices must be a bounded list of non-empty strings")
		}
	}
	devices := p.Devices
	seen := make(map[string]bool, len(devices))
	// @ invariant acc(seen)
	// @ invariant forall j int :: { &devices[j] } 0 <= j && j < len(devices) ==> acc(&devices[j], 1/2)
	// @ invariant len(devices) > 0 ==> 0 <= i0 && i0 <= len(devices)
	// @ invariant len(devices) > 0 ==> forall j int :: { devices[j] } 0 <= j && j < i0 ==> devices[j] != "" && devices[j] elem domain(seen)
	for _, device := range devices /*@ with i0 @*/ {
		if device == "" || utf8.RuneCountInString(device) > 256 || strings.ContainsRune(device, 0) {
			return nil, errors.New("devices must be a bounded list of non-empty strings")
		}
		if seen[device] {
			return nil, errors.New("First-start devices contain duplicates")
		}
		seen[device] = true
	}
	if err /*@, ok0, raw0 @*/ := boolFlag(o, "allowDestructiveStorage", &p.AllowDestructive); err != nil {
		return nil, err
	}
	if err /*@, ok1, raw1 @*/ := boolFlag(o, "confirmPasswordReapply", &p.ConfirmPasswordReapply); err != nil {
		return nil, err
	}
	if err /*@, ok2, raw2 @*/ := boolFlag(o, "encryptStorage", &p.EncryptStorage); err != nil {
		return nil, err
	}
	return p, nil
}

// @ requires acc(value)
// @ ensures acc(value)
// @ ensures err == nil ==> *value == old(*value) || *value == (gRaw == "true")
// @ ensures err == nil && gOK ==> (gRaw == "true" || gRaw == "false") && *value == (gRaw == "true")
func boolFlag(o jsonObject, field string, value *bool) (err error /*@, ghost gOK bool, ghost gRaw string @*/) {
	raw, ok := o.field(field)
	if ok && string(raw) != "true" && string(raw) != "false" {
		return errors.New("First-start confirmation flags must be boolean") /*@, ok, string(raw) @*/
	} else if ok {
		*value = string(raw) == "true"
		return nil /*@, ok, string(raw) @*/
	}
	return nil /*@, ok, "" @*/
}

var actions = map[string]action{
	"overview":               {},
	"operations":             {},
	"first-start-status":     {},
	"first-start-job-status": {[]string{"job_id"}, parseJob},
	"first-start":            {parse: parseFirstStart},
	"first-start-reconcile":  {parse: parseReconcile},
	"action":                 {[]string{"name"}, parseJobAction},
	"managed-service":        {[]string{"service", "{off,on-demand,always}"}, parseService},
	"source-control":         {parse: parseSourceControl},
	"update-control":         {parse: parseUpdateControl},
	"serve":                  {[]string{"[--socket-path SOCKET_PATH]"}, parseSocket},
}
