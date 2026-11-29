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
	workerInput() (args []string, stdin []byte)
}

type emptyPayload struct{}

func (emptyPayload) workerInput() ([]string, []byte) { return nil, nil }

type jobPayload struct{ id string }
type jobActionPayload struct{ name string }
type servicePayload struct{ id, mode string }
type socketPayload struct{ path string }

func (p jobPayload) workerInput() ([]string, []byte)       { return []string{p.id}, nil }
func (p jobActionPayload) workerInput() ([]string, []byte) { return []string{p.name}, nil }
func (p servicePayload) workerInput() ([]string, []byte)   { return []string{p.id, p.mode}, nil }
func (p socketPayload) workerInput() ([]string, []byte)    { return []string{p.path}, nil }

func parseJob(args []string, _ io.Reader) (payload, error) {
	if !jobID.MatchString(args[0]) {
		return nil, errors.New("Invalid first-start job identifier")
	}
	return jobPayload{args[0]}, nil
}

func parseJobAction(args []string, _ io.Reader) (payload, error) {
	if !serviceID.MatchString(args[0]) {
		return nil, errors.New("Unknown action: invalid V2 job identifier")
	}
	return jobActionPayload{args[0]}, nil
}

func parseService(args []string, _ io.Reader) (payload, error) {
	if !serviceID.MatchString(args[0]) {
		return nil, errors.New("Invalid Managed Services V2 service identifier")
	}
	return servicePayload{args[0], args[1]}, nil
}

func parseSocket(args []string, _ io.Reader) (payload, error) {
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

func readObject(in io.Reader) (jsonObject, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxJSONInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxJSONInput {
		return nil, errors.New("JSON request exceeds the input limit")
	}
	if len(data) == 0 {
		return jsonObject{}, nil
	}
	if !utf8.Valid(data) || !json.Valid(data) || !validSurrogates(data) {
		return nil, errors.New("Invalid JSON request")
	}
	var object jsonObject
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return nil, errors.New("JSON request must be an object")
	}
	return object, nil
}

// encoding/json replaces unpaired UTF-16 escapes. Reject them before decoding
// so an invalid password cannot silently become a different credential.
func validSurrogates(data []byte) bool {
	pendingLow := -1
	for _, match := range surrogateEscape.FindAllIndex(data, -1) {
		start, end := match[0], match[1]
		if end-start == 2 { // Escaped backslash.
			continue
		}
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

func (o jsonObject) requiredString(field string, limit int) (string, error) {
	var value string
	if raw, ok := o[field]; ok {
		if raw[0] != '"' || json.Unmarshal(raw, &value) != nil ||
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

func (p operationPayload) workerInput() ([]string, []byte)  { return nil, encodePayload(p) }
func (p reconcilePayload) workerInput() ([]string, []byte)  { return nil, encodePayload(p) }
func (p firstStartPayload) workerInput() ([]string, []byte) { return nil, encodePayload(p) }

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

func parseOperation(surface string) func([]string, io.Reader) (payload, error) {
	return func(_ []string, in io.Reader) (payload, error) {
		o, err := readObject(in)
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
}

func parseReconcile(_ []string, in io.Reader) (payload, error) {
	o, err := readObject(in)
	if err != nil {
		return nil, err
	}
	note, err := o.requiredString("note", 2048)
	return reconcilePayload{note}, err
}

func parseFirstStart(_ []string, in io.Reader) (payload, error) {
	if err := hardening.DisableDumps(); err != nil {
		return nil, fmt.Errorf("unable to disable process dumps: %w", err)
	}
	o, err := readObject(in)
	if err != nil {
		return nil, err
	}
	p := firstStartPayload{Administrator: o["administrator"], EncryptStorage: true, Devices: []string{}}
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
	if len(p.PlanDigest) != 64 || strings.Trim(p.PlanDigest, "0123456789abcdef") != "" {
		return nil, errors.New("Invalid first-start plan digest")
	}
	if raw, ok := o["devices"]; ok {
		if raw[0] != '[' || json.Unmarshal(raw, &p.Devices) != nil || len(p.Devices) > 256 {
			return nil, errors.New("devices must be a bounded list of non-empty strings")
		}
	}
	seen := make(map[string]bool, len(p.Devices))
	for _, device := range p.Devices {
		if device == "" || utf8.RuneCountInString(device) > 256 || strings.ContainsRune(device, 0) {
			return nil, errors.New("devices must be a bounded list of non-empty strings")
		}
		if seen[device] {
			return nil, errors.New("First-start devices contain duplicates")
		}
		seen[device] = true
	}
	for field, value := range map[string]*bool{
		"allowDestructiveStorage": &p.AllowDestructive,
		"confirmPasswordReapply":  &p.ConfirmPasswordReapply,
		"encryptStorage":          &p.EncryptStorage,
	} {
		if raw, ok := o[field]; ok && string(raw) != "true" && string(raw) != "false" {
			return nil, errors.New("First-start confirmation flags must be boolean")
		} else if ok {
			*value = string(raw) == "true"
		}
	}
	return p, nil
}
