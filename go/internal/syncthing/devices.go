// Package syncthing validates Syncthing devices stored in Authentik user
// attributes.
//
// Authentik is the only user-editable settings authority. The reconciler
// reads attributes.nasSyncthingDevices and translates only the
// appliance-owned nas-* folders and devices into Syncthing.
package syncthing

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// Limits on one user's device records.
const (
	MaxDeviceName     = 128
	MaxAddresses      = 32
	MaxAddressLength  = 512
	maxDeviceIDLength = 128
)

// MaxDevicesPerUser bounds devices per user (NAS_MAX_SYNCTHING_DEVICES_PER_USER,
// minimum 1, default 32), read when the process starts.
//
// @ mayInit
func maxDevicesPerUser() int {
	if raw, ok := os.LookupEnv("NAS_MAX_SYNCTHING_DEVICES_PER_USER"); ok {
		if n, err := strconv.Atoi(raw); err == nil {
			return max(1, n)
		}
	}
	return 32
}

var MaxDevicesPerUser = maxDevicesPerUser()

// DeviceError reports an invalid user-supplied Syncthing device record.
type DeviceError struct{ Msg string }

// Error returns the message.
func (e *DeviceError) Error() string { return e.Msg }

func deviceErrorf(format string, args ...any) error {
	return &DeviceError{Msg: fmt.Sprintf(format, args...)}
}

// Device is the narrow Syncthing device object managed by the appliance.
type Device struct {
	DeviceID          string   `json:"deviceID"`
	Name              string   `json:"name"`
	Addresses         []string `json:"addresses"`
	AutoAcceptFolders bool     `json:"autoAcceptFolders"`
}

func text(value any, label string, maximum int) (string, error) {
	str, ok := value.(string)
	if !ok {
		return "", deviceErrorf("%s must be a string", label)
	}
	result := nascommon.PyStrip(str)
	if n := utf8.RuneCountInString(result); n == 0 || n > maximum {
		return "", deviceErrorf("%s must be between 1 and %d characters", label, maximum)
	}
	if !inputrule.Line(result) {
		return "", deviceErrorf("%s contains control characters", label)
	}
	return result, nil
}

func asMapping(v any) (map[string]any, bool) {
	if m, ok := v.(map[string]any); ok {
		return m, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Map || rv.Type().Key().Kind() != reflect.String {
		return nil, false
	}
	out := make(map[string]any, rv.Len())
	for iter := rv.MapRange(); iter.Next(); {
		out[iter.Key().String()] = iter.Value().Interface()
	}
	return out, true
}

func asList(v any) ([]any, bool) {
	if l, ok := v.([]any); ok {
		return l, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice || rv.Type().Elem().Kind() == reflect.Uint8 {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

const deviceAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// checked verifies the check character that ends each quarter of a device ID.
// Syncthing refuses a mistyped ID, and with it every later change of the run.
func checked(deviceID string) bool {
	characters := strings.ReplaceAll(deviceID, "-", "")
	for quarter := range slices.Chunk([]byte(characters), 14) {
		sum, factor := 0, 1
		for _, c := range quarter[:len(quarter)-1] {
			product := factor * strings.IndexByte(deviceAlphabet, c)
			sum += product/32 + product%32
			factor = 3 - factor
		}
		if quarter[len(quarter)-1] != deviceAlphabet[(32-sum%32)%32] {
			return false
		}
	}
	return true
}

// NormalizeDevice validates raw, either a JSON object string or a decoded
// object, and returns the narrow device shape. "deviceID" takes precedence
// over the legacy "id" key even when empty.
func NormalizeDevice(raw any) (Device, error) {
	value := raw
	if encoded, ok := raw.(string); ok {
		decoded, err := nascommon.JSONLoads(encoded)
		if err != nil {
			return Device{}, deviceErrorf("Syncthing device attribute must contain JSON")
		}
		if _, isString := decoded.(string); isString {
			return Device{}, deviceErrorf("Syncthing device is a JSON-encoded string; remove the extra quoting and store a JSON object")
		}
		value = decoded
	}
	object, ok := asMapping(value)
	if !ok {
		return Device{}, deviceErrorf("Syncthing device must be a JSON object")
	}

	rawID, present := object["deviceID"]
	if !present {
		if rawID, present = object["id"]; !present {
			return Device{}, deviceErrorf("Device ID is required")
		}
	}
	deviceID, err := text(rawID, "Device ID", maxDeviceIDLength)
	if err != nil {
		return Device{}, err
	}
	deviceID = strings.ToUpper(deviceID)
	if !identityrule.ValidDevice(deviceID) || !checked(deviceID) {
		return Device{}, deviceErrorf("Device ID is not a valid Syncthing device ID")
	}
	rawName := object["name"]
	if !nascommon.Truthy(rawName) {
		rawName = deviceID[:7]
	}
	name, err := text(rawName, "Device name", MaxDeviceName)
	if err != nil {
		return Device{}, err
	}

	var rawAddresses []any
	if present, ok := object["addresses"]; !ok {
		rawAddresses = []any{"dynamic"}
	} else if rawAddresses, ok = asList(present); !ok {
		rawAddresses = nil
	}
	if len(rawAddresses) == 0 || len(rawAddresses) > MaxAddresses {
		return Device{}, deviceErrorf("Addresses must be a non-empty array with at most %d entries", MaxAddresses)
	}
	addresses := make([]string, 0, len(rawAddresses))
	for _, rawAddress := range rawAddresses {
		address, err := text(rawAddress, "Device address", MaxAddressLength)
		if err != nil {
			return Device{}, err
		}
		address = strings.ToLower(address)
		if !identityrule.DialAddress(address) {
			return Device{}, deviceErrorf("Device address must be \"dynamic\" or a tcp:// or quic:// address of another machine")
		}
		if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	return Device{DeviceID: deviceID, Name: name, Addresses: addresses}, nil
}

// ExpandAttributeValues expands Authentik prompt values into individual
// device definitions (objects or JSON-object strings). A value may be an
// object, a list of objects/strings, or text holding a JSON object, a JSON
// array, or newline-delimited objects. Invalid primitives fail loudly so an
// editing error cannot silently disable a user's backup. Decode numbers as
// json.Number so integers and floats are distinguished in messages.
func ExpandAttributeValues(values []any) ([]any, error) {
	expanded := []any{}
	appendItem := func(item any, context string) error {
		if _, ok := asMapping(item); ok {
			expanded = append(expanded, item)
		} else if _, ok := item.(string); ok {
			expanded = append(expanded, item)
		} else {
			return deviceErrorf("%s must contain only JSON objects or JSON-object strings; got %s", context, nascommon.TypeName(item))
		}
		return nil
	}
	for index, value := range values {
		context := fmt.Sprintf("Syncthing device attribute value %d", index+1)
		if _, ok := asMapping(value); ok {
			expanded = append(expanded, value)
			continue
		}
		if list, ok := asList(value); ok {
			for i, item := range list {
				if err := appendItem(item, fmt.Sprintf("%s, list item %d", context, i+1)); err != nil {
					return nil, err
				}
			}
			continue
		}
		if value == nil {
			return nil, deviceErrorf("%s cannot be null; use an empty list to remove all devices", context)
		}
		str, ok := value.(string)
		if !ok {
			return nil, deviceErrorf("%s must be a JSON object, array, or string; got %s", context, nascommon.TypeName(value))
		}
		if nascommon.PyStrip(str) == "" {
			continue
		}
		trimmed := nascommon.PyStrip(str)
		decoded, err := nascommon.JSONLoads(trimmed)
		if err != nil {
			var lines []string
			for _, line := range nascommon.PySplitLines(trimmed) {
				if line = nascommon.PyStrip(line); line != "" {
					lines = append(lines, line)
				}
			}
			if len(lines) <= 1 {
				expanded = append(expanded, trimmed)
			} else {
				for _, line := range lines {
					expanded = append(expanded, line)
				}
			}
			continue
		}
		if _, ok := asMapping(decoded); ok {
			expanded = append(expanded, decoded)
		} else if list, ok := asList(decoded); ok {
			for i, item := range list {
				if err := appendItem(item, fmt.Sprintf("%s, JSON array item %d", context, i+1)); err != nil {
					return nil, err
				}
			}
		} else if _, ok := decoded.(string); ok {
			return nil, deviceErrorf("%s is a JSON-encoded string; remove the extra quoting and store an object or array", context)
		} else {
			return nil, deviceErrorf("%s decoded to %s; expected a JSON object or array", context, nascommon.TypeName(decoded))
		}
	}
	return expanded, nil
}

// NormalizeDevices expands and validates attribute values, rejects duplicate
// device IDs and more than MaxDevicesPerUser devices, and returns the devices
// sorted by case-folded name then device ID.
func NormalizeDevices(values []any) ([]Device, error) {
	expanded, err := ExpandAttributeValues(values)
	if err != nil {
		return nil, err
	}
	if len(expanded) > MaxDevicesPerUser {
		return nil, deviceErrorf("At most %d devices may be configured per user", MaxDevicesPerUser)
	}
	output := make([]Device, 0, len(expanded))
	seen := map[string]struct{}{}
	for _, raw := range expanded {
		device, err := NormalizeDevice(raw)
		if err != nil {
			return nil, err
		}
		if _, repeated := seen[device.DeviceID]; repeated {
			return nil, deviceErrorf("Device %s is listed more than once", device.DeviceID)
		}
		seen[device.DeviceID] = struct{}{}
		output = append(output, device)
	}
	caser := cases.Fold()
	sort.SliceStable(output, func(i, j int) bool {
		a, b := caser.String(output[i].Name), caser.String(output[j].Name)
		if a != b {
			return a < b
		}
		return output[i].DeviceID < output[j].DeviceID
	})
	return output, nil
}
