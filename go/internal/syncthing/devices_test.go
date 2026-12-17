package syncthing

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
)

const deviceA = "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH"

type obj = map[string]any

func wantDeviceError(t *testing.T, err error, substr string) {
	t.Helper()
	var de *DeviceError
	if !errors.As(err, &de) || !strings.Contains(err.Error(), substr) {
		t.Fatalf("want DeviceError containing %q, got %v", substr, err)
	}
}

func jsonString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func decode(t *testing.T, text string) any {
	t.Helper()
	var v any
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLegacyIDIsNormalizedToNarrowOwnedShape(t *testing.T) {
	value, err := NormalizeDevice(obj{"id": strings.ToLower(deviceA), "name": "Laptop", "addresses": []any{"dynamic", "dynamic"}})
	if err != nil {
		t.Fatal(err)
	}
	want := Device{DeviceID: deviceA, Name: "Laptop", Addresses: []string{"dynamic"}}
	if !reflect.DeepEqual(value, want) {
		t.Fatalf("%+v", value)
	}
	encoded, _ := json.Marshal(value)
	if string(encoded) != `{"deviceID":"`+deviceA+`","name":"Laptop","addresses":["dynamic"],"autoAcceptFolders":false}` {
		t.Fatalf("%s", encoded)
	}
	defaults, err := NormalizeDevice(obj{"deviceID": "  " + deviceA + " "})
	if err != nil || defaults.Name != "AAAAAAA" || !reflect.DeepEqual(defaults.Addresses, []string{"dynamic"}) {
		t.Fatalf("%+v %v", defaults, err)
	}
}

func TestDuplicateIDsAndInvalidUsernamesAreRejected(t *testing.T) {
	_, err := NormalizeDevices([]any{obj{"id": deviceA}, obj{"deviceID": deviceA}})
	wantDeviceError(t, err, "listed more than once")
	for _, name := range []string{"../admin", "", "-x", strings.Repeat("a", 65), "a b"} {
		_, err := ValidateUsername(name)
		wantDeviceError(t, err, "Invalid user identifier")
	}
	for _, name := range []string{"alice", "a.b_c-d", strings.Repeat("a", 64)} {
		if got, err := ValidateUsername(name); err != nil || got != name {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestJSONArrayAndNewlineAttributesAreSupported(t *testing.T) {
	raw := fmt.Sprintf(`{"id":"%s","name":"Laptop","addresses":["dynamic"]}`, deviceA)
	for name, input := range map[string]string{"array": "[" + raw + "]", "single": raw + "\n", "object": " " + raw} {
		got, err := NormalizeDevices([]any{input})
		if err != nil || len(got) != 1 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	other := "2222222-3333333-4444444-5555555-6666666-7777777-AAAAAAA-BBBBBBB"
	lines := raw + "\n\n" + fmt.Sprintf(`{"id":"%s"}`, other) + "\n"
	got, err := NormalizeDevices([]any{lines})
	if err != nil || len(got) != 2 {
		t.Fatalf("newline-delimited: %v %v", got, err)
	}
}

func TestEmptyAttributeRemovesAllDevices(t *testing.T) {
	for _, input := range [][]any{nil, {}, {""}, {"  \n "}, {[]any{}}} {
		got, err := NormalizeDevices(input)
		if err != nil || len(got) != 0 {
			t.Errorf("%v: %v %v", input, got, err)
		}
	}
}

func TestInvalidPrimitiveAttributesFailLoudly(t *testing.T) {
	for _, value := range []any{json.Number("1"), true, nil, json.Number("3.14"), 1, 3.14} {
		_, err := NormalizeDevices([]any{value})
		wantDeviceError(t, err, "Syncthing device attribute value 1")
	}
	_, err := NormalizeDevices([]any{nil})
	wantDeviceError(t, err, "cannot be null")
	_, err = NormalizeDevices([]any{json.Number("3.14")})
	wantDeviceError(t, err, "got float")
	_, err = NormalizeDevices([]any{true})
	wantDeviceError(t, err, "got bool")
	_, err = NormalizeDevices([]any{"null"})
	wantDeviceError(t, err, "decoded to NoneType")
	_, err = NormalizeDevices([]any{"17"})
	wantDeviceError(t, err, "decoded to int")
}

func TestInvalidItemsInsideArraysFailLoudly(t *testing.T) {
	_, err := NormalizeDevices([]any{[]any{obj{"id": deviceA}, json.Number("1")}})
	wantDeviceError(t, err, "list item 2")
	_, err = NormalizeDevices([]any{fmt.Sprintf(`[{"id":"%s"}, false]`, deviceA)})
	wantDeviceError(t, err, "JSON array item 2")
}

func TestDoubleEncodedJSONStringHasSpecificError(t *testing.T) {
	value := jsonString(t, jsonString(t, obj{"id": deviceA}))
	_, err := NormalizeDevices([]any{value})
	wantDeviceError(t, err, "extra quoting")
	_, err = NormalizeDevice(value)
	wantDeviceError(t, err, "extra quoting")
}

func TestMixedMappingAndJSONArrayInputsNormalizeDeterministically(t *testing.T) {
	deviceB := "2222222-3333333-4444444-5555555-6666666-7777777-AAAAAAA-BBBBBBB"
	values := []any{
		obj{"deviceID": deviceA, "name": "zeta"},
		jsonString(t, []any{obj{"deviceID": deviceB, "name": "Alpha"}}),
	}
	got, err := NormalizeDevices(values)
	if err != nil || len(got) != 2 || got[0].Name != "Alpha" || got[1].Name != "zeta" {
		t.Fatalf("%v %v", got, err)
	}
	tie, err := NormalizeDevices([]any{obj{"deviceID": deviceA, "name": "same"}, obj{"deviceID": deviceB, "name": "SAME"}})
	if err != nil || tie[0].DeviceID != deviceB {
		t.Fatalf("case-insensitive name then ID ordering: %v %v", tie, err)
	}
}

func TestControlCharactersAreRejectedInNamesAndAddresses(t *testing.T) {
	for _, value := range []obj{
		{"deviceID": deviceA, "name": "Laptop\nInjected"},
		{"deviceID": deviceA, "addresses": []any{"tcp://host:22000\rmalformed"}},
		{"deviceID": deviceA, "name": "a\x7fb"},
	} {
		_, err := NormalizeDevice(value)
		wantDeviceError(t, err, "control characters")
	}
	if got, err := NormalizeDevice(obj{"deviceID": deviceA, "name": "\x1f Laptop\n"}); err != nil || got.Name != "Laptop" {
		t.Fatalf("outer whitespace is stripped: %v %v", got, err)
	}
}

func TestDeviceLimitBoundaryIsEnforced(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var values []any
	for i := 0; i < MaxDevicesPerUser; i++ {
		values = append(values, obj{"deviceID": strings.TrimSuffix(strings.Repeat(strings.Repeat(string(alphabet[i%32]), 7)+"-", 8), "-"), "name": fmt.Sprintf("device-%02d", i)})
	}
	got, err := NormalizeDevices(values)
	if err != nil || len(got) != MaxDevicesPerUser {
		t.Fatalf("%d %v", len(got), err)
	}
	values = append(values, obj{"deviceID": strings.TrimSuffix(strings.Repeat(strings.Repeat("A", 6)+"2-", 8), "-"), "name": "too-many"})
	_, err = NormalizeDevices(values)
	wantDeviceError(t, err, "At most")
}

func TestAddressCountAndLengthLimitsAreEnforced(t *testing.T) {
	var many []any
	for i := 0; i <= MaxAddresses; i++ {
		many = append(many, fmt.Sprintf("tcp://host-%d:22000", i))
	}
	_, err := NormalizeDevice(obj{"deviceID": deviceA, "addresses": many})
	wantDeviceError(t, err, "at most")
	_, err = NormalizeDevice(obj{"deviceID": deviceA, "addresses": []any{strings.Repeat("x", MaxAddressLength+1)}})
	wantDeviceError(t, err, "between 1 and")
	for _, bad := range []any{[]any{}, nil, "dynamic", obj{}} {
		_, err = NormalizeDevice(obj{"deviceID": deviceA, "addresses": bad})
		wantDeviceError(t, err, "non-empty array")
	}
	_, err = NormalizeDevice(obj{"deviceID": deviceA, "addresses": []any{json.Number("1")}})
	wantDeviceError(t, err, "Device address must be a string")
}

func TestMalformedJSONAndPrimitiveJSONAreRejected(t *testing.T) {
	_, err := NormalizeDevice("{not-json")
	wantDeviceError(t, err, "must contain JSON")
	for _, encoded := range []string{"null", "false", "17", "[]"} {
		_, err := NormalizeDevice(encoded)
		wantDeviceError(t, err, "JSON object")
	}
	_, err = NormalizeDevice(json.Number("1"))
	wantDeviceError(t, err, "JSON object")
}

func TestExplicitEmptyDeviceIDDoesNotFallBackToLegacyID(t *testing.T) {
	_, err := NormalizeDevice(obj{"deviceID": "", "id": deviceA})
	wantDeviceError(t, err, "Device ID")
	_, err = NormalizeDevice(obj{"name": "x"})
	wantDeviceError(t, err, "Device ID is required")
	_, err = NormalizeDevice(obj{"deviceID": 5})
	wantDeviceError(t, err, "Device ID must be a string")
	_, err = NormalizeDevice(obj{"deviceID": "NOT-A-DEVICE"})
	wantDeviceError(t, err, "not a valid Syncthing device ID")
	_, err = NormalizeDevice(obj{"deviceID": deviceA, "name": strings.Repeat("n", MaxDeviceName+1)})
	wantDeviceError(t, err, "Device name must be between 1 and")
	_, err = NormalizeDevice(obj{"deviceID": deviceA, "name": 7})
	wantDeviceError(t, err, "Device name must be a string")
	if got, err := NormalizeDevice(obj{"deviceID": deviceA, "name": 0}); err != nil || got.Name != "AAAAAAA" {
		t.Fatalf("falsy name falls back: %v %v", got, err)
	}
}

func TestDecodedNumbersKeepIntegerAndFloatDistinct(t *testing.T) {
	_, err := NormalizeDevices([]any{decode(t, "1")})
	wantDeviceError(t, err, "got int")
	_, err = NormalizeDevices([]any{decode(t, "1.5")})
	wantDeviceError(t, err, "got float")
}

// The same list is checked against the Authentik policy, which must agree.
func TestDeviceAddressesNameAnotherMachine(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/syncthing-addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct{ Accepted, Refused []string }
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Accepted) == 0 || len(cases.Refused) == 0 {
		t.Fatalf("cases = %+v, %v", cases, err)
	}
	for _, address := range cases.Accepted {
		device, err := NormalizeDevice(obj{"deviceID": deviceA, "addresses": []any{address}})
		if err != nil || device.Addresses[0] != strings.ToLower(strings.TrimSpace(address)) {
			t.Errorf("%q: %+v, %v", address, device, err)
		}
	}
	for _, address := range cases.Refused {
		if device, err := NormalizeDevice(obj{"deviceID": deviceA, "addresses": []any{address}}); err == nil {
			t.Errorf("%q accepted as %q", address, device.Addresses)
		}
	}
}

func TestUsernamesRejectInjectionPayloads(t *testing.T) {
	payloads := []string{
		"' OR '1'='1", "'; DROP TABLE users; --", "; id", "$(id)", "`id`", "| cat /etc/shadow",
		"&& touch /tmp/nas-injection", "\n/bin/sh -c id", "${IFS}id", "--help;touch /tmp/nas-injection",
		"<script>globalThis.__nas_xss=1</script>", "javascript:globalThis.__nas_xss=1",
		"../etc/shadow", "/etc/passwd", "..\\..\\Windows\\System32", "%2e%2e/%2e%2e/etc/passwd", "..\x00/etc/passwd",
		"nas_admin\r\nX-Injected: yes", "nas_admin\x00nas_disabled", "nas_admin\x1fnas_users", "nas_admin\t,nas_users",
		"{{7*7}}", "${7*7}", "<%= 7 * 7 %>", "#{7*7}", "http://127.0.0.1@evil.invalid/", "file:///etc/passwd",
		"\u202eadmin", "nas_admin\u2066evil\u2069", "ＡＤＭＩＮ", "admiń", strings.Repeat("🧪", 512),
		"alice\n", "alice ",
	}
	for _, payload := range payloads {
		if got, err := ValidateUsername(payload); err == nil {
			t.Errorf("username %q accepted as %q", payload, got)
		}
	}
}

func FuzzValidateUsername(f *testing.F) {
	for _, seed := range []string{"alice", "../escape", "", "a b", "a\x00", strings.Repeat("a", 65), "a.b_c-d"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := ValidateUsername(raw)
		if err != nil {
			wantDeviceError(t, err, "Invalid user identifier")
			return
		}
		if got != raw || !usernameRE.MatchString(got) || strings.ContainsAny(got, "/\\") {
			t.Fatalf("accepted %q", raw)
		}
	})
}

func FuzzNormalizeDevice(f *testing.F) {
	for _, seed := range []string{
		`{"deviceID":"` + deviceA + `"}`, `{"id":"` + deviceA + `","addresses":["dynamic"]}`, `"quoted"`, `[]`, `{`,
		`{"deviceID":"` + deviceA + `","name":"` + strings.Repeat("n", 129) + `"}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		device, err := NormalizeDevice(raw)
		if err != nil {
			var de *DeviceError
			if !errors.As(err, &de) {
				t.Fatalf("unexpected error type %T", err)
			}
			return
		}
		if !identityrule.ValidDevice(device.DeviceID) || len(device.Name) > MaxDeviceName || len(device.Addresses) > MaxAddresses {
			t.Fatalf("accepted %q as %+v", raw, device)
		}
	})
}
