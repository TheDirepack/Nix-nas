package syncthing

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

const deviceA = "AAAAAAA-BBBBBBX-CCCCCCC-DDDDDDR-EEEEEEE-FFFFFFL-GGGGGGG-HHHHHHF"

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

func TestAMistypedIDIsRejected(t *testing.T) {
	const id = "MFZWI3D-BONSGYC-YLTMRWG-C43ENR5-QXGZDMM-FZWI3DP-BONSGYY-LTMRWAD"
	if _, err := NormalizeDevice(obj{"deviceID": id}); err != nil {
		t.Fatal(err)
	}
	for _, typo := range []string{strings.Replace(id, "Z", "X", 1), strings.Replace(id, "LTMRWAD", "LTMRWAE", 1)} {
		_, err := NormalizeDevice(obj{"deviceID": typo})
		wantDeviceError(t, err, "not a valid Syncthing device ID")
	}
}

func TestDuplicateIDsAreRejected(t *testing.T) {
	_, err := NormalizeDevices([]any{obj{"id": deviceA}, obj{"deviceID": deviceA}})
	wantDeviceError(t, err, "listed more than once")
}

func TestJSONArrayAndNewlineAttributesAreSupported(t *testing.T) {
	raw := fmt.Sprintf(`{"id":"%s","name":"Laptop","addresses":["dynamic"]}`, deviceA)
	for name, input := range map[string]string{"array": "[" + raw + "]", "single": raw + "\n", "object": " " + raw} {
		got, err := NormalizeDevices([]any{input})
		if err != nil || len(got) != 1 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	other := "2222222-333333D-4444444-5555555-6666666-777777X-AAAAAAA-BBBBBBX"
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
	deviceB := "2222222-333333D-4444444-5555555-6666666-777777X-AAAAAAA-BBBBBBX"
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
	id := func(i int) string {
		high, low := i/32, i%32
		return "AAAAAAA-AAA" + string(deviceAlphabet[high]) + "A" + string(deviceAlphabet[low]) +
			string(deviceAlphabet[(64-high-low)%32]) + strings.Repeat("-AAAAAAA", 6)
	}
	var values []any
	for i := 0; i < MaxDevicesPerUser; i++ {
		values = append(values, obj{"deviceID": id(i), "name": fmt.Sprintf("device-%02d", i)})
	}
	got, err := NormalizeDevices(values)
	if err != nil || len(got) != MaxDevicesPerUser {
		t.Fatalf("%d %v", len(got), err)
	}
	values = append(values, obj{"deviceID": id(MaxDevicesPerUser), "name": "too-many"})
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
