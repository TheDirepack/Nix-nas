package appspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func FuzzDesiredDocument(f *testing.F) {
	for _, source := range []string{
		"schemaVersion: 3\nservices: {}\n", "", "null", "[]", "\xff", "hello\x00world",
		"x: &x {next: *x}", "x: 1\nx: 2", "base: &b {x: on}\nmerged: {<<: *b}",
		"%YAML 1.2\n---\nvalue: 18446744073709551616\n",
	} {
		f.Add([]byte(source))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip("use the size-limit fixtures for larger inputs")
		}
		original := bytes.Clone(data)
		value, err := Parse(data)
		if !bytes.Equal(data, original) {
			t.Fatal("parser changed authority bytes")
		}
		if err == nil {
			if value == nil {
				t.Fatal("successful decode returned no document")
			}
			if _, err := json.Marshal(value); err != nil {
				t.Fatalf("accepted data cannot be rendered as JSON: %v", err)
			}
		}
	})
}

func TestParseYAML12ScalarsAndAliases(t *testing.T) {
	value, err := Parse([]byte(`
base: &base
  mode: on
  value: 0777
derived:
  <<: *base
  value: 0o777
alias: *base
large: 100000000000000000000001
quoted: '0777'
`))
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]any{"mode": "on", "value": json.Number("777")}
	want := map[string]any{
		"base":    base,
		"derived": map[string]any{"mode": "on", "value": json.Number("511")},
		"alias":   base,
		"large":   json.Number("100000000000000000000001"),
		"quoted":  "0777",
	}
	if !reflect.DeepEqual(value, want) {
		t.Errorf("got %#v, want %#v", value, want)
	}
	value["alias"].(map[string]any)["mode"] = "off"
	if value["base"].(map[string]any)["mode"] != "on" {
		t.Error("an expanded alias shares mutable state with its anchor")
	}
}

func TestReadYAML12DocumentDirective(t *testing.T) {
	source := []byte("\xef\xbb\xbf# operator note\r\n%YAML 1.2\r\n---\r\nvalue: 0777\r\ntext: |-\r\n  %YAML 1.2\r\n")
	original := string(source)
	value, err := Parse(source)
	if err != nil || value["value"] != json.Number("777") || value["text"] != "%YAML 1.2" {
		t.Fatalf("read directed YAML 1.2: %v, %v", value, err)
	}
	if string(source) != original {
		t.Fatal("parsing modified the original authority bytes")
	}
	_, err = Parse([]byte("%YAML 1.2\n%YAML 1.2\n---\n{}\n"))
	requireCode(t, err, "yaml-parse")
}

func TestRejectInvalidYAML(t *testing.T) {
	for _, test := range []struct {
		input string
		code  string
	}{
		{"", "yaml-empty"},
		{"null", "yaml-empty"},
		{"[]", "yaml-root"},
		{"x: 1\nx: 2", "yaml-parse"},
		{"{}\n---\n{}", "yaml-parse"},
		{"true: true", "yaml-type"},
		{"x: .inf", "yaml-type"},
		{"x: !custom a", "yaml-type"},
		{"x: !!bool bad", "yaml-type"},
		{"x: {<<: 1}", "yaml-type"},
		{"x: &x {<<: *x}", "yaml-cycle"},
		{string([]byte{0xff}), "yaml-parse"},
	} {
		t.Run(test.input, func(t *testing.T) {
			_, err := Parse([]byte(test.input))
			requireCode(t, err, test.code)
		})
	}
}

func TestYAMLGraphCorpus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the repository YAML fixtures")
	}
	root := "../../../tests/fixtures/v2_yaml_graph"
	for name, code := range map[string]string{
		"cycle-min.yaml": "yaml-cycle",
		"depth-min.yaml": "yaml-depth",
		"nodes-min.yaml": "yaml-nodes",
	} {
		t.Run(name, func(t *testing.T) {
			input, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			_, err = Parse(input)
			requireCode(t, err, code)
		})
	}
}

func TestV3SchemaValidatesReferenceDocuments(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the repository schema and examples")
	}
	input, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	schema, err := LoadSchema(input)
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../../../spec/managed-services/examples/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("could not find the reference documents: %v", err)
	}
	for _, name := range files {
		t.Run(filepath.Base(name), func(t *testing.T) {
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			document, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			normalized, err := schema.Normalize(document)
			if err != nil {
				t.Fatal(err)
			}
			repeated, err := schema.Normalize(normalized)
			if err != nil || !reflect.DeepEqual(normalized, repeated) {
				t.Fatalf("normalization was not idempotent: %v", err)
			}
		})
	}
	requireCode(t, schema.Validate(map[string]any{"schemaVersion": 2}), "schema-validation")
}

func TestNormalizeNetworkProfilesAndSessionDefaults(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the repository schema")
	}
	input, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	schema, err := LoadSchema(input)
	if err != nil {
		t.Fatal(err)
	}
	const source = `schemaVersion: 3
networkProfiles:
  shared: {}
services:
  container:
    name: Container
    workload: {kind: daemon}
    runtime: {type: oci, image: "test/image:latest"}
    networkProfile: shared
  session:
    name: Session
    workload: {kind: session}
    runtime: {type: oci, image: "test/image:latest"}
`
	declared, err := Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := schema.Normalize(declared)
	if err != nil {
		t.Fatal(err)
	}
	profile := normalized["networkProfiles"].(object)["shared"].(object)
	if profile["mode"] != "isolated" {
		t.Fatalf("container profile default = %v", profile)
	}
	session := normalized["services"].(object)["session"].(object)
	network := session["network"].(object)
	if network["mode"] != "isolated" || network["outboundDefault"] != "deny" {
		t.Fatalf("session network defaults = %v", network)
	}
	original, _ := Parse([]byte(source))
	if !reflect.DeepEqual(declared, original) {
		t.Fatal("normalization changed the declared document")
	}
	ambiguous, err := Parse([]byte(source + `
  native:
    name: Native
    workload: {kind: daemon}
    runtime: {type: systemd, unit: native.service}
    networkProfile: shared
`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = schema.Normalize(ambiguous)
	requireCode(t, err, "ambiguous-network-mode")
}

// The document of an installation from before the storage backends, and one in
// an old backup, name the consistency after ZFS.
func TestNormalizationKeepsTheFormerSnapshotName(t *testing.T) {
	input, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	schema, err := LoadSchema(input)
	if err != nil {
		t.Fatal(err)
	}
	const source = `schemaVersion: 3
storageResources:
  state: {path: /tank/app, dataset: tank/app, stateClass: authoritative, backup: {enabled: true, consistency: zfs-snapshot}}
services: {}
`
	document, err := Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := schema.Normalize(document)
	if err != nil {
		t.Fatal(err)
	}
	resource := normalized["storageResources"].(object)["state"].(object)
	if got := resource["backup"].(object)["consistency"]; got != "snapshot" {
		t.Fatalf("consistency = %v, want snapshot", got)
	}
}

func TestSchemaRejectsExternalReferencesAndInvalidSyntax(t *testing.T) {
	for _, raw := range []string{`true`, `{"$ref":"file:///etc/passwd"}`, `{"type":23}`} {
		_, err := LoadSchema(strings.NewReader(raw))
		requireCode(t, err, "schema-invalid")
	}
	_, err := LoadSchema(strings.NewReader(`{} {}`))
	requireCode(t, err, "schema-read")
}

func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	var documentErr *DocumentError
	if !errors.As(err, &documentErr) || documentErr.Code != code {
		t.Fatalf("wanted %s, got %v", code, err)
	}
}
