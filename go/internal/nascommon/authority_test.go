package nascommon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, payload string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func doc(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type m = map[string]any

func TestLoadEffectiveAuthorityValidatesShapeAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "good.json", doc(t, m{
		"schemaVersion": 3, "services": m{"demo": m{"enabled": true}},
		"derived": m{"authorization": m{"demo": m{"capabilities": m{"access": "application.demo.access"}}}},
	}))
	data, err := LoadEffectiveAuthority(good)
	if err != nil || !EqualsInt(data["schemaVersion"], 3) {
		t.Fatalf("%v %v", data, err)
	}
	cases := map[string]struct{ payload, message string }{
		"not-object":  {"[]", "top-level must be object"},
		"bad-version": {doc(t, m{"schemaVersion": 1}), "unsupported schemaVersion 1"},
		"string-ver":  {doc(t, m{"schemaVersion": "3"}), "unsupported schemaVersion '3'"},
		"no-version":  {doc(t, m{}), "unsupported schemaVersion None"},
		"no-derived":  {doc(t, m{"schemaVersion": 3, "services": m{}}), "missing derived"},
		"no-authz":    {doc(t, m{"schemaVersion": 3, "services": m{}, "derived": m{}}), "missing derived.authorization"},
		"no-services": {doc(t, m{"schemaVersion": 3, "derived": m{"authorization": m{}}}), "missing services"},
		"bad-authz-entry": {doc(t, m{"schemaVersion": 3, "services": m{}, "derived": m{"authorization": m{"demo": "not-an-object"}}}),
			"must be object"},
		"bad-caps": {doc(t, m{"schemaVersion": 3, "services": m{"demo": m{"x": 1}}, "derived": m{"authorization": m{"demo": m{"capabilities": "not-an-object"}}}}),
			"must be object"},
		"list-caps": {doc(t, m{"schemaVersion": 3, "services": m{"demo": m{"enabled": true}}, "derived": m{"authorization": m{"demo": m{"capabilities": []any{"access"}}}}}),
			"must be object"},
		"invalid-json":       {"{not json", "not valid JSON"},
		"trailing-data":      {"{} {}", "not valid JSON"},
		"invalid-utf8":       {"{\"a\":\"\xff\"}", "UTF-8"},
		"noncanonical-group": {doc(t, m{"schemaVersion": 3, "services": m{"demo": m{"enabled": true}}, "derived": m{"authorization": m{"demo": m{"capabilities": m{"access": "nas_admin"}}}}}), "canonical group"},
		"unsupported":        {doc(t, m{"schemaVersion": 99, "services": m{}, "derived": m{"authorization": m{}}}), "unsupported schemaVersion"},
	}
	for name, tc := range cases {
		_, err := LoadEffectiveAuthority(writeFile(t, dir, name+".json", tc.payload))
		var ve *ValueError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), tc.message) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadEffectiveAuthority(filepath.Join(dir, "absent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("absent: %v", err)
	}
	if data, err := LoadEffectiveAuthority(writeFile(t, dir, "v2.json", doc(t, m{"schemaVersion": 2.0, "services": m{}, "derived": m{"authorization": m{}}}))); err != nil || data == nil {
		t.Errorf("schemaVersion 2.0: %v", err)
	}
}

func TestLoadEffectiveAuthorityValidatesServiceDeclarationsAndCapabilityValues(t *testing.T) {
	dir := t.TempDir()
	document := func(services, authz m) string {
		return doc(t, m{"schemaVersion": 3, "services": services, "derived": m{"authorization": authz}})
	}
	caps := m{"demo": m{"capabilities": m{"access": "application.demo.access"}}}
	if _, err := LoadEffectiveAuthority(writeFile(t, dir, "valid.json", document(m{"demo": m{"enabled": true}}, caps))); err != nil {
		t.Fatal(err)
	}
	enabled := m{"demo": m{"enabled": true}}
	cases := map[string]string{
		"missing-declaration":      document(m{}, caps),
		"empty-declaration":        document(m{"demo": m{}}, caps),
		"non-object-declaration":   document(m{"demo": "not-an-object"}, caps),
		"null-capability-value":    document(enabled, m{"demo": m{"capabilities": m{"access": nil}}}),
		"empty-capability-value":   document(enabled, m{"demo": m{"capabilities": m{"access": ""}}}),
		"numeric-capability-value": document(enabled, m{"demo": m{"capabilities": m{"access": 7}}}),
	}
	for name, payload := range cases {
		if _, err := LoadEffectiveAuthority(writeFile(t, dir, name+".json", payload)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	nullCaps := document(enabled, m{"demo": m{"capabilities": nil}})
	if _, err := LoadEffectiveAuthority(writeFile(t, dir, "null-caps.json", nullCaps)); err != nil {
		t.Errorf("null capabilities rejected: %v", err)
	}
}

func resolveWith(t *testing.T, effective, service, capability string) (*ServiceCapability, error) {
	t.Helper()
	t.Setenv("NAS_V2_EFFECTIVE", effective)
	t.Setenv("NAS_V2_SYNCTHING_SERVICE", service)
	t.Setenv("NAS_V2_SYNCTHING_CAPABILITY", capability)
	return ResolveV2ServiceCapability("NAS_V2_SYNCTHING_SERVICE", "NAS_V2_SYNCTHING_CAPABILITY", "fallback", "access")
}

func TestResolveV2DistinguishesDanglingAncestorFromAbsentParent(t *testing.T) {
	root := t.TempDir()
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "does-not-exist"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveWith(t, filepath.Join(dangling, "effective.json"), "syncthing", "access"); err == nil || !strings.Contains(err.Error(), "unavailable symlink") {
		t.Fatalf("dangling ancestor: %v", err)
	}
	got, err := resolveWith(t, filepath.Join(root, "absent-parent", "effective.json"), "syncthing", "access")
	if err != nil || got == nil || *got != (ServiceCapability{"syncthing", "access"}) {
		t.Fatalf("absent parent: %v %v", got, err)
	}
}

func TestResolveV2FailsClosedOnDanglingLeafAndCorruptAuthority(t *testing.T) {
	root := t.TempDir()
	leaf := filepath.Join(root, "effective.json")
	if err := os.Symlink(filepath.Join(root, "does-not-exist"), leaf); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveWith(t, leaf, "syncthing", "access"); err == nil || !strings.Contains(err.Error(), "unavailable symlink") {
		t.Fatalf("dangling leaf: %v", err)
	}
	directory := filepath.Join(root, "directory-authority")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ path, message string }{
		"corrupt":       {writeFile(t, root, "corrupt.json", "{not json"), "not valid JSON"},
		"unreadable":    {directory, "unreadable"},
		"no-authz":      {writeFile(t, root, "no-authz.json", doc(t, m{"schemaVersion": 3, "services": m{}, "derived": m{}})), "missing the derived.authorization"},
		"non-object":    {writeFile(t, root, "list.json", "[]"), "top-level must be an object"},
		"bad-services":  {writeFile(t, root, "bad-services.json", doc(t, m{"services": []any{}, "derived": m{"authorization": m{}}})), "services must be an object"},
		"not-directory": {filepath.Join(leaf+"x", "child"), ""},
	} {
		_, err := resolveWith(t, tc.path, "syncthing", "access")
		if tc.message == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		var ve *ValueError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), tc.message) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResolveV2RejectsMalformedCapabilityValue(t *testing.T) {
	root := t.TempDir()
	for name, capabilities := range map[string]any{
		"null": m{"access": nil}, "empty": m{"access": ""}, "numeric": m{"access": 7},
		"object": m{"access": m{"group": "application.demo.access"}}, "wrong-group": m{"access": "application.other.access"},
	} {
		path := writeFile(t, root, name+".json", doc(t, m{
			"schemaVersion": 3,
			"services":      m{"demo": m{"enabled": true, "authorization": m{"capabilities": []any{m{"id": "access"}}}}},
			"derived":       m{"authorization": m{"demo": m{"capabilities": capabilities}}},
		}))
		if got, err := resolveWith(t, path, "demo", "access"); got != nil || err != nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

func TestResolveV2ResolvesDeclaredCapabilityAndNeverInventsAGrant(t *testing.T) {
	root := t.TempDir()
	declared := m{"authorization": m{"capabilities": []any{m{"id": "access"}, m{"id": "view"}}}}
	granted := m{"demo": m{"capabilities": m{"access": "application.demo.access"}}}
	resolve := func(name string, document m) (*ServiceCapability, error) {
		return resolveWith(t, writeFile(t, root, name+".json", doc(t, document)), "demo", "access")
	}
	got, err := resolve("granted", m{"schemaVersion": 3, "services": m{"demo": declared}, "derived": m{"authorization": granted}})
	if err != nil || got == nil || *got != (ServiceCapability{"demo", "access"}) {
		t.Fatalf("declared grant: %v %v", got, err)
	}
	for name, document := range map[string]m{
		"empty-compiled": {"schemaVersion": 3, "services": m{"demo": declared}, "derived": m{"authorization": m{}}},
		"no-declared-caps": {"schemaVersion": 3, "services": m{"demo": m{"authorization": m{"capabilities": []any{}}}},
			"derived": m{"authorization": m{"demo": m{"capabilities": m{"view": "application.demo.view"}}}}},
		"missing-declaration": {"schemaVersion": 3, "services": m{}, "derived": m{"authorization": granted}},
		"bad-declared-item": {"schemaVersion": 3, "services": m{"demo": m{"authorization": m{"capabilities": []any{m{"id": "Bad_ID"}}}}},
			"derived": m{"authorization": granted}},
	} {
		if got, err := resolve(name, document); got != nil || err != nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	t.Setenv("NAS_V2_EFFECTIVE", writeFile(t, root, "other.json", doc(t, m{
		"schemaVersion": 3, "services": m{"demo": declared},
		"derived": m{"authorization": m{"demo": m{"capabilities": m{"other": "application.demo.other"}}}},
	})))
	t.Setenv("NAS_V2_CAP", "other")
	if got, err := ResolveV2ServiceCapability("NAS_UNSET_SERVICE", "NAS_V2_CAP", "demo", "access"); got != nil || err != nil {
		t.Errorf("undeclared capability granted: %v %v", got, err)
	}
}

func TestParseSystemdShowIgnoresLinesWithoutSeparatorAndRecordsWithoutID(t *testing.T) {
	parsed := ParseSystemdShow("junk\nActiveState=active\n\nId=good.service\nline-without-equals\nSubState=running\n")
	if len(parsed) != 1 || parsed["good.service"]["SubState"] != "running" {
		t.Fatalf("%v", parsed)
	}
}
