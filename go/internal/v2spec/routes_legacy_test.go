package v2spec

import (
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

func loadTestSchema(t *testing.T) *Schema {
	t.Helper()
	file, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	schema, err := LoadSchema(file)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func seededLegacyDocument(t *testing.T) (map[string]any, string) {
	t.Helper()
	source := `
schemaVersion: 3
services:
  cockpit:
    name: Cockpit
    workload: {kind: daemon}
    runtime: {type: systemd, unit: nas-cockpit-sso.service}
    authorization: {capabilities: [{id: admin, title: Admin}]}
    routes:
      console:
        target: {type: unix-http, socket: /run/nas-cockpit-sso/ws.sock}
        exposure: {type: path, paths: [/console]}
        auth: {mode: identity, capability: admin}
        proxy: {requestHeaders: {X-Forwarded-Prefix: /console}}
  copyparty:
    name: CopyParty
    workload: {kind: daemon}
    runtime: {type: systemd, unit: copyparty.service}
    authorization: {capabilities: [{id: webdav, title: WebDAV}]}
    routes:
      dav:
        target: {type: unix-http, socket: /run/copyparty/http.sock}
        exposure: {type: path, paths: [/dav]}
        auth: {mode: identity, capability: webdav}
        proxy: {stripPrefix: /dav}
`
	document, err := Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	return document, source
}

func effectiveRoute(t *testing.T, effective map[string]any, service, route string) object {
	t.Helper()
	for _, entry := range effective["derived"].(object)["routes"].([]any) {
		if item := entry.(object); item["service"] == service && item["route"] == route {
			return item
		}
	}
	t.Fatalf("effective state has no %s.%s route", service, route)
	return nil
}

func TestCompileMovesSeededRootLevelRoutesUnderTheirApplicationPrefix(t *testing.T) {
	schema := loadTestSchema(t)
	document, source := seededLegacyDocument(t)
	effective, err := schema.Compile(document, nil)
	if err != nil {
		t.Fatal(err)
	}
	console := effectiveRoute(t, effective, "cockpit", "console")
	if paths := console["exposure"].(object)["paths"]; !reflect.DeepEqual(paths, []any{v2request.CockpitPath}) {
		t.Errorf("cockpit exposure paths = %v", paths)
	}
	if prefix := console["proxy"].(object)["requestHeaders"].(object)["X-Forwarded-Prefix"]; prefix != v2request.CockpitPath {
		t.Errorf("cockpit forwarded prefix = %v", prefix)
	}
	dav := effectiveRoute(t, effective, "copyparty", "dav")
	if paths := dav["exposure"].(object)["paths"]; !reflect.DeepEqual(paths, []any{"/shares/dav"}) {
		t.Errorf("webdav exposure paths = %v", paths)
	}
	if strip := dav["proxy"].(object)["stripPrefix"]; strip != "/shares/dav" {
		t.Errorf("webdav stripPrefix = %v", strip)
	}
	reparsed, err := Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(document, reparsed) {
		t.Error("compilation changed the declared document")
	}
}

func TestSeedOnlyMovesTheExactSeededRouteShape(t *testing.T) {
	davRoute := func(document object) object {
		return document["services"].(object)["copyparty"].(object)["routes"].(object)["dav"].(object)
	}
	for name, test := range map[string]struct {
		remove []string
		edit   func(document object)
	}{
		"administrator paths": {
			remove: []string{cockpitService},
			edit: func(document object) {
				davRoute(document)["exposure"].(object)["paths"] = []any{"/dav", "/webdav"}
			},
		},
		"unstripped prefix": {
			remove: []string{cockpitService},
			edit:   func(document object) { delete(davRoute(document), "proxy") },
		},
		"foreign owner": {
			remove: []string{"copyparty"},
			edit: func(document object) {
				services := document["services"].(object)
				services["other"] = services["cockpit"]
				delete(services, "cockpit")
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			document, _ := seededLegacyDocument(t)
			for _, service := range test.remove {
				delete(document["services"].(object), service)
			}
			test.edit(document)
			if moved := retireLegacyRoutePaths(document); !reflect.DeepEqual(moved, document) {
				t.Errorf("administrator edits were migrated: %v", moved)
			}
		})
	}
}

func TestRetireLegacyRoutePathsLeavesCurrentDocumentsAlone(t *testing.T) {
	document, err := Parse([]byte(`
schemaVersion: 3
services:
  cockpit:
    name: Cockpit
    workload: {kind: daemon}
    runtime: {type: systemd, unit: nas-cockpit-sso.service}
    authorization: {capabilities: [{id: admin, title: Admin}]}
    routes:
      console:
        target: {type: unix-http, socket: /run/nas-cockpit-sso/ws.sock}
        exposure: {type: path, paths: [/cockpit]}
        auth: {mode: identity, capability: admin}
  copyparty:
    name: CopyParty
    workload: {kind: daemon}
    runtime: {type: systemd, unit: copyparty.service}
    authorization: {capabilities: [{id: webdav, title: WebDAV}]}
    routes:
      dav:
        target: {type: unix-http, socket: /run/copyparty/http.sock}
        exposure: {type: path, paths: [/shares/dav]}
        auth: {mode: identity, capability: webdav}
        proxy: {stripPrefix: /shares/dav}
`))
	if err != nil {
		t.Fatal(err)
	}
	if migrated := retireLegacyRoutePaths(document); !reflect.DeepEqual(migrated, document) {
		t.Errorf("current seed was rewritten: %v", migrated)
	}
	if _, err := loadTestSchema(t).Compile(document, nil); err != nil {
		t.Fatal(err)
	}
	var documentErr *DocumentError
	if _, err := loadTestSchema(t).Compile(map[string]any{"services": "invalid"}, nil); !errors.As(err, &documentErr) {
		t.Errorf("malformed services returned %v", err)
	}
}
