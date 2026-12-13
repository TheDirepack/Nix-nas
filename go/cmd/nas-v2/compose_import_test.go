package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const simpleComposeSource = "services:\n  web:\n    image: example.invalid/web:1\n"

func composeSourceFixture(t *testing.T, source string) (appRoot, path string, state composeProjectionInput, packet []byte) {
	t.Helper()
	appRoot = t.TempDir()
	directory := filepath.Join(appRoot, "demo")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(directory, "compose.yaml")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"services": map[string]any{"demo": map[string]any{
		"runtime":   map[string]string{"type": "compose", "source": path},
		"workload":  map[string]string{"kind": "daemon", "activation": "persistent"},
		"resources": map[string]int{"pidsMax": 100},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	return appRoot, path, state, raw
}

func writeProjectionTestTool(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestComposeNamespaceRewritesOnlyRelationships(t *testing.T) {
	files, entries, err := namespaceComposeBundle("demo", "nas-v2-demo.target", nil, map[string]string{
		"web.container": `[Container]
Image=example.invalid/web:1
Network=default.network
Volume=data.volume:/srv/data
Environment=CONFIG_URL=https://example/default.network/config
Environment=IMAGE_TAG=data.volume
Exec=tool --path=/srv/web.container/cache
Description=web.container is a literal value
`,
		"default.network": "[Network]\nNetworkName=default.network\n",
		"data.volume":     "[Volume]\nVolumeName=data.volume\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(entries, []string{"nas-v2-demo-web.service"}) {
		t.Fatalf("entry units = %q", entries)
	}
	rendered := string(files["nas-v2-demo-web.container"])
	for _, line := range []string{
		"PartOf=nas-v2-demo.target", "Network=nas-v2-demo-default.network",
		"Volume=nas-v2-demo-data.volume:/srv/data",
		"Environment=CONFIG_URL=https://example/default.network/config", "Environment=IMAGE_TAG=data.volume",
		"Exec=tool --path=/srv/web.container/cache", "Description=web.container is a literal value",
	} {
		if !strings.Contains(rendered, line+"\n") {
			t.Errorf("output omitted %q:\n%s", line, rendered)
		}
	}
	if !bytes.Contains(files["nas-v2-demo-default.network"], []byte("NetworkName=default.network\n")) {
		t.Fatalf("network literal changed: %s", files["nas-v2-demo-default.network"])
	}
}

func TestComposeChildrenCarryTheProtectedScope(t *testing.T) {
	// PartOf is not transitive and the aggregate's condition is checked only
	// after its required entries start: each runtime unit carries the caller's
	// lifecycle policy itself.
	files, entries, err := namespaceComposeBundle("demo", "nas-v2-demo.target", []string{
		"PartOf=nas-protected-services.target", "ConditionPathExists=/run/nas-secrets/ready",
	}, map[string]string{
		"web.container":   "[Container]\nImage=example.invalid/web:1\n",
		"web.pod":         "[Pod]\n",
		"worker.kube":     "[Kube]\n",
		"default.network": "[Network]\nNetworkName=default.network\n",
		"data.volume":     "[Volume]\nVolumeName=data.volume\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(entries, []string{"nas-v2-demo-web.service"}) {
		t.Fatalf("entry units = %q", entries)
	}
	for _, name := range []string{"nas-v2-demo-web.container", "nas-v2-demo-web.pod", "nas-v2-demo-worker.kube"} {
		rendered := string(files[name])
		unit := rendered
		if section := strings.Index(rendered, "\n[Container]"); section >= 0 {
			unit = rendered[:section]
		} else if section := strings.Index(rendered, "\n[Pod]"); section >= 0 {
			unit = rendered[:section]
		} else if section := strings.Index(rendered, "\n[Kube]"); section >= 0 {
			unit = rendered[:section]
		}
		for _, line := range append([]string{"PartOf=nas-v2-demo.target"}, protectedStackLines...) {
			if !slices.Contains(strings.Split(unit, "\n"), line) {
				t.Errorf("%s omitted %q:\n%s", name, line, rendered)
			}
		}
	}
	for _, name := range []string{"nas-v2-demo-default.network", "nas-v2-demo-data.volume"} {
		rendered := string(files[name])
		for _, line := range protectedStackLines {
			if strings.Contains(rendered, line) {
				t.Errorf("%s carried the protected policy:\n%s", name, rendered)
			}
		}
		if strings.Contains(rendered, "PartOf=") {
			t.Errorf("%s gained a PartOf directive:\n%s", name, rendered)
		}
	}
}

func TestComposeInjectedScopeAlreadyPresent(t *testing.T) {
	// A repeated policy line must not be duplicated when the caller asks for it.
	raw := map[string]string{
		"web.container": "[Unit]\nPartOf=nas-v2-demo.target\nConditionPathExists=/run/nas-secrets/ready\n\n[Container]\nImage=x\n",
	}
	files, _, err := namespaceComposeBundle("demo", "nas-v2-demo.target", protectedStackLines, raw)
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(files["nas-v2-demo-web.container"])
	if got := strings.Count(rendered, "PartOf=nas-v2-demo.target"); got != 1 {
		t.Fatalf("PartOf count = %d:\n%s", got, rendered)
	}
	if got := strings.Count(rendered, "ConditionPathExists=/run/nas-secrets/ready"); got != 1 {
		t.Fatalf("ConditionPathExists count = %d:\n%s", got, rendered)
	}
}

func TestComposeImportCacheKeyCoversTheInjectedPolicy(t *testing.T) {
	projected := composeSourceProjection{Source: "/apps/demo/compose.yaml", Override: []byte("{}")}
	tools := composeNativeTools{podman: "/usr/bin/podman", provider: "/usr/bin/podman-compose", podlet: "/usr/bin/podlet"}
	base := composeInputFingerprint(projected, []byte("{}"), tools, "nas-v2-demo.target", nil)
	gated := composeInputFingerprint(projected, []byte("{}"), tools, "nas-v2-demo.target", protectedStackLines)
	if base == gated {
		t.Fatal("the injected policy must change the import cache key")
	}
	if other := composeInputFingerprint(projected, []byte("{}"), tools, "nas-v2-demo.target", protectedStackLines); other != gated {
		t.Fatal("the same policy must produce the same key")
	}
	if otherOwner := composeInputFingerprint(projected, []byte("{}"), tools, "nas-v2-other.target", nil); otherOwner == base {
		t.Fatal("a different owner unit must change the import cache key")
	}
}

func TestComposeProviderReceivesOnlyValidatedSnapshot(t *testing.T) {
	for _, name := range []string{"on", "off", "yes", "no"} {
		t.Run(name, func(t *testing.T) {
			original := fmt.Sprintf("services:\n  %s:\n    image: on\n    labels: {yes: no}\n", name)
			appRoot, source, state, _ := composeSourceFixture(t, original)
			projected, err := projectCompose(state, networkEffective{}, "demo", appRoot)
			if err != nil {
				t.Fatal(err)
			}
			changed := []byte("include:\n  - unvalidated.yaml\n")
			if err := os.WriteFile(source, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			overridePath := filepath.Join(t.TempDir(), "override.json")
			t.Setenv("NAS_TEST_COMPOSE_OVERRIDE", overridePath)
			t.Setenv("NAS_TEST_COMPOSE_DIRECTORY", filepath.Dir(source))
			tool := writeProjectionTestTool(t, `
test "$COMPOSE_PROJECT_DIR" = "$NAS_TEST_COMPOSE_DIRECTORY"
test "$4" = "--file"
test "$5" = "-"
test "$6" = "--file"
cp "$7" "$NAS_TEST_COMPOSE_OVERRIDE"
cat
`)
			model, err := canonicalCompose(t.Context(), "demo", projected, composeNativeTools{podman: tool, provider: tool})
			if err != nil {
				t.Fatal(err)
			}
			var parsed map[string]map[string]any
			if err := json.Unmarshal(model, &parsed); err != nil {
				t.Fatalf("provider did not receive JSON-quoted YAML: %v", err)
			}
			want := map[string]any{name: map[string]any{"image": "on", "labels": map[string]any{"yes": "no"}}}
			if !reflect.DeepEqual(parsed["services"], want) {
				t.Fatalf("provider model = %#v, want %#v", parsed, want)
			}
			raw, err := os.ReadFile(overridePath)
			if err != nil {
				t.Fatal(err)
			}
			var override struct {
				Services map[string]struct {
					PidsLimit int `json:"pids_limit"`
				}
			}
			if err := json.Unmarshal(raw, &override); err != nil || len(override.Services) != 1 || override.Services[name].PidsLimit != 100 {
				t.Fatalf("provider override = %s, error = %v", raw, err)
			}
			raw, err = os.ReadFile(source)
			if err != nil || !bytes.Equal(raw, changed) {
				t.Fatalf("projection reopened or overwrote source: %s, %v", raw, err)
			}
		})
	}
}

func composeAliasChain(count int) string {
	var source strings.Builder
	source.WriteString(simpleComposeSource + "    x-a0: &a0 {leaf: value}\n")
	for i := 1; i <= count; i++ {
		fmt.Fprintf(&source, "    x-a%d: &a%d {nested: *a%d}\n", i, i, i-1)
	}
	return source.String()
}

func TestComposeRejectsUnsafeSourceBeforeProvider(t *testing.T) {
	var exponential strings.Builder
	exponential.WriteString(simpleComposeSource + "    x-a0: &a0 [safe]\n")
	for i := 1; i < 26; i++ {
		fmt.Fprintf(&exponential, "    x-a%d: &a%d [*a%d, *a%d]\n", i, i, i-1, i-1)
	}
	deep := simpleComposeSource + "    x-deep: " + strings.Repeat("[", 2000) + strings.Repeat("]", 2000) + "\n"
	for _, tc := range []struct{ name, source, want string }{
		{"decoded interpolation", simpleComposeSource + "    x-value: \"\\u0024TAG\"\n", "interpolation"},
		{"interpolated key", simpleComposeSource + "    labels: {\"$BAD\": literal}\n", "interpolation"},
		{"command normalization", simpleComposeSource + "    command: \"echo $'TAG'\"\n", "interpolation"},
		{"entrypoint normalization", simpleComposeSource + "    entrypoint: \"echo $'TAG'\"\n", "interpolation"},
		{"recursive alias", simpleComposeSource + "    x-recursive: &cycle [*cycle]\n", "alias cycle"},
		{"expanded alias budget", exponential.String(), "expanded nodes"},
		{"first rejected alias depth", composeAliasChain(126), "deeper than 128"},
		{"deep alias chain", composeAliasChain(1024), "deeper than 128"},
		{"deep syntax", deep, "deeper than 128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appRoot, _, _, request := composeSourceFixture(t, tc.source)
			marker := filepath.Join(appRoot, "provider-called")
			t.Setenv("NAS_TEST_PROVIDER_MARKER", marker)
			tool := writeProjectionTestTool(t, "touch \"$NAS_TEST_PROVIDER_MARKER\"\nexit 1\n")
			tools := composeNativeTools{podman: tool, provider: tool, podlet: tool}
			err := runComposeRequest(t.Context(), "compose-import", "demo", appRoot, tools, bytes.NewReader(request), io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("unsafe source reached provider: %v", err)
			}
		})
	}
}

func TestComposeAliasDepthAndCanonicalYAMLLimits(t *testing.T) {
	root, _, state, _ := composeSourceFixture(t, "# $COMMENT\n"+composeAliasChain(125))
	if _, err := projectCompose(state, networkEffective{}, "demo", root); err != nil {
		t.Fatalf("valid source at depth limit: %v", err)
	}
	for _, tc := range []struct{ data, want string }{
		{composeAliasChain(126), "deeper than 128"},
		{simpleComposeSource + "    x-cycle: &cycle [*cycle]\n", "alias cycle"},
	} {
		if err := validateCanonicalCompose("demo", []byte(tc.data)); err == nil || !strings.Contains(err.Error(), "invalid canonical YAML") || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("canonical diagnostic = %v, want %q", err, tc.want)
		}
	}
}

func TestComposeImportReusesOnlyIntactBundles(t *testing.T) {
	root, _, _, request := composeSourceFixture(t, simpleComposeSource)
	packet := strings.Replace(string(request), `{"services":`, `{"derived":{"runtime":{"demo":{"ownerUnit":"nas-v2-demo.target"}}},"services":`, 1)
	provider := writeProjectionTestTool(t, "cat\n")
	podlet := writeProjectionTestTool(t, `
test "$1" = "--file"
test -s "$4"
test -z "$NAS_TEST_FAIL_PODLET" || exit 1
printf '[Container]\nImage=example.invalid/web:1\n' > "$2/web.container"
`)
	args := []string{"compose-import", "--service", "demo", "--app-root", root, "--podman", provider, "--provider", provider, "--podlet", podlet}
	t.Setenv("NAS_TEST_FAIL_PODLET", "")
	first := projectionOutput(t, 0, packet, args...)
	var bundle composeNativeBundle
	const name = "nas-v2-demo-web.container"
	if err := json.Unmarshal([]byte(first), &bundle); err != nil || !bytes.Contains(bundle.Files[name], []byte("PartOf=nas-v2-demo.target")) {
		t.Fatal(first, err)
	}
	t.Setenv("NAS_TEST_FAIL_PODLET", "yes")
	if cached := projectionOutput(t, 0, packet, args...); cached != first {
		t.Fatalf("cached import differs: %s", cached)
	}
	path := filepath.Join(root, "demo", composeCacheDirectory, name)
	if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if diag := projectionOutput(t, 1, packet, args...); !strings.Contains(diag, "Compose import command failed") {
		t.Fatal(diag)
	}
	t.Setenv("NAS_TEST_FAIL_PODLET", "")
	if rebuilt := projectionOutput(t, 0, packet, args...); rebuilt != first {
		t.Fatalf("rebuilt import differs: %s", rebuilt)
	}
}
