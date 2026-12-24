package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pythonFixture writes files below the source directory of service "demo".
func pythonFixture(t *testing.T, files ...string) (appRoot, directory string) {
	t.Helper()
	appRoot = t.TempDir()
	directory = filepath.Join(appRoot, "demo", "src")
	for _, name := range append([]string{"demo.py"}, files...) {
		path := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return appRoot, directory
}

func TestPythonBuildUnitNameIsReserved(t *testing.T) {
	appRoot, directory := pythonFixture(t)
	input := strings.NewReplacer("SOURCE", directory).Replace(`{"services":{
		"demo":{"name":"Demo","runtime":{"type":"python","image":"python:3-slim","source":"SOURCE","uid":1500,"gid":1500,"entrypoint":{"module":"demo"}},"workload":{"kind":"daemon"}},
		"demo-build":{"name":"Other","runtime":{"type":"oci","image":"example"},"workload":{"kind":"daemon"}}},
		"derived":{"runtime":{"demo":{"ownerUnit":"nas-v2-demo.service"},"demo-build":{"ownerUnit":"nas-v2-demo-build.service"}}}}`)
	_, err := projectSystemd([]byte(input), systemdProjectionOptions{output: t.TempDir(), appRoot: appRoot})
	if err == nil || !strings.Contains(err.Error(), "takes the unit name of the image build") {
		t.Fatalf("error = %v", err)
	}
}
