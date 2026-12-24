package apply

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func TestChangedAuthorityIsRejectedBeforeCompilation(t *testing.T) {
	revision := strings.Repeat("a", 64)
	packet := filepath.Join(t.TempDir(), "budget.json")
	if err := checkBudgetRevision(revision, ""); err != nil {
		t.Fatalf("no packet must disable the check: %v", err)
	}
	for _, digest := range []string{strings.Repeat("0", 64), ""} {
		body, _ := json.Marshal(map[string]string{"desiredSha256": digest})
		if err := os.WriteFile(packet, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkBudgetRevision(revision, packet); err == nil || !strings.Contains(err.Error(), "changed after apply budgeting") {
			t.Fatalf("stale digest %q accepted: %v", digest, err)
		}
	}
	body, _ := json.Marshal(map[string]string{"desiredSha256": revision})
	if err := os.WriteFile(packet, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkBudgetRevision(revision, packet); err != nil {
		t.Fatalf("matching digest rejected: %v", err)
	}
	if err := checkBudgetRevision(revision, filepath.Join(filepath.Dir(packet), "missing.json")); err == nil {
		t.Fatal("a missing budget packet must fail closed")
	}
}

const resilienceInput = `{"services":{
"good":{"name":"Good","enabled":true,"managed":true,"runtime":{"type":"oci","image":"docker.io/library/nginx:1"},
"workload":{"kind":"daemon","activation":"persistent"}},
"broken":{"name":"Broken","enabled":true,"managed":true,"runtime":{"type":"compose","source":"/nonexistent/compose.yaml"},
"workload":{"kind":"daemon","activation":"persistent"}}},
"derived":{"runtime":{"good":{"ownerUnit":"nas-v2-good.service"},"broken":{"ownerUnit":"nas-v2-broken.target"}}}}`

func TestBrokenApplicationIsLeftOutOnlyWhereItIsTolerated(t *testing.T) {
	options := projection.Options{Output: t.TempDir(), AppRoot: t.TempDir(), Runner: "/bin/nas-v2", Systemctl: "/bin/systemctl"}
	if _, err := projection.ProjectSystemd([]byte(resilienceInput), options); err == nil || !strings.Contains(err.Error(), `service "broken"`) {
		t.Fatalf("a change that breaks an application must be refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		applied *unitplan.State
		allowed bool
	}{
		{"first apply after a boot", nil, true},
		{"left out by the boot", &unitplan.State{Lifecycle: unitplan.Lifecycle{Skipped: map[string]string{"broken": "x"}}}, true},
		{"ran before", &unitplan.State{}, false},
	} {
		apply := Apply{Systemd: options}
		apply.Tolerate(tc.applied)
		projection, err := projection.ProjectSystemd([]byte(resilienceInput), apply.Systemd)
		if (err == nil) != tc.allowed {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err != nil {
			continue
		}
		if !slices.Equal(projection.Manifest.StartUnits, []string{"nas-v2-good.service"}) || projection.Manifest.Skipped["broken"] == "" {
			t.Fatalf("%s: manifest %+v", tc.name, projection.Manifest)
		}
		for path := range projection.Files {
			if strings.Contains(path, "broken") {
				t.Fatalf("%s: a partial projection was kept: %s", tc.name, path)
			}
		}
	}
}
