package cockpitapi

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMetricsShowTheHistoryAndTheOpenAlerts(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.Alerts = t.TempDir()
	span, err := NewMetricsRange("6h")
	if err != nil {
		t.Fatal(err)
	}
	if report, err := env.app.Metrics(span); err != nil || report.Available || report.Charts == nil || report.Problems == nil {
		t.Fatalf("without measurements: %+v %v", report, err)
	}
	env.app.Cfg.Monitoring = ConfigFromLookup(func(key string) (string, bool) { return "1", key == "NAS_MONITORING" }).Monitoring
	now := time.Now()
	for name, text := range map[string]string{
		"problems.json": `{"problems":{"a":{"title":"Hot","since":5,"told":6},"b":{"title":"Not told yet","since":7}},"ups":{"read":9,"flags":["OB"],"charge":40}}`,
		"history/" + now.UTC().Format("2006-01-02") + ".jsonl": fmt.Sprintf("{\"t\":%d,\"cpu\":12.34}\n", now.Unix()),
	} {
		path := filepath.Join(env.app.Cfg.Alerts, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := env.app.Metrics(span)
	if err != nil || !report.Available || report.End-report.Start != 21600 || report.End%report.Step != 0 || len(report.Charts) != 4 {
		t.Fatalf("%+v %v", report, err)
	}
	// The newest measurement is in the last step, which has not ended yet.
	if cpu := report.Charts[0].Series; len(cpu) != 1 || cpu[0].Points[0] != [2]int64{report.End, 123} {
		t.Errorf("cpu: %+v", cpu)
	}
	if ups := report.UPS; ups == nil || ups.Read != 9 || *ups.Charge != 40 {
		t.Errorf("UPS: %+v", ups)
	}
	if len(report.Problems) != 1 || report.Problems[0].Title != "Hot" {
		t.Errorf("problems: %+v", report.Problems)
	}
}
