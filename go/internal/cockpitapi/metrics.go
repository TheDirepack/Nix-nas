package cockpitapi

import (
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/monitor"
)

// metricsSteps gives each span between 72 and 90 points.
var metricsSteps = map[string]struct{ span, step time.Duration }{
	"6h":  {6 * time.Hour, 5 * time.Minute},
	"24h": {24 * time.Hour, 20 * time.Minute},
	"7d":  {7 * 24 * time.Hour, 2 * time.Hour},
	"30d": {30 * 24 * time.Hour, 8 * time.Hour},
}

// MetricsReport holds the charts of one time span. Times are Unix seconds.
type MetricsReport struct {
	Available bool            `json:"available"`
	Start     int64           `json:"start"`
	End       int64           `json:"end"`
	Step      int64           `json:"step"`
	Charts    []monitor.Chart `json:"charts"`
	// Problems are those that an alert reported and that last.
	Problems []monitor.Problem `json:"problems"`
	// UPS is missing on a NAS without one.
	UPS *monitor.UPS `json:"ups,omitempty"`
}

// Metrics reads the history of the measurements, the open alerts and the state of the UPS.
func (a *App) Metrics(span MetricsRange) (MetricsReport, error) {
	report := MetricsReport{Available: a.Cfg.Monitoring, Charts: []monitor.Chart{}, Problems: []monitor.Problem{}}
	if !report.Available {
		return report, nil
	}
	size := metricsSteps[span.String()]
	report.Step = int64(size.step / time.Second)
	// Whole steps keep the points in place from one refresh to the next.
	report.End = (time.Now().Unix()/report.Step + 1) * report.Step
	report.Start = report.End - int64(size.span/time.Second)
	var err error
	if report.Problems, report.UPS, err = monitor.Open(a.Cfg.Alerts); err != nil {
		return report, err
	}
	report.Charts, err = monitor.Charts(a.Cfg.Alerts, report.Start, report.End, report.Step)
	return report, err
}
