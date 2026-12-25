package nasdoctor

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// Human renders the report for a terminal.
func Human(report Report) string {
	lines := []string{
		"NAS doctor: " + report.Status,
		fmt.Sprintf("Checks: %d ok, %d warning, %d critical, %d info", report.Summary.OK, report.Summary.Warning, report.Summary.Critical, report.Summary.Info),
	}
	for _, area := range report.Areas {
		line := fmt.Sprintf("%-14s %s", area.Label, area.State)
		if area.State != "ok" {
			line += ": " + area.Summary
		}
		lines = append(lines, line)
	}
	for _, item := range report.Checks {
		line := fmt.Sprintf("[%-13s] %s: %s", strings.ToUpper(string(item.Status)), item.ID, item.Summary)
		if item.Detail != nil && *item.Detail != "" {
			line += " — " + *item.Detail
		}
		lines = append(lines, line)
		if item.Remediation != nil && *item.Remediation != "" {
			lines = append(lines, "  Next: "+*item.Remediation)
		}
	}
	return strings.Join(lines, "\n")
}

// ExitCode maps the report status to the process exit code.
func ExitCode(report Report) int {
	switch report.Status {
	case "healthy":
		return 0
	case "degraded":
		return 1
	}
	return 2
}

const usageText = "usage: nas-doctor [-h] [--json] [--deep] [--wait]\n"

// awaitOperation returns when no privileged operation runs, or after limit.
// An operation such as an unlock stops and starts units, which would be reported
// as failures.
func (d *Doctor) awaitOperation(limit, interval time.Duration) {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(interval) {
		if state, err := d.operationState(); err != nil || len(state.BusyClasses) == 0 {
			return
		}
	}
}

// Run is the nas-doctor command line.
func Run(args []string, getenv Getenv, stdout, stderr io.Writer) int {
	var jsonOutput, deep, wait bool
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			fmt.Fprint(stdout, usageText+"\nProduce one machine-readable appliance authority, drift, and recovery report.\n\noptions:\n  -h, --help  show this help message and exit\n  --json      Emit the complete JSON report\n  --deep      Include deeper privileged state and consistency checks\n  --wait      Let a running privileged operation finish first, for up to 30 minutes\n")
			return 0
		case "--json":
			jsonOutput = true
		case "--deep":
			deep = true
		case "--wait":
			wait = true
		default:
			fmt.Fprintf(stderr, "%snas-doctor: error: unrecognized arguments: %s\n", usageText, arg)
			return 2
		}
	}
	cfg, err := ConfigFromEnv(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "nas-doctor: %v\n", err)
		return 1
	}
	doctor := New(cfg)
	if wait {
		doctor.awaitOperation(30*time.Minute, 5*time.Second)
	}
	report := doctor.Build(deep)
	if jsonOutput {
		encoded, err := nascommon.MarshalIndentJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "nas-doctor: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(encoded)
	} else {
		fmt.Fprintln(stdout, Human(report))
	}
	return ExitCode(report)
}
