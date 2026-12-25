package cloudsync

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

const usage = "usage: nas-cloud-sync {run|start|record} TASK\n"

// Main is the command line of the units of the tasks. Only "run" works as the
// service user; "start" and "record" write the status as root.
func Main(ctx context.Context, arguments, environ []string, stderr io.Writer) int {
	environment := backupstatus.EnvironmentMap(environ)
	if len(arguments) != 2 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	path := environment[PolicyEnv]
	if path == "" {
		path = DefaultPolicyPath
	}
	policy, err := LoadPolicy(path)
	if err != nil {
		fmt.Fprintf(stderr, "nas-cloud-sync: %v\n", err)
		return exitFailed
	}
	name := arguments[1]
	if _, known := policy.Tasks[name]; !known {
		fmt.Fprintf(stderr, "nas-cloud-sync: %q is not a task of nas.cloudSync.tasks\n", name)
		return exitUsage
	}
	switch arguments[0] {
	case "run":
		runner := &Runner{
			Policy: policy, Credentials: environment["CREDENTIALS_DIRECTORY"], Runtime: environment["RUNTIME_DIRECTORY"],
			Mountinfo: backupstatus.DefaultMountinfoPath, Log: stderr,
		}
		return runner.Run(ctx, name)
	case "start":
		_, err = policy.runs(name).Start(time.Time{})
	case "record":
		err = record(policy.runs(name), environment)
	default:
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-cloud-sync: %v\n", err)
		return exitFailed
	}
	return 0
}

// record keeps the earlier result when the run was stopped: a stop says
// nothing about the task. systemd reports one as a success with another status.
func record(runs backupstatus.Runs, environment map[string]string) error {
	if environment["SERVICE_RESULT"] == "success" && (environment["EXIT_CODE"] != "exited" || environment["EXIT_STATUS"] != "0") {
		return runs.Discard()
	}
	_, err := runs.Finish(environment, time.Time{})
	return err
}
