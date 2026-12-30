package cloudsync

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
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
			Mountinfo: backupstatus.DefaultMountinfoPath, Btrfs: storage.BtrfsSysfs, Log: stderr,
		}
		return runner.Run(ctx, name)
	case "start":
		_, err = policy.runs(name).Start(time.Time{})
	case "record":
		_, err = policy.runs(name).Finish(environment, time.Time{})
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
