package backupstatus

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	prog  = "nas-backup-status"
	usage = "usage: nas-backup-status [-h] [--policy POLICY] [--mountinfo MOUNTINFO]\n                         {status,check-readiness,start,record} ...\n"
)

type usageError struct{ message string }

func (e usageError) Error() string { return e.message }

type arguments struct {
	policy, mountinfo, command, name string
	help                             bool
}

func parseArguments(argv []string, policy, mountinfo string) (arguments, error) {
	args := arguments{policy: policy, mountinfo: mountinfo}
	options := map[string]*string{"--policy": &args.policy, "--mountinfo": &args.mountinfo}
	i := 0
	for ; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-h" || arg == "--help" {
			args.help = true
			return args, nil
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		name, value, hasValue := strings.Cut(arg, "=")
		target := options[name]
		if target == nil {
			return args, usageError{"unrecognized arguments: " + strings.Join(argv[i:], " ")}
		}
		if !hasValue {
			if i+1 >= len(argv) || (strings.HasPrefix(argv[i+1], "-") && len(argv[i+1]) > 1) {
				return args, usageError{"argument " + name + ": expected one argument"}
			}
			i++
			value = argv[i]
		}
		*target = value
	}
	if i >= len(argv) {
		return args, usageError{"the following arguments are required: command"}
	}
	args.command = argv[i]
	rest := argv[i+1:]
	switch args.command {
	case "status", "check-readiness":
		if len(rest) > 0 {
			return args, usageError{"unrecognized arguments: " + strings.Join(rest, " ")}
		}
	case "start", "record":
		if len(rest) == 0 {
			return args, usageError{"the following arguments are required: name"}
		}
		if !slices.Contains(RecordNames, rest[0]) {
			return args, usageError{fmt.Sprintf("argument name: invalid choice: '%s' (choose from %s)", rest[0], strings.Join(RecordNames, ", "))}
		}
		if len(rest) > 1 {
			return args, usageError{"unrecognized arguments: " + strings.Join(rest[1:], " ")}
		}
		args.name = rest[0]
	default:
		return args, usageError{fmt.Sprintf("argument command: invalid choice: '%s' (choose from status, check-readiness, start, record)", args.command)}
	}
	return args, nil
}

// Run implements the nas-backup-status command and returns its exit code.
// environ holds KEY=VALUE entries as returned by os.Environ.
func Run(argv, environ []string, stdout, stderr io.Writer) int {
	env := EnvironmentMap(environ)
	lookup := func(key string) (string, bool) { value, ok := env[key]; return value, ok }
	args, err := parseArguments(argv, environmentPath(lookup, PolicyEnv, DefaultPolicyPath), environmentPath(lookup, MountinfoEnv, DefaultMountinfoPath))
	var usageErr usageError
	if errors.As(err, &usageErr) {
		fmt.Fprintf(stderr, "%s%s: error: %s\n", usage, prog, usageErr.message)
		return 2
	}
	if args.help {
		fmt.Fprint(stdout, usage+"\nInterpret the configured Restic recovery backup for status and readiness.\n")
		return 0
	}
	code, err := execute(args, env, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s\n", prog, err)
		var statusErr *Error
		if errors.As(err, &statusErr) {
			return 2
		}
		return 1
	}
	return code
}

func execute(args arguments, env map[string]string, stdout, stderr io.Writer) (int, error) {
	policy, err := LoadPolicy(args.policy)
	if err != nil {
		return 0, err
	}
	switch args.command {
	case "start":
		_, err = WriteAttempt(policy, args.name, time.Time{})
		return 0, err
	case "record":
		_, err = WriteRecord(policy, args.name, env, time.Time{})
		return 0, err
	}
	mounts := ReadMountinfo(args.mountinfo)
	if args.command == "check-readiness" {
		failures := CheckReadiness(policy, mounts)
		for _, failure := range failures {
			fmt.Fprintln(stderr, failure)
		}
		if len(failures) > 0 {
			return 1, nil
		}
		return 0, nil
	}
	encoded, err := json.MarshalIndent(BackupStatus(policy, mounts), "", "  ")
	if err != nil {
		return 0, err
	}
	_, err = fmt.Fprintf(stdout, "%s\n", encoded)
	return 0, err
}

// EnvironmentMap converts KEY=VALUE entries as returned by os.Environ.
func EnvironmentMap(environ []string) map[string]string {
	values := make(map[string]string, len(environ))
	for _, entry := range environ {
		if key, value, found := strings.Cut(entry, "="); found && key != "" {
			values[key] = value
		}
	}
	return values
}
