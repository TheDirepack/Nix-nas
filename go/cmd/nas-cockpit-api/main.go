package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// Set by the Nix build to the immutable Python worker executable.
var workerPath string

type action struct {
	arguments []string
	parse     func([]string, io.Reader) (payload, error)
}

var actions = map[string]action{
	"overview":               {},
	"operations":             {},
	"first-start-status":     {},
	"first-start-job-status": {[]string{"job_id"}, parseJob},
	"first-start":            {parse: parseFirstStart},
	"first-start-reconcile":  {parse: parseReconcile},
	"action":                 {[]string{"name"}, parseJobAction},
	"managed-service":        {[]string{"service", "{off,on-demand,always}"}, parseService},
	"source-control":         {parse: parseOperation("source-control")},
	"update-control":         {parse: parseOperation("update")},
	"serve":                  {[]string{"[--socket-path SOCKET_PATH]"}, parseSocket},
}

func usage(out io.Writer, name string) {
	if name != "" {
		fmt.Fprintf(out, "usage: nas-cockpit-api %s [-h]", name)
		for _, argument := range actions[name].arguments {
			fmt.Fprint(out, " ", argument)
		}
		fmt.Fprintln(out)
		return
	}
	names := make([]string, 0, len(actions))
	for name := range actions {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintf(out, "usage: nas-cockpit-api [-h] {%s} ...\n", strings.Join(names, ","))
	fmt.Fprintln(out, "\nAllow-listed privileged backend for the Cockpit NAS page.")
}

func isHelp(arg string) bool { return arg == "-h" || arg == "--help" }

func cli(args []string, uid int, stdin io.Reader, stdout, stderr io.Writer, run func(string, payload) error) int {
	if len(args) != 0 && isHelp(args[0]) {
		usage(stdout, "")
		return 0
	}
	var name string
	var selected action
	var known bool
	if len(args) > 0 {
		name = args[0]
		selected, known = actions[name]
		options := args[1:]
		if end := slices.Index(options, "--"); end >= 0 {
			options = options[:end]
		}
		if known && slices.ContainsFunc(options, isHelp) {
			usage(stdout, name)
			return 0
		}
	}
	if uid != 0 {
		fmt.Fprintln(stderr, "nas-cockpit-api requires Cockpit superuser escalation")
		return 1
	}
	if !known {
		usage(stderr, "")
		fmt.Fprintln(stderr, "nas-cockpit-api: a supported command is required")
		return 2
	}
	positional, err := actionArgs(name, selected, args[1:])
	if err != nil {
		usage(stderr, name)
		fmt.Fprintln(stderr, "nas-cockpit-api: "+err.Error())
		return 2
	}
	var request payload = emptyPayload{}
	if selected.parse != nil {
		request, err = selected.parse(positional, stdin)
	}
	if err == nil {
		err = run(name, request)
	}
	if err != nil {
		fmt.Fprintln(stderr, "nas-cockpit-api: "+err.Error())
		return 1
	}
	return 0
}

func actionArgs(name string, selected action, args []string) ([]string, error) {
	if name == "serve" {
		if len(args) == 1 {
			key, value, ok := strings.Cut(args[0], "=")
			if ok && key == "--socket-path" {
				return []string{value}, nil
			}
		}
		if len(args) == 2 && args[0] == "--socket-path" && !strings.HasPrefix(args[1], "-") {
			return args[1:], nil
		}
		if len(args) == 0 {
			return nil, nil
		}
		return nil, errors.New("expected --socket-path SOCKET_PATH")
	}
	for i, arg := range args {
		if arg == "--" {
			args = append(slices.Clone(args[:i]), args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			return nil, errors.New("unexpected option")
		}
	}
	if len(args) != len(selected.arguments) {
		return nil, errors.New("incorrect number of arguments")
	}
	if name == "managed-service" && args[1] != "off" && args[1] != "on-demand" && args[1] != "always" {
		return nil, errors.New("Invalid service mode")
	}
	return args, nil
}

func runWorker(name string, request payload) error {
	if !filepath.IsAbs(workerPath) {
		return errors.New("Cockpit action worker path is not configured")
	}
	args, body := request.workerInput()
	argv := append([]string{workerPath, name}, args...)
	if body != nil {
		if err := replaceStdin(body); err != nil {
			return err
		}
	}
	// Preserve the worker's PID, signals and exit status for Cockpit and systemd.
	return unix.Exec(workerPath, argv, os.Environ())
}

func replaceStdin(body []byte) error {
	// First-start credentials travel through an anonymous memory-backed descriptor.
	fd, err := unix.MemfdCreate("nas-cockpit-request", unix.MFD_CLOEXEC)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "nas-cockpit-request") // #nosec G115 -- memfd_create succeeded
	defer file.Close()
	if _, err := file.Write(body); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return unix.Dup3(fd, unix.Stdin, 0)
}

func main() {
	os.Exit(cli(os.Args[1:], os.Geteuid(), os.Stdin, os.Stdout, os.Stderr, runWorker))
}
