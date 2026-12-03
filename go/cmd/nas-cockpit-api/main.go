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

// @ trusted
// @ decreases _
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

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures res == 0 || res == 1 || res == 2
func cli(args []string, uid int, stdin io.Reader, stdout, stderr io.Writer, run func(string, payload) error) (res int) {
	if len(args) != 0 && isHelp(args[0]) {
		usage(stdout, "")
		return 0
	}
	var name string
	var selected action
	var known bool
	if len(args) > 0 {
		name = args[0]
		selected, known = lookupAction(name)
		options := args[1:]
		// @ assert forall j int :: { &options[j] } 0 <= j && j < len(options) ==> &options[j] == &args[j+1]
		// @ assert forall j int :: { &options[j] } 0 <= j && j < len(options) ==> acc(&options[j], _)
		if end := slices.Index(options, "--"); end >= 0 {
			options = options[:end]
		}
		if known && containsHelp(options) {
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
	positional, err /*@, cut @*/ := actionArgs(name, selected, args[1:])
	if err != nil {
		usage(stderr, name)
		fmt.Fprintln(stderr, "nas-cockpit-api: "+err.Error())
		return 2
	}
	var request payload = emptyPayload{}
	// @ assert uid == 0 && known && isAction(name)
	if selected.parse != nil {
		request, err = parseWith(selected, positional, stdin)
	}
	if err == nil {
		// @ assert uid == 0 && known && isAction(name) && request != nil
		err = dispatch(run, name, request)
	}
	if err != nil {
		fmt.Fprintln(stderr, "nas-cockpit-api: "+err.Error())
		return 1
	}
	return 0
}

// @ ghost
// @ pure
// @ decreases
// @ func isAction(name string) bool {
// @ 	return name == "overview" ||
// @ 		name == "operations" ||
// @ 		name == "first-start-status" ||
// @ 		name == "first-start-job-status" ||
// @ 		name == "first-start" ||
// @ 		name == "first-start-reconcile" ||
// @ 		name == "action" ||
// @ 		name == "managed-service" ||
// @ 		name == "source-control" ||
// @ 		name == "update-control" ||
// @ 		name == "serve"
// @ }

// @ ghost
// @ pure
// @ decreases
// @ func arity(name string) int {
// @ 	return name == "first-start-job-status" || name == "action" || name == "serve" ? 1 : (name == "managed-service" ? 2 : 0)
// @ }

// @ trusted
// @ ensures ok ==> isAction(name) && len(a.arguments) == arity(name)
// @ ensures ok && (name == "first-start" || name == "first-start-job-status") ==> a.parse != nil
// @ decreases _
func lookupAction(name string) (a action, ok bool) {
	a, ok = actions[name]
	return a, ok
}

// @ trusted
// @ requires 0 <= i && i < len(args)
// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures len(res) == len(args) - 1
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
// @ ensures forall j int :: { res[j] } 0 <= j && j < i ==> res[j] == args[j]
// @ ensures forall j int :: { res[j] } i <= j && j < len(res) ==> res[j] == args[j+1]
// @ decreases _
func withoutIndex(args []string, i int) (res []string) {
	return append(slices.Clone(args[:i]), args[i+1:]...)
}

// @ trusted
// @ decreases _
func containsHelp(options []string) bool { return slices.ContainsFunc(options, isHelp) }

// @ trusted
// @ ensures err == nil ==> res != nil
// @ ensures err != nil ==> err.ErrorMem()
// @ decreases _
func parseWith(selected action, positional []string, stdin io.Reader) (res payload, err error) {
	return selected.parse(positional, stdin)
}

// @ trusted
// @ decreases _
// @ ensures err != nil ==> err.ErrorMem()
func dispatch(run func(string, payload) error, name string, request payload) (err error) {
	return run(name, request)
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ requires len(selected.arguments) == arity(name)
// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures err != nil ==> err.ErrorMem()
// @ ensures err == nil ==> forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j], _)
// @ ensures err == nil && name != "serve" ==> len(res) == arity(name)
// @ ensures err == nil && name == "managed-service" ==> res[1] == "off" || res[1] == "on-demand" || res[1] == "always"
// @ ensures err == nil && name != "serve" ==> 0 <= cut && cut <= len(res) && forall j int :: { res[j] } 0 <= j && j < cut ==> !strings.HasPrefix(res[j], "-") || res[j] == "-"
// @ ensures err == nil && name != "serve" ==> cut <= len(args) && forall j int :: { res[j] } 0 <= j && j < cut ==> res[j] == args[j]
// @ ensures err == nil && name == "serve" ==> len(res) <= 1
func actionArgs(name string, selected action, args []string) (res []string, err error /*@, ghost cut int @*/) {
	if name == "serve" {
		if len(args) == 1 {
			key, value, ok := strings.Cut(args[0], "=")
			if ok && key == "--socket-path" {
				return []string{value}, nil /*@, 0 @*/
			}
		}
		if len(args) == 2 && args[0] == "--socket-path" && !strings.HasPrefix(args[1], "-") {
			return args[1:], nil /*@, 0 @*/
		}
		if len(args) == 0 {
			return nil, nil /*@, 0 @*/
		}
		return nil, errors.New("expected --socket-path SOCKET_PATH") /*@, 0 @*/
	}
	rest := args
	// @ ghost c := len(args)
	// @ invariant forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
	// @ invariant len(args) > 0 ==> 0 <= i0 && i0 <= len(args)
	// @ invariant rest === args && c == len(args)
	// @ invariant len(args) > 0 ==> forall j int :: { args[j] } 0 <= j && j < i0 ==> !strings.HasPrefix(args[j], "-") || args[j] == "-"
	for i, arg := range args /*@ with i0 @*/ {
		if arg == "--" {
			rest = withoutIndex(args, i)
			// @ c = i
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			return nil, errors.New("unexpected option") /*@, 0 @*/
		}
	}
	if len(rest) != len(selected.arguments) {
		return nil, errors.New("incorrect number of arguments") /*@, 0 @*/
	}
	if name == "managed-service" && rest[1] != "off" && rest[1] != "on-demand" && rest[1] != "always" {
		return nil, errors.New("Invalid service mode") /*@, 0 @*/
	}
	return rest, nil /*@, c @*/
}

// @ requires request != nil
func runWorker(name string, request payload) error {
	if !filepath.IsAbs(workerPath) {
		return errors.New("Cockpit action worker path is not configured")
	}
	args, body := request.workerInput()
	argv := append( /*@ perm(1/2), @*/ []string{workerPath, name}, args...)
	// @ assert len(argv) == 2 + len(args) && argv[0] == workerPath && argv[1] == name
	return handoff(argv, body)
}

// @ trusted
// @ decreases _
func handoff(argv []string, body []byte) error {
	if body != nil {
		if err := replaceStdin(body); err != nil {
			return err
		}
	}
	// Preserve the worker's PID, signals and exit status for Cockpit and systemd.
	return unix.Exec(workerPath, argv, os.Environ())
}

// @ trusted
// @ decreases _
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

// @ trusted
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j], _)
// @ decreases _
func processArgs() (res []string) { return os.Args[1:] }

func main() {
	os.Exit(cli(processArgs(), os.Geteuid(), os.Stdin, os.Stdout, os.Stderr, runWorker))
}
