package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
)

// worker carries out one admitted request. Its precondition is the admission
// rule: root, a known action and the payload of that action.
type worker interface {
	// @ requires uid == 0 && admits(name, request)
	run(name string, request payload /*@, ghost uid int @*/) (err error)
}

func usage(out io.Writer, name string) {
	if name == "" {
		fmt.Fprintf(out, "usage: nas-cockpit-api [-h] {%s} ...\n", strings.Join(actionNames(), ","))
		fmt.Fprintln(out, "\nAllow-listed privileged backend for the Cockpit NAS page.")
		return
	}
	argument, _ := lookupAction(name)
	if argument != "" {
		argument = " " + argument
	}
	fmt.Fprintf(out, "usage: nas-cockpit-api %s [-h]%s\n", name, argument)
}

// @ pure
// @ decreases
func isHelp(arg string) bool { return arg == "-h" || arg == "--help" }

// @ requires target != nil
// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures res == 0 || res == 1 || res == 2 || res == exitUncertain
func cli(args []string, uid int, stdin io.Reader, stdout, stderr io.Writer, target worker) (res int) {
	if len(args) != 0 && isHelp(args[0]) {
		usage(stdout, "")
		return 0
	}
	var name string
	var known bool
	if len(args) > 0 {
		name = args[0]
		_, known = lookupAction(name)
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
	positional, err /*@, cut @*/ := actionArgs(name, args[1:])
	if err != nil {
		usage(stderr, name)
		fmt.Fprintln(stderr, "nas-cockpit-api:", err)
		return 2
	}
	request, err := parseRequest(name, positional, stdin)
	if err == nil {
		err = target.run(name, request /*@, uid @*/)
	}
	if err != nil {
		fmt.Fprintln(stderr, "nas-cockpit-api:", err)
		return failureStatus(err)
	}
	return 0
}

// exitUncertain says that the appliance may have changed. The page offers no
// blind retry then.
const exitUncertain = 3

// failureStatus tells a refused request, which changed nothing, from a failure
// after a change.
//
// @ ensures res == 1 || res == exitUncertain
// @ decreases
func failureStatus(err error) (res int) {
	if isUncertain(err) {
		return exitUncertain
	}
	return 1
}

// @ ghost
// @ pure
// @ decreases
// @ func isAction(name string) bool {
// @ 	return name == "overview" ||
// @ 		name == "operations" ||
// @ 		name == "first-start-status" ||
// @ 		name == "first-start-job-status" ||
// @ 		name == "first-start-reconcile" ||
// @ 		name == "action" ||
// @ 		name == "source-control" ||
// @ 		name == "update-control" ||
// @ 		name == "services-document" ||
// @ 		name == "services-set" ||
// @ 		name == "services-replace" ||
// @ 		name == "services-review" ||
// @ 		name == "services-remove" ||
// @ 		name == "services-split" ||
// @ 		name == "services-update" ||
// @ 		name == "disks" ||
// @ 		name == "disks-review" ||
// @ 		name == "disks-change" ||
// @ 		name == "disks-stop-test" ||
// @ 		name == "database-copy" ||
// @ 		name == "ca-certificate" ||
// @ 		name == "update-keep" ||
// @ 		name == "audit" ||
// @ 		name == "metrics" ||
// @ 		name == "agents" ||
// @ 		name == "agents-set" ||
// @ 		name == "agents-answer" ||
// @ 		name == "presets" ||
// @ 		name == "preset-review" ||
// @ 		name == "preset-install" ||
// @ 		name == "serve"
// @ }

// @ ghost
// @ pure
// @ decreases
// @ func arity(name string) int {
// @ 	return name == "first-start-job-status" || name == "action" || name == "serve" ? 1 : 0
// @ }

// @ trusted
// @ decreases _
func isUncertain(err error) bool { return errors.As(err, new(*cockpitapi.UncertainError)) }

// lookupAction is the allow-list. It returns the name of the one argument that
// an action takes, or "".
//
// @ ensures known == isAction(name)
// @ ensures (argument != "") == (arity(name) == 1)
// @ decreases
func lookupAction(name string) (argument string, known bool) {
	switch name {
	case "first-start-job-status":
		return "job_id", true
	case "action":
		return "name", true
	case "serve":
		return "[--socket-path SOCKET_PATH]", true
	case "overview", "operations", "first-start-status", "first-start-reconcile", "source-control", "update-control",
		"services-document", "services-set", "services-replace", "services-review", "services-remove", "services-split", "services-update",
		"disks", "disks-review", "disks-change", "disks-stop-test",
		"database-copy", "ca-certificate", "update-keep", "audit", "metrics", "agents", "agents-set", "agents-answer",
		"presets", "preset-review", "preset-install":
		return "", true
	}
	return "", false
}

// @ ensures len(res) == 31
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j]) && isAction(res[j])
// @ decreases
func actionNames() (res []string) {
	return []string{
		"action", "agents", "agents-answer", "agents-set", "audit", "ca-certificate", "database-copy", "disks", "disks-change", "disks-review", "disks-stop-test", "first-start-job-status", "first-start-reconcile", "first-start-status", "metrics", "operations", "overview",
		"preset-install", "preset-review", "presets",
		"serve", "services-document", "services-remove", "services-replace", "services-review", "services-set",
		"services-split", "services-update", "source-control", "update-control", "update-keep",
	}
}

// withoutIndex returns args without the element at i, in a new slice.
//
// @ requires 0 <= i && i < len(args)
// @ preserves forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures len(res) == len(args) - 1
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
// @ ensures forall j int :: { res[j] } 0 <= j && j < i ==> res[j] == args[j]
// @ ensures forall j int :: { res[j] } i <= j && j < len(res) ==> res[j] == args[j+1]
// @ decreases
func withoutIndex(args []string, i int) (res []string) {
	res = make([]string, len(args)-1)
	// @ invariant 0 <= n && n <= len(res) && len(res) == len(args) - 1
	// @ invariant forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
	// @ invariant forall j int :: { res[j] } 0 <= j && j < n && j < i ==> res[j] == args[j]
	// @ invariant forall j int :: { res[j] } i <= j && j < n ==> res[j] == args[j+1]
	// @ decreases len(res) - n
	for n := 0; n < len(res); n++ {
		if n < i {
			res[n] = args[n]
		} else {
			res[n] = args[n+1]
		}
	}
	return res
}

// @ preserves forall j int :: { &options[j] } 0 <= j && j < len(options) ==> acc(&options[j], _)
// @ ensures res == exists j int :: { options[j] } 0 <= j && j < len(options) && (options[j] == "-h" || options[j] == "--help")
// @ decreases
func containsHelp(options []string) (res bool) {
	// @ invariant 0 <= i && i <= len(options)
	// @ invariant forall j int :: { &options[j] } 0 <= j && j < len(options) ==> acc(&options[j], _)
	// @ invariant forall j int :: { options[j] } 0 <= j && j < i ==> options[j] != "-h" && options[j] != "--help"
	// @ decreases len(options) - i
	for i := 0; i < len(options); i++ {
		if isHelp(options[i]) {
			return true
		}
	}
	return false
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures err != nil ==> err.ErrorMem()
// @ ensures err == nil ==> forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j], _)
// @ ensures err == nil && name != "serve" ==> len(res) == arity(name)
// @ ensures err == nil && name != "serve" ==> 0 <= cut && cut <= len(res) && forall j int :: { res[j] } 0 <= j && j < cut ==> !strings.HasPrefix(res[j], "-") || res[j] == "-"
// @ ensures err == nil && name != "serve" ==> cut <= len(args) && forall j int :: { res[j] } 0 <= j && j < cut ==> res[j] == args[j]
// @ ensures err == nil && name == "serve" ==> len(res) <= 1
func actionArgs(name string, args []string) (res []string, err error /*@, ghost cut int @*/) {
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
			// Typed nils: an untyped nil pair defeats the ghost-return encoding.
			return []string(nil), error(nil) /*@, 0 @*/
		}
		return nil, errors.New("expected --socket-path SOCKET_PATH") /*@, 0 @*/
	}
	wanted := 0
	if argument, _ := lookupAction(name); argument != "" {
		wanted = 1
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
	if len(rest) != wanted {
		return nil, errors.New("incorrect number of arguments") /*@, 0 @*/
	}
	return rest, nil /*@, c @*/
}

// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j], _)
func processArgs() (res []string) {
	args := os.Args
	// @ os.ArgsMem()
	if len(args) == 0 {
		return nil
	}
	res = args[1:]
	// @ assert forall j int :: { &res[j] } 0 <= j && j < len(res) ==> &res[j] == &args[j+1]
	return res
}

func main() {
	os.Exit(cli(processArgs(), os.Geteuid(), os.Stdin, os.Stdout, os.Stderr, processWorker{}))
}
