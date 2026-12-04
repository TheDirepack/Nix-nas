package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

const prog = "nas-operation-run"

const usageText = `usage: nas-operation-run [-h] [--action ACTION]
                         --class {appliance,first-start,identity,network,runtime,secrets,state,storage,update}
                         [--validate-current] [--forward-termination]
                         ...
`

const helpText = usageText + `
Run a command while holding the NAS appliance mutation lock.

positional arguments:
  command               Command argv after --

options:
  -h, --help            show this help message and exit
  --action ACTION       Human-readable operation name for diagnostics
  --class {appliance,first-start,identity,network,runtime,secrets,state,storage,update}
                        Diagnostic mutation class; repeat as needed.
  --validate-current    Validate the inherited parent coordination token
                        instead of launching a command.
  --forward-termination
                        Keep the lock while the child handles termination
                        signals.
`

type options struct {
	action             string
	hasAction          bool
	classes            []string
	validateCurrent    bool
	forwardTermination bool
	command            []string
}

// usageError carries an argparse-style failure (exit 2) or a help request (exit 0).
type usageError struct {
	message string
	help    bool
}

func (e *usageError) Error() string { return e.message }

var longOptions = []string{"--help", "--action", "--class", "--validate-current", "--forward-termination"}

var negativeNumber = regexp.MustCompile(`^-\d+$|^-\d*\.\d+$`)

// optionLike mirrors argparse's classification of an argument as an option string.
func optionLike(arg string) bool {
	if len(arg) < 2 || arg[0] != '-' {
		return false
	}
	if strings.HasPrefix(arg, "--") && matchLong(arg) != "" {
		return true
	}
	if negativeNumber.MatchString(arg) {
		return false
	}
	return !strings.Contains(arg, " ")
}

// matchLong resolves an exact or unambiguously abbreviated long option, with or without =value.
func matchLong(arg string) string {
	name, _, _ := strings.Cut(arg, "=")
	var found string
	for _, option := range longOptions {
		if option == name {
			return option
		}
		if strings.HasPrefix(option, name) && len(name) > 2 {
			if found != "" {
				return ""
			}
			found = option
		}
	}
	return found
}

func pyRepr(s string) string {
	quote := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = `"`
	}
	var b strings.Builder
	b.WriteString(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case string(r) == quote:
			b.WriteString(`\` + quote)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(quote)
	return b.String()
}

// parseArgs reproduces the argparse grammar of the Python CLI: options
// anywhere before the first positional, then everything after (including a
// leading "--") is the command remainder.
func parseArgs(args []string) (options, *usageError) {
	var opts options
	var unrecognized []string
	valueFor := func(display string, index *int, explicit *string) (string, *usageError) {
		if explicit != nil {
			return *explicit, nil
		}
		if *index+1 >= len(args) || args[*index+1] == "--" || optionLike(args[*index+1]) {
			return "", &usageError{message: fmt.Sprintf("argument %s: expected one argument", display)}
		}
		*index++
		return args[*index], nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !optionLike(arg) {
			opts.command = append([]string{}, args[i:]...)
			break
		}
		if !strings.HasPrefix(arg, "--") {
			if arg == "-h" {
				return opts, &usageError{help: true}
			}
			if strings.HasPrefix(arg, "-h") {
				return opts, &usageError{message: fmt.Sprintf("argument -h/--help: ignored explicit argument %s", pyRepr(arg[2:]))}
			}
			unrecognized = append(unrecognized, arg)
			continue
		}
		option := matchLong(arg)
		if option == "" {
			unrecognized = append(unrecognized, arg)
			continue
		}
		var explicit *string
		if _, value, ok := strings.Cut(arg, "="); ok {
			explicit = &value
		}
		switch option {
		case "--help", "--validate-current", "--forward-termination":
			display := option
			if option == "--help" {
				display = "-h/--help"
			}
			if explicit != nil {
				return opts, &usageError{message: fmt.Sprintf("argument %s: ignored explicit argument %s", display, pyRepr(*explicit))}
			}
			switch option {
			case "--help":
				return opts, &usageError{help: true}
			case "--validate-current":
				opts.validateCurrent = true
			default:
				opts.forwardTermination = true
			}
		case "--action":
			value, err := valueFor(option, &i, explicit)
			if err != nil {
				return opts, err
			}
			opts.action, opts.hasAction = value, true
		case "--class":
			value, err := valueFor(option, &i, explicit)
			if err != nil {
				return opts, err
			}
			valid := false
			for _, name := range oplock.KnownClasses() {
				valid = valid || name == value
			}
			if !valid {
				choices := make([]string, 0, 9)
				for _, name := range oplock.KnownClasses() {
					choices = append(choices, pyRepr(name))
				}
				return opts, &usageError{message: fmt.Sprintf("argument --class: invalid choice: %s (choose from %s)", pyRepr(value), strings.Join(choices, ", "))}
			}
			opts.classes = append(opts.classes, value)
		}
	}
	if len(opts.classes) == 0 {
		return opts, &usageError{message: "the following arguments are required: --class"}
	}
	if len(unrecognized) > 0 {
		return opts, &usageError{message: "unrecognized arguments: " + strings.Join(unrecognized, " ")}
	}
	return opts, nil
}
