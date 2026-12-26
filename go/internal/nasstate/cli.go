package nasstate

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

const (
	programName = "nas-state"
	usageLine   = "usage: nas-state [-h] {export,validate,diff,restore,acknowledge-recovery,authorities,rollbacks,prune-rollbacks} ...\n"
	helpText    = usageLine + `
Export, compare, validate, and restore NAS control-plane state bundles.

positional arguments:
  {export,validate,diff,restore,acknowledge-recovery,authorities,rollbacks,prune-rollbacks}
    export              Create a validated state bundle
    validate            Validate a bundle without changing the system
    diff                Compare a bundle with current managed state
    restore             Restore a validated bundle with rollback protection
    acknowledge-recovery
                        Acknowledge completed manual restore recovery
    authorities         List registered state authorities
    rollbacks           List retained automatic rollback bundles
    prune-rollbacks     Prune expired rollback bundles

options:
  -h, --help            show this help message and exit

A bundle is authenticated with a key that this NAS shares with its KeePassXC
database (HMAC-SHA256). That is not a signature: whoever has the key can make
a bundle that this NAS accepts.
`
)

type commandSpec struct {
	usage      string
	positional []string
	flags      map[string]string // flag name to "bool" or "value"
	required   []string
}

var commands = map[string]commandSpec{
	"export": {"usage: nas-state export [-h] [--include-sensitive] [--wait] output\n", []string{"output"},
		map[string]string{"--include-sensitive": "bool", "--wait": "bool"}, nil},
	"validate": {"usage: nas-state validate [-h] bundle\n", []string{"bundle"}, nil, nil},
	"diff":     {"usage: nas-state diff [-h] [--json] bundle\n", []string{"bundle"}, map[string]string{"--json": "bool"}, nil},
	"restore": {
		"usage: nas-state restore [-h] [--apply] --confirm-host CONFIRM_HOST [--allow-partial]\n" +
			"                         [--include-sensitive] [--restore-absence]\n" +
			"                         [--allow-network-disconnect]\n" +
			"                         bundle\n",
		[]string{"bundle"},
		map[string]string{
			"--apply": "bool", "--confirm-host": "value", "--allow-partial": "bool", "--include-sensitive": "bool",
			"--restore-absence": "bool", "--allow-network-disconnect": "bool",
		},
		[]string{"--confirm-host"},
	},
	"acknowledge-recovery": {
		"usage: nas-state acknowledge-recovery [-h] --restore-id RESTORE_ID --confirm-host CONFIRM_HOST\n", nil,
		map[string]string{"--restore-id": "value", "--confirm-host": "value"}, []string{"--restore-id", "--confirm-host"},
	},
	"authorities":     {"usage: nas-state authorities [-h]\n", nil, nil, nil},
	"rollbacks":       {"usage: nas-state rollbacks [-h]\n", nil, nil, nil},
	"prune-rollbacks": {"usage: nas-state prune-rollbacks [-h]\n", nil, nil, nil},
}

type parsedArgs struct {
	command    string
	positional []string
	flags      map[string]bool
	values     map[string]string
}

type usageError struct{ usage, message string }

func (e *usageError) Error() string { return e.message }

type helpRequested struct{ text string }

func (e *helpRequested) Error() string { return "help" }

func parseArgs(args []string) (*parsedArgs, error) {
	if len(args) == 0 {
		return nil, &usageError{usageLine, "the following arguments are required: command"}
	}
	if args[0] == "-h" || args[0] == "--help" {
		return nil, &helpRequested{helpText}
	}
	spec, known := commands[args[0]]
	if !known {
		if strings.HasPrefix(args[0], "-") {
			return nil, &usageError{usageLine, "unrecognized arguments: " + strings.Join(args, " ")}
		}
		return nil, &usageError{usageLine, fmt.Sprintf("argument command: invalid choice: %q (choose from export, validate, diff, restore, acknowledge-recovery, authorities, rollbacks, prune-rollbacks)", args[0])}
	}
	result := &parsedArgs{command: args[0], flags: map[string]bool{}, values: map[string]string{}}
	fail := func(message string) (*parsedArgs, error) { return nil, &usageError{spec.usage, message} }
	var unrecognized []string
	for index := 1; index < len(args); index++ {
		arg := args[index]
		name, inline, hasInline := strings.Cut(arg, "=")
		kind, isFlag := spec.flags[name]
		switch {
		case arg == "-h" || arg == "--help":
			return nil, &helpRequested{spec.usage}
		case isFlag && kind == "bool" && !hasInline:
			result.flags[name] = true
		case isFlag && kind == "value":
			if hasInline {
				result.values[name] = inline
			} else if index+1 < len(args) {
				index++
				result.values[name] = args[index]
			} else {
				return fail(fmt.Sprintf("argument %s: expected one argument", name))
			}
		case strings.HasPrefix(arg, "-") && arg != "-":
			unrecognized = append(unrecognized, arg)
		case len(result.positional) < len(spec.positional):
			result.positional = append(result.positional, arg)
		default:
			unrecognized = append(unrecognized, arg)
		}
	}
	missing := append([]string(nil), spec.positional[len(result.positional):]...)
	for _, name := range spec.required {
		if _, ok := result.values[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fail("the following arguments are required: " + strings.Join(missing, ", "))
	}
	if len(unrecognized) > 0 {
		return nil, &usageError{usageLine, "unrecognized arguments: " + strings.Join(unrecognized, " ")}
	}
	return result, nil
}

func printJSON(stdout io.Writer, value any) error {
	encoded, err := nascommon.MarshalIndentJSON(value)
	if err != nil {
		return err
	}
	_, err = stdout.Write(encoded)
	return err
}

// coordinated runs fn under the appliance operation lock, or on a valid
// parent coordination token.
func coordinated(getenv Getenv, action string, options oplock.Options, fn func() error) error {
	if token, _ := getenv(oplock.CoordinationTokenEnv); token != "" {
		if err := oplock.ValidateCoordinationToken(token, []string{"appliance"}); err != nil {
			return err
		}
		return fn()
	}
	return locked(action, options, fn)
}

func locked(action string, options oplock.Options, fn func() error) error {
	return oplock.WithOperation(action, []string{"appliance"}, options, func(oplock.ActiveOperation) error { return fn() })
}

// Run is the nas-state command line.
func Run(args []string, getenv Getenv, stdout, stderr io.Writer) int {
	parsed, err := parseArgs(args)
	var usage *usageError
	var help *helpRequested
	switch {
	case errors.As(err, &help):
		fmt.Fprint(stdout, help.text)
		return 0
	case errors.As(err, &usage):
		fmt.Fprintf(stderr, "%s%s: error: %s\n", usage.usage, programName, usage.message)
		return 2
	}
	cfg, err := ConfigFromEnv(getenv)
	if err == nil {
		var code int
		if code, err = execute(New(cfg), parsed, getenv, stdout); err == nil {
			return code
		}
	}
	fmt.Fprintf(stderr, "%s: %v\n", programName, err)
	return 1
}

// authoritiesReport is the output of the authorities command.
type authoritiesReport struct {
	SchemaVersion   int         `json:"schemaVersion"`
	RegistryVersion int         `json:"registryVersion"`
	RegistryDigest  Digest      `json:"registryDigest"`
	Authorities     []Authority `json:"authorities"`
}

// pruneReport is the output of the prune-rollbacks command.
type pruneReport struct {
	Before RollbackInventory `json:"before"`
	After  RollbackInventory `json:"after"`
}

func execute(m *Manager, parsed *parsedArgs, getenv Getenv, stdout io.Writer) (int, error) {
	switch parsed.command {
	case "export":
		var manifest *Manifest
		// The nightly backup waits its turn instead of failing beside another operation.
		options := oplock.Options{Blocking: parsed.flags["--wait"], OnlyReads: true}
		err := coordinated(getenv, "state-export", options, func() (err error) {
			manifest, err = m.exportBundle(parsed.positional[0], parsed.flags["--include-sensitive"], nil)
			return err
		})
		if err != nil {
			return 0, err
		}
		return 0, printJSON(stdout, manifest)
	case "validate":
		manifest, err := m.validateBundle(parsed.positional[0])
		if err != nil {
			return 0, err
		}
		return 0, printJSON(stdout, manifest)
	case "diff":
		result, err := m.compareBundle(parsed.positional[0])
		if err != nil {
			return 0, err
		}
		if parsed.flags["--json"] {
			err = printJSON(stdout, result.Report)
		} else {
			for _, row := range result.Report.Authorities {
				fmt.Fprintf(stdout, "%s: %s\n", row.Name, row.Status)
			}
			fmt.Fprintf(stdout, "overall: %s\n", result.Report.Result)
		}
		switch {
		case err != nil:
			return 0, err
		case result.Drift:
			return 1, nil
		case result.Indeterminate:
			return 2, nil
		}
		return 0, nil
	case "restore":
		if !parsed.flags["--apply"] {
			return 0, stateErrorf("Restore requires --apply")
		}
		options := RestoreOptions{
			ConfirmHost: parsed.values["--confirm-host"], AllowPartial: parsed.flags["--allow-partial"],
			IncludeSensitive: parsed.flags["--include-sensitive"], RestoreAbsence: parsed.flags["--restore-absence"],
			AllowNetworkDisconnect: parsed.flags["--allow-network-disconnect"],
		}
		var result RestoreResult
		err := coordinated(getenv, "state-restore", oplock.Options{Target: parsed.positional[0], Record: true}, func() (err error) {
			result, err = m.restoreBundle(parsed.positional[0], options)
			return err
		})
		if err != nil {
			return 0, err
		}
		return 0, printJSON(stdout, result)
	case "acknowledge-recovery":
		var result AckResult
		err := locked("state-recovery-acknowledge", oplock.Options{}, func() (err error) {
			result, err = m.acknowledgeRestoreRecovery(parsed.values["--restore-id"], parsed.values["--confirm-host"])
			return err
		})
		if err != nil {
			return 0, err
		}
		return 0, printJSON(stdout, result)
	case "rollbacks":
		result, err := m.rollbackInventory()
		if err != nil {
			return 0, err
		}
		return 0, printJSON(stdout, result)
	case "prune-rollbacks":
		var result pruneReport
		err := locked("state-prune-rollbacks", oplock.Options{}, func() error {
			var err error
			if result.Before, err = m.rollbackInventory(); err != nil {
				return err
			}
			if err = m.pruneRollbacks(""); err != nil {
				return err
			}
			result.After, err = m.rollbackInventory()
			return err
		})
		if err != nil {
			return 0, err
		}
		return 0, printJSON(stdout, result)
	}
	registry, err := m.cfg.Authorities()
	if err != nil {
		return 0, err
	}
	digest, err := RegistryDigest(registry)
	if err != nil {
		return 0, err
	}
	return 0, printJSON(stdout, authoritiesReport{SchemaVersion, RegistryVersion, digest, registry})
}
