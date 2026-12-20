package main

import (
	"fmt"
	"sort"
	"strings"
)

const prog = "nas-identity-sync"

type commandSpec struct {
	name       string
	help       string
	positional string
	flags      []flagSpec
	mutating   bool
}

type flagSpec struct {
	name     string
	help     string
	boolFlag bool
	required bool
}

var commands = []commandSpec{
	{name: "bootstrap", help: "Create/correct base NAS identity roles using the bootstrap token", mutating: true},
	{name: "verify-token", help: "Verify the scoped runtime token can read identity state"},
	{name: "bootstrap-runtime-token", help: "Issue the scoped runtime token using bootstrap authority", mutating: true},
	{name: "retire-bootstrap", help: "Delete Authentik bootstrap administrator after replacement verification", positional: "administrator", mutating: true},
	{name: "retire-setup-application", help: "Delete the one-time setup application using bootstrap authority", mutating: true},
	{name: "sync", help: "Validate Authentik identity state and reconcile Syncthing when enabled", mutating: true},
	{name: "status-fixture", help: "Report identity state from fixture JSON without touching services", positional: "fixture"},
	{name: "sync-syncthing", help: "Reconcile only Authentik-owned Syncthing objects", mutating: true},
	{name: "status", help: "Report the current Authentik identity model"},
	{name: "capabilities", help: "Report Authentik-owned Managed Services V2 application assignments"},
	{name: "account-journal", help: "Inspect failed account-plan recovery metadata without credentials"},
	{name: "review-account-recovery", help: "Review an incomplete account journal against provider state", positional: "source"},
	{name: "cancel-failed-accounts", help: "Acknowledge a failed account plan and archive its journal", mutating: true, flags: []flagSpec{
		{name: "--fingerprint", help: "Exact fingerprint printed by account-journal", required: true},
		{name: "--revision", help: "Exact journal revision printed by account-journal", required: true},
		{name: "--note", help: "Operator statement acknowledging possible partial account changes", required: true},
	}},
	{name: "apply-accounts", help: "Create/update Authentik accounts from a transient JSON plan", positional: "source", mutating: true, flags: []flagSpec{
		{name: "--confirm-password-reapply", boolFlag: true, help: "Explicitly permit password mutations to be repeated while resuming an incomplete journal"},
	}},
	{name: "plan-accounts", help: "Show a password-free account diff without applying it", positional: "source"},
	{name: "export-account", help: "Export one account as a password-free setup object", positional: "username"},
}

type parsed struct {
	command    string
	positional string
	values     map[string]string
	flags      map[string]bool
}

type usageError struct {
	message string
	help    string
}

func (e *usageError) Error() string { return e.message }

func choices() string {
	names := make([]string, len(commands))
	for i, c := range commands {
		names[i] = c.name
	}
	return strings.Join(names, ",")
}

func usage() string {
	return fmt.Sprintf("usage: %s [-h]\n                         {%s}\n                         ...\n", prog, choices())
}

func mainHelp() string {
	var b strings.Builder
	b.WriteString(usage())
	b.WriteString("\nBootstrap Authentik NAS roles and reconcile Authentik-owned Syncthing data.\n\n")
	b.WriteString("This service never writes CopyParty configuration. CopyParty owns volumes, ACLs,\n")
	b.WriteString("flags, and share links; Authentik owns users, credentials, groups, application\n")
	b.WriteString("capability assignments, and profile attributes. Managed Services V2 ensures\n")
	b.WriteString("application capability objects separately. This reconciler updates base identity\n")
	b.WriteString("roles and Syncthing objects in the reserved ``nas-`` namespace only.\n\n")
	b.WriteString("positional arguments:\n  {" + choices() + "}\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "    %-24s%s\n", c.name, c.help)
	}
	b.WriteString("\noptions:\n  -h, --help            show this help message and exit\n")
	return b.String()
}

func commandUsage(c commandSpec) string {
	var parts []string
	for _, f := range c.flags {
		text := f.name
		if !f.boolFlag {
			text += " " + strings.ToUpper(strings.TrimPrefix(f.name, "--"))
		}
		if !f.required {
			text = "[" + text + "]"
		}
		parts = append(parts, text)
	}
	if c.positional != "" {
		parts = append(parts, c.positional)
	}
	return fmt.Sprintf("usage: %s %s [-h] %s\n", prog, c.name, strings.Join(parts, " "))
}

func commandHelp(c commandSpec) string {
	var b strings.Builder
	b.WriteString(commandUsage(c))
	b.WriteString("\n" + c.help + "\n")
	if c.positional != "" {
		b.WriteString("\npositional arguments:\n  " + c.positional + "\n")
	}
	b.WriteString("\noptions:\n  -h, --help            show this help message and exit\n")
	for _, f := range c.flags {
		fmt.Fprintf(&b, "  %-21s %s\n", f.name, f.help)
	}
	return b.String()
}

func parseArgs(args []string) (*parsed, *usageError) {
	if len(args) == 0 {
		return nil, &usageError{message: "the following arguments are required: command"}
	}
	first := args[0]
	if first == "-h" || first == "--help" {
		return nil, &usageError{help: mainHelp()}
	}
	var spec *commandSpec
	for i := range commands {
		if commands[i].name == first {
			spec = &commands[i]
		}
	}
	if spec == nil {
		if strings.HasPrefix(first, "-") {
			return nil, &usageError{message: "the following arguments are required: command"}
		}
		quoted := make([]string, len(commands))
		for i, c := range commands {
			quoted[i] = "'" + c.name + "'"
		}
		return nil, &usageError{message: fmt.Sprintf("argument command: invalid choice: '%s' (choose from %s)", first, strings.Join(quoted, ", "))}
	}
	result := &parsed{command: spec.name, values: map[string]string{}, flags: map[string]bool{}}
	var positional []string
	var unrecognized []string
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "-h" || arg == "--help":
			return nil, &usageError{help: commandHelp(*spec)}
		case arg == "--":
			positional = append(positional, rest[i+1:]...)
			i = len(rest)
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			positional = append(positional, arg)
		default:
			name, value, hasValue := strings.Cut(arg, "=")
			var flag *flagSpec
			for j := range spec.flags {
				if spec.flags[j].name == name {
					flag = &spec.flags[j]
				}
			}
			_, hasPreviousValue := result.values[name]
			switch {
			case flag == nil:
				unrecognized = append(unrecognized, arg)
			case hasPreviousValue || result.flags[name]:
				return nil, &usageError{message: "duplicate argument: " + name, help: commandUsage(*spec)}
			case flag.boolFlag:
				if hasValue {
					return nil, &usageError{message: fmt.Sprintf("argument %s: ignored explicit argument '%s'", name, value), help: commandUsage(*spec)}
				}
				result.flags[name] = true
			case hasValue:
				result.values[name] = value
			case i+1 < len(rest) && !(strings.HasPrefix(rest[i+1], "-") && rest[i+1] != "-"):
				i++
				result.values[name] = rest[i]
			default:
				return nil, &usageError{message: fmt.Sprintf("argument %s: expected one argument", name), help: commandUsage(*spec)}
			}
		}
	}
	var missing []string
	for _, f := range spec.flags {
		if f.required {
			if _, ok := result.values[f.name]; !ok {
				missing = append(missing, f.name)
			}
		}
	}
	if spec.positional != "" && len(positional) == 0 {
		missing = append(missing, spec.positional)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, &usageError{message: "the following arguments are required: " + strings.Join(missing, ", "), help: commandUsage(*spec)}
	}
	if spec.positional != "" {
		result.positional = positional[0]
		positional = positional[1:]
	}
	unrecognized = append(unrecognized, positional...)
	if len(unrecognized) > 0 {
		return nil, &usageError{message: "unrecognized arguments: " + strings.Join(unrecognized, " "), help: usage()}
	}
	return result, nil
}
