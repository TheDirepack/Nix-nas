package main

import (
	"fmt"
	"strings"
)

const prog = "nas-identity-sync"

type commandSpec struct {
	name       string
	help       string
	positional string
	mutating   bool
}

var commands = []commandSpec{
	{name: "bootstrap", help: "Create/correct base NAS identity roles using the bootstrap token", mutating: true},
	{name: "verify-token", help: "Verify the scoped runtime token can read identity state"},
	{name: "bootstrap-runtime-token", help: "Issue the scoped runtime token using bootstrap authority", mutating: true},
	{name: "retire-bootstrap", help: "Delete Authentik bootstrap administrator after replacement verification", positional: "administrator", mutating: true},
	{name: "retire-setup-application", help: "Delete the one-time setup application using bootstrap authority", mutating: true},
	{name: "status-fixture", help: "Report identity state from fixture JSON without touching services", positional: "fixture"},
	{name: "sync-syncthing", help: "Reconcile only Authentik-owned Syncthing objects", mutating: true},
	{name: "status", help: "Report the current Authentik identity model"},
	{name: "admin-events", help: "List the newest changes that a person made in Authentik"},
	{name: "capabilities", help: "Report Authentik-owned Managed Services V2 application assignments"},
	{name: "apply-accounts", help: "Create/update Authentik accounts from a transient JSON plan", positional: "source", mutating: true},
	{name: "agent-change", help: "Make one change of an account that an agent asked for, read from stdin", mutating: true},
	{name: "export-account", help: "Export one account as a password-free setup object", positional: "username"},
}

type parsed struct {
	command    string
	positional string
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
	return strings.TrimRight(fmt.Sprintf("usage: %s %s [-h] %s", prog, c.name, c.positional), " ") + "\n"
}

func commandHelp(c commandSpec) string {
	text := commandUsage(c) + "\n" + c.help + "\n"
	if c.positional != "" {
		text += "\npositional arguments:\n  " + c.positional + "\n"
	}
	return text + "\noptions:\n  -h, --help            show this help message and exit\n"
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
	result := &parsed{command: spec.name}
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
			unrecognized = append(unrecognized, arg)
		}
	}
	if spec.positional != "" && len(positional) == 0 {
		return nil, &usageError{message: "the following arguments are required: " + spec.positional, help: commandUsage(*spec)}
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
