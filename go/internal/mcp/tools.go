package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// The names of the fields of every tool. Each name has one meaning.
const (
	fieldApplication = "application"
	fieldUser        = "user"
	fieldRevision    = "revision"
	fieldDocument    = "document"
	fieldCapability  = "capability"
	fieldMode        = "mode"
	fieldName        = "name"
	fieldEmail       = "email"
)

type field struct {
	name, description string
	choices           []string
	optional          bool
}

var (
	application = field{name: fieldApplication, description: "Name of the application"}
	account     = field{name: fieldUser, description: "Name of the account"}
	revisionOf  = field{name: fieldRevision, description: "Revision that applications_document returned"}
	document    = field{name: fieldDocument, description: "Complete file of the application, in the form that applications_document returns"}
	capability  = field{name: fieldCapability, description: "Access of the application, for example access"}
)

func (f field) schema() object {
	if f.name == fieldDocument {
		return object{"type": "object", "description": f.description}
	}
	schema := object{"type": "string", "description": f.description}
	if f.choices != nil {
		schema["enum"] = f.choices
	}
	return schema
}

// arguments are the checked fields of one call. Their JSON form has one
// spelling, so an approval belongs to exactly one call.
type arguments map[string]any

func (a arguments) text(name string) string {
	value, _ := a[name].(string)
	return value
}

// read refuses every field that the tool does not have.
func (t tool) read(raw json.RawMessage) (arguments, error) {
	given := map[string]any{}
	if len(raw) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&given); err != nil {
			return nil, errors.New("the arguments must be one object")
		}
	}
	result := arguments{}
	for _, field := range t.fields {
		value, present := given[field.name]
		if !present {
			if !field.optional {
				return nil, fmt.Errorf("the argument %s is missing", field.name)
			}
			continue
		}
		if err := field.check(value); err != nil {
			return nil, err
		}
		result[field.name] = value
		delete(given, field.name)
	}
	if len(given) > 0 {
		return nil, fmt.Errorf("%s has no argument with this name", t.name)
	}
	return result, nil
}

func (f field) check(value any) error {
	if f.name == fieldDocument {
		content, ok := value.(object)
		if !ok {
			return errors.New("document must be an object")
		}
		if withheld(content) {
			return errors.New("the document holds a value that was withheld; an administrator has to make this change in Cockpit")
		}
		return nil
	}
	text, ok := value.(string)
	switch f.name {
	case fieldApplication, fieldCapability:
		ok = ok && routerule.ValidID(text)
	case fieldUser:
		ok = ok && setuprule.ValidUsername(text) && !identityrule.Reserved(text)
	case fieldRevision:
		ok = ok && inputrule.Exact(text, inputrule.LowerHex, 64)
	case fieldMode:
		ok = ok && slices.Contains(f.choices, text)
	default:
		ok = ok && text != "" && len(text) <= 200 && !strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r == 0x7f })
	}
	if !ok {
		return fmt.Errorf("the argument %s is not valid", f.name)
	}
	return nil
}

// target names what a call works on, for the records. It never holds a document.
func (a arguments) target() string {
	parts := []string{}
	for _, name := range []string{fieldApplication, fieldUser, fieldCapability, fieldMode} {
		if text := a.text(name); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, " ")
}

// within reports whether everything that a call names is a target of the agent.
func (a arguments) within(agent agents.Agent) bool {
	if id := a.text(fieldApplication); id != "" && !agent.MayTouch(id) {
		return false
	}
	if user := a.text(fieldUser); user != "" && !agent.MayManage(user) {
		return false
	}
	content, _ := a[fieldDocument].(object)
	return touches(agent, content)
}

// touches reports whether each service of a file is a target.
func touches(agent agents.Agent, content object) bool {
	services, _ := content["services"].(object)
	for id := range services {
		if !agent.MayTouch(id) {
			return false
		}
	}
	return true
}

// references are fields whose names sound like a secret and which only name one.
var references = []string{"credential", "clientSecret"}

func secretField(name string) bool {
	return naslog.SensitiveKey(name) && !slices.Contains(references, name)
}

// redact replaces the values of fields that hold a secret.
func redact(value any) any { return redactValue(value, false) }

func redactDocument(document object) object {
	for name, value := range document {
		definitions, ok := value.(object)
		if name != "credentials" || !ok {
			document[name] = redactValue(value, secretField(name) || secretField(strings.TrimSuffix(name, "s")))
			continue
		}
		for id, entry := range definitions {
			definition, ok := entry.(object)
			if !ok {
				definitions[id] = redactValue(entry, true)
				continue
			}
			for key, field := range definition {
				if _, path := field.(string); key == "path" && path {
					continue
				}
				definition[key] = redactValue(field, true)
			}
		}
	}
	return document
}

func redactValue(value any, sensitive bool) any {
	switch value := value.(type) {
	case nil, bool:
		return value
	case object:
		for name, inner := range value {
			secret := sensitive || secretField(name) || secretField(strings.TrimSuffix(name, "s"))
			switch field := inner.(type) {
			case []any:
				if name == "credentials" && !sensitive {
					// V2 credential attachment objects contain references, while a scalar can be a secret.
					for i, item := range field {
						_, attachment := item.(object)
						field[i] = redactValue(item, !attachment)
					}
				} else {
					value[name] = redactValue(field, secret)
				}
			default:
				value[name] = redactValue(field, secret)
			}
		}
	case []any:
		for i := range value {
			value[i] = redactValue(value[i], sensitive)
		}
	default:
		if sensitive {
			return naslog.Redacted
		}
	}
	return value
}

// withheld finds a value that redact replaced. Saving it would destroy the
// secret.
func withheld(value any) bool {
	switch value := value.(type) {
	case string:
		return value == naslog.Redacted
	case object:
		for _, inner := range value {
			if withheld(inner) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(value, withheld)
	}
	return false
}

// tool is one operation of the appliance.
type tool struct {
	name, title, description string
	effect                   agentrule.Effect
	fields                   []field
	// asks is why a person has to approve each use, whatever the settings say.
	asks string
	// starts says that the operation goes on after the answer.
	starts bool
	// prepare checks a call and returns what a person should know about it.
	prepare func(s *Server, agent agents.Agent, a arguments) ([]string, error)
	run     func(s *Server, agent agents.Agent, a arguments) (object, error)
}

var catalogue = []tool{
	{name: "status_overview", title: "Status", effect: agentrule.Reads, run: overview,
		description: "Health of the NAS by area, running operations and the storage pools."},
	{name: "status_changes", title: "Changes", effect: agentrule.Reads, run: changes,
		description: "Who changed what on the NAS, the newest first. It covers every application and account."},
	{name: "applications_list", title: "Applications", effect: agentrule.Reads, run: listApplications,
		description: "State of each application that is a target, with its units and available updates."},
	{name: "applications_document", title: "Read an application file", effect: agentrule.Reads, fields: []field{application}, run: readDocument,
		description: "The file that describes an application, and the revision that a change of it needs."},
	{name: "applications_logs", title: "Logs of an application", effect: agentrule.Reads, fields: []field{application}, run: logs,
		description: "The last lines that an application wrote to the journal."},
	{name: "applications_review", title: "Check an application file", effect: agentrule.Previews, fields: []field{application, revisionOf, document}, run: review,
		description: "Checks a new version of the file without saving it, and lists the access that it would add."},
	{name: "applications_apply", title: "Save an application file", fields: []field{application, revisionOf, document}, prepare: reviewed, run: apply,
		asks:        "A file decides which images an application runs and what it can reach.",
		description: "Saves a new version of the file and applies it. A person approves each call."},
	{name: "applications_remove", title: "Remove an application", fields: []field{application, revisionOf}, prepare: owned, run: remove,
		description: "Removes the file of an application and stops it. Its data stays."},
	{name: "applications_mode", title: "Start or stop an application", run: setMode,
		fields:      []field{application, {name: fieldMode, description: "When the application runs", choices: []string{"off", "on-demand", "always"}}},
		description: "Turns an application off, or on for each request or all the time."},
	{name: "applications_update", title: "Update an application", run: update,
		fields:      []field{application, {name: fieldMode, description: "major also accepts another major version", choices: []string{"compatible", "major"}}},
		description: "Installs newer images after a backup, and goes back when the application does not start."},
	{name: "accounts_list", title: "Accounts", effect: agentrule.Reads, run: listAccounts,
		description: "The accounts that are targets, with their access to applications."},
	{name: "accounts_create", title: "Create an account", run: accountChange("create"),
		fields: []field{account, {name: fieldName, description: "Full name", optional: true},
			{name: fieldEmail, description: "Address for messages", optional: true}},
		description: "Creates an account without any right of an administrator and without a password. An administrator gives the person a link to set one."},
	{name: "accounts_disable", title: "Disable an account", fields: []field{account}, run: accountChange("disable"),
		description: "Stops an account from signing in. Its files stay. Administrators are refused."},
	{name: "access_grant", title: "Give access", fields: []field{account, application, capability}, run: accountChange("grant"),
		asks:        "The account gets access that it does not have now.",
		description: "Gives an account access to an application. A person approves each call. Roles of the NAS are refused."},
	{name: "access_revoke", title: "Take access away", fields: []field{account, application, capability}, run: accountChange("revoke"),
		description: "Takes the access to an application away from an account."},
	{name: "backups_status", title: "Backups", effect: agentrule.Reads, run: backups,
		description: "Result and age of each backup, and of the last restore test."},
	{name: "backups_verify", title: "Test a restore", starts: true, run: job("nas-backup-restore-verify"),
		description: "Starts a restore of the last backup into a scratch area, which checks it."},
	{name: "storage_snapshot", title: "Take a snapshot", starts: true, run: job("nas-storage-manual-snapshot"),
		description: "Starts a snapshot of the storage pool."},
	{name: "storage_scrub", title: "Check the storage pool", starts: true, run: job("nas-storage-manual-scrub"),
		description: "Starts a scrub, which reads the whole pool and repairs errors."},
	{name: "updates_status", title: "System updates", effect: agentrule.Reads, run: updates,
		description: "The installed version, the update that is ready, and what stops it."},
	{name: "updates_preview", title: "Check a system update", effect: agentrule.Previews, starts: true, run: systemUpdate("preview"),
		description: "Builds the next version of the NAS without installing it."},
	{name: "updates_apply", title: "Install a system update", starts: true, run: systemUpdate("apply"),
		asks:        "An update replaces the system of the NAS and can restart it.",
		description: "Installs the update that was checked. A person approves each call."},
}

// Tool describes one tool for the settings.
type Tool struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// Effect is reads, previews or changes.
	Effect string `json:"effect"`
	// Asks says that each use waits for a person anyway.
	Asks bool `json:"asks"`
}

// Catalogue lists every tool.
func Catalogue() []Tool {
	effects := map[agentrule.Effect]string{agentrule.Reads: "reads", agentrule.Previews: "previews", agentrule.Changes: "changes"}
	result := make([]Tool, 0, len(catalogue))
	for _, tool := range catalogue {
		result = append(result, Tool{tool.name, tool.title, tool.description, effects[tool.effect], tool.asks != ""})
	}
	return result
}

// offered lists the tools that an agent may use, always in the same order.
func offered(agent agents.Agent) []object {
	result := []object{}
	for _, tool := range catalogue {
		if !slices.Contains(agent.Tools, tool.name) || !agentrule.Permits(agent.ModeOf(), tool.effect) {
			continue
		}
		properties, required := object{}, []string{}
		for _, field := range tool.fields {
			properties[field.name] = field.schema()
			if !field.optional {
				required = append(required, field.name)
			}
		}
		result = append(result, object{
			"name": tool.name, "title": tool.title, "description": tool.description,
			"inputSchema": object{"type": "object", "properties": properties, "required": required, "additionalProperties": false},
			"annotations": object{"readOnlyHint": tool.effect != agentrule.Changes, "openWorldHint": false},
		})
	}
	return result
}
