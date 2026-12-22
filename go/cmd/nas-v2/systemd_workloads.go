package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

var safeRuntimeIdentity = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_.-]{0,63}|[0-9]{1,10})$`)
var systemdCapability = regexp.MustCompile(`^CAP_[A-Z0-9_]+$`)

// sandboxProtectedPrefixes are host paths a sandbox may never make writable or
// mask with a tmpfs.
var sandboxProtectedPrefixes = []string{
	"/run/nas-control",
	"/run/nas-secrets",
	"/var/lib/nas-control",
	"/var/lib/nas-secrets",
	"/etc/nixos",
	"/nix/store",
	"/boot",
}

// validateSandboxPath rejects mount-option injection, traversal and host
// control-plane paths in a sandbox writable path or tmpfs mount.
func validateSandboxPath(label, value string) (string, error) {
	if !v2request.SafeSandboxMount(value) {
		if value == "/" {
			return "", fmt.Errorf("%s may not be the filesystem root", label)
		}
		return "", fmt.Errorf("%s must be absolute without parent traversal or colon", label)
	}
	absolute, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be absolute without parent traversal or colon", label)
	}
	path := absolute.String()
	for _, prefix := range sandboxProtectedPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return "", fmt.Errorf("%s may not include control-plane path %s", label, path)
		}
	}
	return path, nil
}

type systemdSchedule struct {
	Calendar               *string
	IntervalSeconds        json.Number
	RandomizedDelaySeconds json.Number
	Persistent             *bool
}

type systemdRuntime struct {
	Type, Unit, Interpreter, Restart string
	WorkingDirectory                 *string
	Command                          []string
	Identity                         struct{ Mode, User, Group string }
	Environment                      map[string]string
	Dependencies                     struct {
		RequirementsFile *string
		RequireHashes    *bool
	}
	Entrypoint struct {
		Module, Script string
		Args           []string
	}
}

type systemdService struct {
	Name             string
	Enabled, Managed *bool
	Runtime          systemdRuntime
	Workload         struct {
		Kind, Activation string
		IdleSeconds      int
		Schedules        []systemdSchedule
	}
	Dependencies []sessionDependency
	Readiness    *readinessDescriptor
	Routes       map[string]json.RawMessage
	Resources    sessionResources
	Sandbox      sessionSandbox
}

func (service systemdService) onDemand() bool {
	return networkEnabled(service.Managed) && service.Workload.Kind == "daemon" && service.Workload.Activation == "on-demand"
}

func systemdDescription(value, label string) (string, error) {
	if !v2request.SafeDirectiveValue(value) {
		return "", fmt.Errorf("%s contains a forbidden control character", label)
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

func systemdExecutable(value, label string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s must be an absolute safe path", label)
	}
	return path.String(), nil
}

func resourceDirectives(resources sessionResources) []string {
	var lines []string
	if resources.CPUQuotaPercent != nil {
		lines = append( /*@ perm(1/2), @*/ lines, "CPUQuota="+strconv.FormatFloat(*resources.CPUQuotaPercent, 'f', -1, 64)+"%")
	}
	if resources.MemoryHighBytes.String() != "" {
		lines = append( /*@ perm(1/2), @*/ lines, "MemoryHigh="+resources.MemoryHighBytes.String())
	}
	if resources.MemoryMaxBytes.String() != "" {
		lines = append( /*@ perm(1/2), @*/ lines, "MemoryMax="+resources.MemoryMaxBytes.String())
	}
	if resources.PidsMax.String() != "" {
		lines = append( /*@ perm(1/2), @*/ lines, "TasksMax="+resources.PidsMax.String())
	}
	return lines
}

func sandboxDirectives(sandbox sessionSandbox) ([]string, error) {
	if sandbox.Mode == "inherit" {
		return nil, nil
	}
	privileges := "yes"
	if sandbox.NoNewPrivileges != nil && !*sandbox.NoNewPrivileges {
		privileges = "no"
	}
	lines := []string{"PrivateTmp=yes", "ProtectHome=yes", "NoNewPrivileges=" + privileges}
	if sandbox.ReadOnlyRoot == nil || *sandbox.ReadOnlyRoot {
		lines = append( /*@ perm(1/2), @*/ lines, "ProtectSystem=strict")
	}
	for _, value := range sandbox.WritablePaths {
		path, err := validateSandboxPath("writablePaths entry", value)
		if err != nil {
			return nil, err
		}
		lines = append( /*@ perm(1/2), @*/ lines, "ReadWritePaths="+systemdAttachmentQuote(path))
	}
	for _, mount := range sandbox.Tmpfs {
		path, err := validateSandboxPath("tmpfs path", mount.Path)
		if err != nil {
			return nil, err
		}
		value := path
		if mount.SizeBytes.String() != "" {
			value += ":size=" + mount.SizeBytes.String()
		}
		lines = append( /*@ perm(1/2), @*/ lines, "TemporaryFileSystem="+systemdAttachmentQuote(value))
	}
	for _, capability := range slices.Concat(sandbox.AddCapabilities, sandbox.DropCapabilities) {
		if !systemdCapability.MatchString(capability) {
			return nil, errors.New("sandbox contains an invalid capability")
		}
	}
	for _, capability := range sandbox.AddCapabilities {
		if slices.Contains(sandbox.DropCapabilities, capability) {
			return nil, errors.New("sandbox capability may not be both added and dropped")
		}
	}
	if len(sandbox.AddCapabilities) != 0 {
		caps := strings.Join(sandbox.AddCapabilities, " ")
		lines = append( /*@ perm(1/2), @*/ lines, "CapabilityBoundingSet="+caps, "AmbientCapabilities="+caps)
	} else if len(sandbox.DropCapabilities) != 0 {
		lines = append( /*@ perm(1/2), @*/ lines, "CapabilityBoundingSet=~"+strings.Join(sandbox.DropCapabilities, " "))
	}
	return lines, nil
}

func runtimeIdentityDirectives(runtime systemdRuntime) ([]string, error) {
	identity := runtime.Identity
	switch cmp.Or(identity.Mode, "dynamic") {
	case "dynamic":
		if identity.User != "" || identity.Group != "" {
			return nil, errors.New("dynamic identity may not declare user/group")
		}
		return []string{"DynamicUser=yes"}, nil
	case "existing":
		if !safeRuntimeIdentity.MatchString(identity.User) {
			return nil, errors.New("existing runtime identity requires a safe user")
		}
		lines := []string{"User=" + identity.User}
		if identity.Group != "" {
			if !safeRuntimeIdentity.MatchString(identity.Group) {
				return nil, errors.New("existing runtime identity group is unsafe")
			}
			lines = append( /*@ perm(1/2), @*/ lines, "Group="+identity.Group)
		}
		return lines, nil
	default:
		return nil, fmt.Errorf("unsupported runtime identity mode %q", identity.Mode)
	}
}

func runtimeEnvironmentDirectives(runtime systemdRuntime) ([]string, error) {
	var lines []string
	for _, name := range sortedStringKeys(runtime.Environment) {
		if name == "" || strings.ContainsRune(name, '=') || !v2request.SafeDirectiveValue(name) {
			return nil, fmt.Errorf("invalid environment variable name %q", name)
		}
		value := runtime.Environment[name]
		if !v2request.SafeDirectiveValue(value) {
			return nil, fmt.Errorf("invalid environment value for %q", name)
		}
		lines = append( /*@ perm(1/2), @*/ lines, "Environment="+systemdAttachmentQuote(name+"="+value))
	}
	return lines, nil
}

func workloadRestart(service systemdService) ([]string, error) {
	restart := cmp.Or(service.Runtime.Restart, "on-failure")
	if service.onDemand() || restart == "no" {
		return nil, nil
	}
	if restart == "always" && service.Workload.Kind == "job" {
		return nil, errors.New("job runtime may not use restart=always")
	}
	if restart != "always" && restart != "on-failure" {
		return nil, fmt.Errorf("unsupported service restart policy %q", restart)
	}
	return []string{"Restart=" + restart}, nil
}

func pinnedPythonCommand(id, appRoot, uvBin string, runtime systemdRuntime) (argv []string, working, requirementsHash string, err error) {
	uv, err := systemdExecutable(uvBin, fmt.Sprintf("Python service %q uv binary", id))
	if err != nil {
		return nil, "", "", err
	}
	interpreter, err := systemdExecutable(runtime.Interpreter, fmt.Sprintf("Python service %q interpreter", id))
	if err != nil {
		return nil, "", "", err
	}
	root := filepath.Join(appRoot, id)
	working = root
	if runtime.WorkingDirectory != nil {
		working = *runtime.WorkingDirectory
	}
	rootResolved, err := v2spec.ResolveExisting(root)
	if err != nil {
		return nil, "", "", err
	}
	workingPath /*@@@*/, err := systemdExecutable(working, "Python workingDirectory")
	if err != nil {
		return nil, "", "", err
	}
	resolved, err := v2spec.ResolveExisting(workingPath)
	if err != nil || !beneathPath(rootResolved, resolved) {
		return nil, "", "", fmt.Errorf("Python service %q workingDirectory must remain beneath its app root", id)
	}
	argv = []string{uv, "run", "--python", interpreter}
	if file := runtime.Dependencies.RequirementsFile; file != nil {
		requirements, err := managedSource(root, id, *file)
		if err != nil {
			return nil, "", "", fmt.Errorf("Python service %q requirementsFile must exist beneath its managed app root: %w", id, err)
		}
		resolved, err := filepath.EvalSymlinks(requirements)
		if err != nil || !beneathPath(rootResolved, resolved) {
			return nil, "", "", fmt.Errorf("Python service %q requirementsFile must exist beneath its managed app root", id)
		}
		requirementsHash, err = projectionFileHash(resolved)
		if err != nil {
			return nil, "", "", fmt.Errorf("unable to read managed requirements file %s: %w", resolved, err)
		}
		argv = append( /*@ perm(1/2), @*/ argv, "--no-project", "--with-requirements", resolved)
	} else {
		file := func /*@ regularFile @*/ (name string) bool {
			info, err := os.Stat(filepath.Join(workingPath, name))
			return err == nil && info.Mode().IsRegular()
		}
		project, lockfile := file("pyproject.toml") /*@ as regularFile @*/, file("uv.lock") /*@ as regularFile @*/
		switch {
		case project && lockfile:
			argv = append( /*@ perm(1/2), @*/ argv, "--project", working, "--locked")
		case project || lockfile:
			return nil, "", "", fmt.Errorf("Python service %q project mode requires both pyproject.toml and uv.lock", id)
		default:
			argv = append( /*@ perm(1/2), @*/ argv, "--no-project")
		}
	}
	argv = append( /*@ perm(1/2), @*/ argv, interpreter)
	if module := runtime.Entrypoint.Module; module != "" {
		argv = append( /*@ perm(1/2), @*/ argv, "-m", module)
	} else {
		argv = append( /*@ perm(1/2), @*/ argv, runtime.Entrypoint.Script)
	}
	argv = append( /*@ perm(1/2), @*/ argv, runtime.Entrypoint.Args...)
	return argv, working, requirementsHash, nil
}

func renderSystemdSections(unit, service []string) []byte {
	var out []string
	if len(unit) != 0 {
		out = append( /*@ perm(1/2), @*/ out, "[Unit]")
		out = append( /*@ perm(1/2), @*/ out, unit...)
	}
	if len(service) != 0 {
		if len(out) != 0 {
			out = append( /*@ perm(1/2), @*/ out, "")
		}
		out = append( /*@ perm(1/2), @*/ out, "[Service]")
		out = append( /*@ perm(1/2), @*/ out, service...)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

func renderProcessUnit(id string, service systemdService, unit, attachments []string, options systemdProjectionOptions, descriptor string) (rendered []byte, requirementsHash string, err error) {
	runtime := service.Runtime
	identity, err := runtimeIdentityDirectives(runtime)
	if err != nil {
		return nil, "", err
	}
	env, err := runtimeEnvironmentDirectives(runtime)
	if err != nil {
		return nil, "", err
	}
	restart, err := workloadRestart(service)
	if err != nil {
		return nil, "", err
	}
	sandbox, err := sandboxDirectives(service.Sandbox)
	if err != nil {
		return nil, "", err
	}
	unitType := "Type=simple"
	if service.Workload.Kind == "job" {
		unitType = "Type=oneshot"
	}
	var command, pythonParams, credentials []string
	switch runtime.Type {
	case "exec":
		runner, err := systemdExecutable(options.runner, "V2 exec runner binary")
		if err != nil {
			return nil, "", err
		}
		// Sealed generations are unreadable to the workload identity; systemd
		// loads the descriptor as root into the unit's private credentials.
		// LoadCredential= takes its path verbatim and does not unquote it.
		command = []string{runner, "exec-runner", "--config", "%d/" + execDescriptorID}
		credential, err := systemdAttachmentLiteral(execDescriptorID+":"+descriptor, "exec descriptor credential")
		if err != nil {
			return nil, "", err
		}
		credentials = []string{"LoadCredential=" + credential}
	case "python":
		var working string
		command, working, requirementsHash, err = pinnedPythonCommand(id, options.appRoot, options.uv, runtime)
		if err != nil {
			return nil, "", err
		}
		directory, err := systemdDescription(working, "workingDirectory")
		if err != nil {
			return nil, "", err
		}
		pythonParams = []string{"WorkingDirectory=" + directory}
	}
	quoted := make([]string, len(command))
	for i, arg := range command {
		if !v2request.SafeDirectiveValue(arg) {
			return nil, "", errors.New("systemd argument contains a forbidden control character")
		}
		// The credential reference is an ExecStart specifier, so quoting it would
		// turn %d into a literal percent the descriptor runner cannot read.
		if runtime.Type == "exec" && i > 0 {
			quoted[i] = arg
		} else {
			quoted[i] = systemdExecQuote(arg)
		}
	}
	lines := slices.Concat([]string{unitType}, credentials, []string{"ExecStart=" + strings.Join(quoted, " ")},
		pythonParams, identity, env)
	if runtime.Type == "python" {
		lines = append( /*@ perm(1/2), @*/ lines, "CacheDirectory=nas-v2-uv/"+id, "CacheDirectoryMode=0750",
			"Environment="+systemdAttachmentQuote("UV_CACHE_DIR=/var/cache/nas-v2-uv/"+id))
		if runtime.Dependencies.RequireHashes == nil || *runtime.Dependencies.RequireHashes {
			lines = append( /*@ perm(1/2), @*/ lines, "Environment=UV_REQUIRE_HASHES=1")
		}
	}
	lines = slices.Concat(lines, resourceDirectives(service.Resources), sandbox, attachments, restart)
	return renderSystemdSections(unit, lines), requirementsHash, nil
}

// Generate workload owners, their managed timers, activation sockets and Compose
// runtime units are protected services: they stop with the protected target when
// secrets are swapped and are skipped while locked. A trigger outside the target
// could otherwise start its workload, and the workload's dependencies, after a
// transaction's member stops completed. The target-wanted reconcile restores the
// expected ones after activation.
var protectedStackLines = []string{
	"PartOf=nas-protected-services.target",
	"ConditionPathExists=/run/nas-secrets/ready",
}

// EXEC_DESCRIPTOR_CREDENTIAL carries the exec descriptor as a unit credential.
// "@" is outside the attachment credential-id alphabet, so it cannot collide.
const execDescriptorID = "nas-v2@exec-descriptor"

func renderProjectionTimer(id, owner string, index int, schedule systemdSchedule, managed bool) (string, []byte, error) {
	name := fmt.Sprintf("nas-v2-timer-%s-%d.timer", id, index)
	header := []string{"[Unit]", fmt.Sprintf("Description=Managed Services V2 schedule %d for %s", index, id)}
	if managed {
		header = append( /*@ perm(1/2), @*/ header, protectedStackLines...)
	}
	lines := append( /*@ perm(1/2), @*/ header, "", "[Timer]", "Unit="+owner)
	if schedule.Calendar != nil {
		calendar, err := systemdDescription(*schedule.Calendar, "calendar schedule")
		if err != nil {
			return "", nil, err
		}
		persistent := "true"
		if schedule.Persistent != nil && !*schedule.Persistent {
			persistent = "false"
		}
		lines = append( /*@ perm(1/2), @*/ lines, "OnCalendar="+calendar, "Persistent="+persistent)
	} else {
		interval := schedule.IntervalSeconds.String()
		lines = append( /*@ perm(1/2), @*/ lines, "OnBootSec="+interval+"s", "OnUnitActiveSec="+interval+"s")
	}
	if delay := schedule.RandomizedDelaySeconds.String(); delay != "" && delay != "0" {
		lines = append( /*@ perm(1/2), @*/ lines, "RandomizedDelaySec="+delay+"s")
	}
	lines = append( /*@ perm(1/2), @*/ lines, "", "[Install]", "WantedBy=timers.target", "")
	return name, []byte(strings.Join(lines, "\n")), nil
}
