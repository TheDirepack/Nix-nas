package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

var sessionUserID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$`)
var sessionUnit = regexp.MustCompile(`^[A-Za-z0-9_.@:-]+\.(service|target)$`)
var sessionBinary = regexp.MustCompile(`^/[A-Za-z0-9_./+-]+$`)

type sessionVolume struct {
	Root           string `json:"root"`
	SourceTemplate string `json:"sourceTemplate"`
	Target         string `json:"target"`
	Access         string `json:"access"`
	Scope          string `json:"scope"`
}

type sessionDescriptor struct {
	SchemaVersion   int             `json:"schemaVersion"`
	ServiceID       string          `json:"serviceId"`
	Podman          string          `json:"podman"`
	Systemctl       string          `json:"systemctl"`
	SystemdRun      string          `json:"systemdRun"`
	TargetUnit      string          `json:"targetUnit"`
	Image           string          `json:"image"`
	RequiresUser    *bool           `json:"requiresUser"`
	Requires        []string        `json:"requires"`
	After           []string        `json:"after"`
	Command         []string        `json:"command"`
	RunArgs         []string        `json:"runArgs"`
	VolumeTemplates []sessionVolume `json:"volumeTemplates"`
}

func cleanSessionPath(value string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil || strings.ContainsRune(value, ':') || !v2request.SafeDirectiveValue(value) {
		return "", errors.New("session volume paths must be absolute without parent traversal or colon")
	}
	return path.String(), nil
}

func (volume sessionVolume) placeholder() string {
	switch volume.Scope {
	case "instance":
		return "{instance}"
	case "user":
		return "{user}"
	default:
		return ""
	}
}

func (volume sessionVolume) validate() error {
	token := volume.placeholder()
	if token == "" || !strings.Contains(volume.SourceTemplate, token) || (volume.Access != "ro" && volume.Access != "rw") {
		return errors.New("volume template fields are invalid")
	}
	probe := strings.ReplaceAll(volume.SourceTemplate, token, "probe")
	if strings.ContainsAny(probe, "{}") {
		return errors.New("session volume template contains an unsupported placeholder")
	}
	for _, path := range []string{volume.Root, volume.Target, probe} {
		if _, err := cleanSessionPath(path); err != nil {
			return err
		}
	}
	if !beneathPath(volume.Root, probe) {
		return errors.New("session storage pathTemplate must remain beneath the resource path")
	}
	return nil
}

func readSessionDescriptor(path string) (sessionDescriptor, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- caller-selected generated descriptor
	if err != nil {
		return sessionDescriptor{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return sessionDescriptor{}, err
	}
	const maxBytes = 4 << 20
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return sessionDescriptor{}, errors.New("session descriptor must be a bounded regular file")
	}
	var descriptor /*@@@*/ sessionDescriptor
	if err := decodeDescriptor(io.LimitReader(file, maxBytes), &descriptor); err != nil {
		return sessionDescriptor{}, fmt.Errorf("session descriptor or volume template fields are invalid: %w", err)
	}
	if descriptor.SchemaVersion != 3 || !v2ServiceID.MatchString(descriptor.ServiceID) || descriptor.RequiresUser == nil ||
		descriptor.Requires == nil || descriptor.After == nil || descriptor.Command == nil || descriptor.RunArgs == nil ||
		descriptor.Image == "" || strings.HasPrefix(descriptor.Image, "-") {
		return sessionDescriptor{}, errors.New("session descriptor fields are invalid")
	}
	for _, binary := range []string{descriptor.Podman, descriptor.Systemctl, descriptor.SystemdRun} {
		if _, err := syspath.NewAbs(binary); err != nil || !sessionBinary.MatchString(binary) {
			return sessionDescriptor{}, errors.New("session descriptor binary path is invalid")
		}
	}
	for _, units := range [][]string{{descriptor.TargetUnit}, descriptor.Requires, descriptor.After} {
		for _, unit := range units {
			if !sessionUnit.MatchString(unit) || strings.HasPrefix(unit, "-") {
				return sessionDescriptor{}, errors.New("session descriptor unit name is invalid")
			}
		}
	}
	for _, volume := range descriptor.VolumeTemplates {
		if err := volume.validate(); err != nil {
			return sessionDescriptor{}, err
		}
	}
	return descriptor, nil
}

type sessionInstance struct {
	Service, Instance, User string
}

func (instance sessionInstance) names() (unit, container string) {
	prefix := "nas-v2-session-" + instance.Service
	user := ""
	if instance.User != "" {
		digest /*@@@*/ := sha256.Sum256([]byte(instance.User))
		user = fmt.Sprintf("-u%x", digest[:6])
	}
	return prefix + user + "@" + instance.Instance + ".service", prefix + user + "-" + instance.Instance
}

func sessionVolumeArgs(volumes []sessionVolume, instance sessionInstance) ([]string, error) {
	var args []string
	for _, volume := range volumes {
		value := instance.Instance
		if volume.Scope == "user" {
			value = instance.User
			if value == "" {
				return nil, errors.New("user-scoped session volume cannot be resolved without --user")
			}
		}
		source, err := cleanSessionPath(strings.ReplaceAll(volume.SourceTemplate, volume.placeholder(), value))
		if err != nil {
			return nil, err
		}
		resolved, err := v2spec.ResolveExisting(source)
		if err != nil {
			return nil, err
		}
		root, err := v2spec.ResolveExisting(volume.Root)
		if err != nil {
			return nil, err
		}
		if !beneathPath(root, resolved) {
			return nil, errors.New("resolved session volume source escapes its declared storage root")
		}
		resolved, err = cleanSessionPath(resolved)
		if err != nil {
			return nil, err
		}
		args = append( /*@ perm(1/2), @*/ args, "--volume", resolved+":"+filepath.Clean(volume.Target)+":"+volume.Access)
	}
	return args, nil
}

func (descriptor sessionDescriptor) startArgs(instance sessionInstance) ([]string, error) {
	unit, container := instance.names()
	volumes, err := sessionVolumeArgs(descriptor.VolumeTemplates, instance)
	if err != nil {
		return nil, err
	}
	args := []string{
		"--unit", unit, "--collect", "--quiet", "--service-type=exec",
		"--property=Requires=" + strings.Join(descriptor.Requires, " "),
		"--property=After=" + strings.Join(descriptor.After, " "),
		"--property=PartOf=" + descriptor.TargetUnit,
		"--property=KillMode=mixed", "--property=TimeoutStopSec=45s", "--property=Restart=no",
		"--property=ExecStopPost=" + descriptor.Podman + " rm --force --ignore " + container,
		"--", descriptor.Podman, "run", "--rm", "--name", container,
		"--label", "io.nixos-nas.v2.session=" + instance.Service,
		"--label", "io.nixos-nas.v2.instance=" + instance.Instance,
	}
	if instance.User != "" {
		args = append( /*@ perm(1/2), @*/ args, "--label", "io.nixos-nas.v2.user="+instance.User)
	}
	args = append( /*@ perm(1/2), @*/ args, descriptor.RunArgs...)
	args = append( /*@ perm(1/2), @*/ args, volumes...)
	args = append( /*@ perm(1/2), @*/ args, "--", descriptor.Image)
	return append( /*@ perm(1/2), @*/ args, descriptor.Command...), nil
}

type sessionCommand struct {
	input  io.Reader
	output io.Writer
	errors io.Writer
}

func (ioStreams sessionCommand) run(ctx context.Context, timeout time.Duration, executable string, args ...string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()                                                 /*@ as context.CancelSpec @*/
	cmd := exec.CommandContext(ctx, executable, []string(args)...) // #nosec G204 G702 -- the generated descriptor selects the native tools and preset argv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ioStreams.input, ioStreams.output, ioStreams.errors
	err := cmd.Run()
	if ctx.Err() != nil {
		return 2, ctx.Err()
	}
	var status /*@@@*/ *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() >= 0 {
		return status.ExitCode(), nil
	}
	if err != nil {
		return 2, fmt.Errorf("unable to execute %s: %w", executable, err)
	}
	return 0, nil
}

func (ioStreams sessionCommand) perform(ctx context.Context, action string, descriptor sessionDescriptor, instance sessionInstance) (int, error) {
	unit, container := instance.names()
	cleanup := []string{"rm", "--force", "--ignore", container}
	switch action {
	case "stop":
		return ioStreams.run(ctx, 30*time.Second, descriptor.Podman, "stop", "--ignore", "--time", "10", container)
	case "cleanup":
		return ioStreams.run(ctx, 30*time.Second, descriptor.Podman, cleanup...)
	case "stop-instance", "restart":
		code, err := ioStreams.run(ctx, 180*time.Second, descriptor.Systemctl, "stop", unit)
		if err != nil {
			return code, err
		}
		cleaned, err := ioStreams.run(ctx, 30*time.Second, descriptor.Podman, cleanup...)
		if err != nil {
			return cleaned, err
		}
		if code == 0 {
			code = cleaned
		}
		if action != "restart" || (code != 0 && code != 5) {
			return code, nil
		}
	}
	args, err := descriptor.startArgs(instance)
	if err != nil {
		return 2, err
	}
	return ioStreams.run(ctx, 180*time.Second, descriptor.SystemdRun, args...)
}

func runSession(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	const usage = "usage: nas-managed-session {start|stop-instance|restart|stop|cleanup} [ARGS]"
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 0 || !slices.Contains([]string{"start", "stop-instance", "restart", "stop", "cleanup"}, args[0]) {
		fmt.Fprintln(stderr, "invalid managed session action")
		fmt.Fprintln(stderr, usage)
		return 2
	}
	action := args[0]
	instance /*@@@*/ := sessionInstance{}
	flags := flag.NewFlagSet("nas-managed-session "+action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&instance.User, "user", "", "authenticated user identifier for scoped storage")
	projection := flags.String("projection-root", environmentOr("NAS_V2_PROJECTION_ROOT", "/run/nas-control/systemd"), "systemd projection root")
	config := flags.String("config", "", "generated session descriptor")
	explicitInstance := flags.String("instance", "", "session instance identifier")
	operands := args[1:]
	positional := action != "stop" && action != "cleanup"
	if positional && len(operands) >= 2 && !strings.HasPrefix(operands[0], "-") && !strings.HasPrefix(operands[1], "-") {
		instance.Service, instance.Instance = operands[0], operands[1]
		operands = operands[2:]
	}
	if err := flags.Parse(operands); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if positional && instance.Service == "" && flags.NArg() == 2 {
		instance.Service, instance.Instance = flags.Arg(0), flags.Arg(1)
	} else if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected session arguments")
		return 2
	}
	var explicitUser /*@@@*/ bool
	flags.Visit(func(key *flag.Flag) { explicitUser = explicitUser || key.Name == "user" })
	if explicitUser && !sessionUserID.MatchString(instance.User) {
		fmt.Fprintln(stderr, "invalid session user identifier")
		return 2
	}
	if positional {
		if *config != "" || *explicitInstance != "" || !v2ServiceID.MatchString(instance.Service) {
			fmt.Fprintln(stderr, "invalid Managed Services V2 session service identifier")
			return 2
		}
		*config = filepath.Join(*projection, "descriptors", instance.Service+".session.json")
	} else {
		instance.Instance = *explicitInstance
	}
	if !v2request.ValidSessionInstance(instance.Instance) {
		fmt.Fprintln(stderr, "session instance identifier must match [a-z0-9][a-z0-9-]{0,47}")
		return 2
	}
	descriptor, err := readSessionDescriptor(*config)
	if err == nil && positional && descriptor.ServiceID != instance.Service {
		err = errors.New("session descriptor owner does not match the requested service")
	}
	if err == nil {
		instance.Service = descriptor.ServiceID
		if positional && *descriptor.RequiresUser && instance.User == "" {
			err = errors.New("this session requires --user because it uses user-scoped storage")
		}
	}
	code := 2
	if err == nil {
		code, err = (sessionCommand{input: input, output: stdout, errors: stderr}).perform(ctx, action, descriptor, instance)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-managed-session: %v\n", err)
	}
	return code
}
