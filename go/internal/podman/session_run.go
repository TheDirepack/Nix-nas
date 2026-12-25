package podman

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type SessionVolume struct {
	Root           string `json:"root"`
	SourceTemplate string `json:"sourceTemplate"`
	Target         string `json:"target"`
	Access         string `json:"access"`
	Scope          string `json:"scope"`
}

type SessionDescriptor struct {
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
	VolumeTemplates []SessionVolume `json:"volumeTemplates"`
	// Credentials maps each required credential to its file.
	Credentials map[string]string `json:"credentials,omitempty"`
}

func cleanSessionPath(value string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil || strings.ContainsRune(value, ':') || !nativerule.SafeDirectiveValue(value) {
		return "", errors.New("session volume paths must be absolute without parent traversal or colon")
	}
	return path.String(), nil
}

func (volume SessionVolume) placeholder() string {
	switch volume.Scope {
	case "instance":
		return "{instance}"
	case "user":
		return "{user}"
	default:
		return ""
	}
}

func (volume SessionVolume) validate() error {
	token := volume.placeholder()
	if token == "" || !strings.Contains(volume.SourceTemplate, token) || !slices.Contains([]string{"ro", "rw", "ro,idmap", "rw,idmap"}, volume.Access) {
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
	if !rootedfs.Beneath(volume.Root, probe) {
		return errors.New("session storage pathTemplate must remain beneath the resource path")
	}
	return nil
}

func ReadSessionDescriptor(path string) (SessionDescriptor, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- caller-selected generated descriptor
	if err != nil {
		return SessionDescriptor{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return SessionDescriptor{}, err
	}
	const maxBytes = 4 << 20
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return SessionDescriptor{}, errors.New("session descriptor must be a bounded regular file")
	}
	var descriptor SessionDescriptor
	if err := statefile.DecodeDescriptor(io.LimitReader(file, maxBytes), &descriptor); err != nil {
		return SessionDescriptor{}, fmt.Errorf("session descriptor or volume template fields are invalid: %w", err)
	}
	if descriptor.SchemaVersion != 3 || !routerule.ValidID(descriptor.ServiceID) || descriptor.RequiresUser == nil ||
		descriptor.Requires == nil || descriptor.After == nil || descriptor.Command == nil || descriptor.RunArgs == nil ||
		!inputrule.Image(descriptor.Image) {
		return SessionDescriptor{}, errors.New("session descriptor fields are invalid")
	}
	for _, binary := range []string{descriptor.Podman, descriptor.Systemctl, descriptor.SystemdRun} {
		if !inputrule.Binary(binary) {
			return SessionDescriptor{}, errors.New("session descriptor binary path is invalid")
		}
	}
	for _, units := range [][]string{{descriptor.TargetUnit}, descriptor.Requires, descriptor.After} {
		for _, unit := range units {
			if !appmodel.ServiceOrTarget(unit) {
				return SessionDescriptor{}, errors.New("session descriptor unit name is invalid")
			}
		}
	}
	for _, volume := range descriptor.VolumeTemplates {
		if err := volume.validate(); err != nil {
			return SessionDescriptor{}, err
		}
	}
	return descriptor, nil
}

type SessionInstance struct {
	Service, Instance, User string
}

func (instance SessionInstance) names() (unit, container string) {
	prefix := "nas-v2-session-" + instance.Service
	user := ""
	if instance.User != "" {
		digest := sha256.Sum256([]byte(instance.User))
		user = fmt.Sprintf("-u%x", digest[:6])
	}
	return prefix + user + "@" + instance.Instance + ".service", prefix + user + "-" + instance.Instance
}

func sessionVolumeArgs(volumes []SessionVolume, instance SessionInstance) ([]string, error) {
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
		resolved, err := appspec.ResolveExisting(source)
		if err != nil {
			return nil, err
		}
		root, err := appspec.ResolveExisting(volume.Root)
		if err != nil {
			return nil, err
		}
		if !rootedfs.Beneath(root, resolved) {
			return nil, errors.New("resolved session volume source escapes its declared storage root")
		}
		resolved, err = cleanSessionPath(resolved)
		if err != nil {
			return nil, err
		}
		args = append(args, "--volume", resolved+":"+filepath.Clean(volume.Target)+":"+volume.Access)
	}
	return args, nil
}

// checkCredentials names a credential without which the session must not start.
func (descriptor SessionDescriptor) checkCredentials() error {
	for _, id := range slices.Sorted(maps.Keys(descriptor.Credentials)) {
		info, err := os.Stat(descriptor.Credentials[id])
		if err != nil {
			return fmt.Errorf("credential %q is not available; run nas-secrets activate or correct its path: %w", id, err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("credential %q is empty or not a file: %s", id, descriptor.Credentials[id])
		}
	}
	return nil
}

func (descriptor SessionDescriptor) startArgs(instance SessionInstance) ([]string, error) {
	if err := descriptor.checkCredentials(); err != nil {
		return nil, err
	}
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
		args = append(args, "--label", "io.nixos-nas.v2.user="+instance.User)
	}
	args = append(args, descriptor.RunArgs...)
	args = append(args, volumes...)
	args = append(args, "--", descriptor.Image)
	return append(args, descriptor.Command...), nil
}

type SessionCommand struct {
	Input  io.Reader
	Output io.Writer
	Errors io.Writer
}

func (ioStreams SessionCommand) run(ctx context.Context, timeout time.Duration, executable string, args ...string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, []string(args)...) // #nosec G204 G702 -- the generated descriptor selects the native tools and preset argv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ioStreams.Input, ioStreams.Output, ioStreams.Errors
	err := cmd.Run()
	if ctx.Err() != nil {
		return 2, ctx.Err()
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() >= 0 {
		return status.ExitCode(), nil
	}
	if err != nil {
		return 2, fmt.Errorf("unable to execute %s: %w", executable, err)
	}
	return 0, nil
}

func (ioStreams SessionCommand) Perform(ctx context.Context, action string, descriptor SessionDescriptor, instance SessionInstance) (int, error) {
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
