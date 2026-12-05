package main

import (
	"errors"
	"regexp"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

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
	path, err := syspath.NewAbsNoDotDot(value)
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
