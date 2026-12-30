package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/updaterule"
)

// reference is an image name in its parts.
type reference struct{ repository, tag, digest string }

func parseReference(image string) (result reference, err error) {
	name, digest, _ := strings.Cut(image, "@")
	result.digest = digest
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name, result.tag = name[:colon], name[colon+1:]
	}
	result.repository = name
	registry, _, found := strings.Cut(name, "/")
	switch {
	case !inputrule.Image(image):
		return result, fmt.Errorf("%q is no image reference", image)
	case !found || !strings.ContainsAny(registry, ".:"):
		return result, fmt.Errorf("the image %s names no registry; write docker.io/ in front of it", image)
	case result.tag == "" && digest != "":
		return result, fmt.Errorf("the image %s names no tag, so no newer one can be told", image)
	case result.tag == "":
		result.tag = "latest"
	}
	return result, nil
}

func (image reference) tagged() string { return image.repository + ":" + image.tag }

func (image reference) pinned() string { return image.tagged() + "@" + image.digest }

// skopeoJSON asks the registry of an image. Nothing is downloaded but its
// description.
func (control Control) skopeoJSON(ctx context.Context, result any, args ...string) error {
	tool, err := syspath.NewAbs(control.skopeo)
	if err != nil {
		return fmt.Errorf("the registry must be asked with a pinned executable: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool.String(), args...) // #nosec G204 G702 -- pinned executable; the image is checked by parseReference
	output, diagnostic, err := nativetool.Capture(cmd, 16<<20)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && ctx.Err() == nil {
			return fmt.Errorf("the registry gave no answer: %.500s", strings.TrimSpace(diagnostic))
		}
		return fmt.Errorf("the registry gave no answer: %w", errors.Join(err, ctx.Err()))
	}
	return json.Unmarshal(output, result)
}

// imageUpdate says what the registry offers for one container.
type imageUpdate struct {
	// Container is empty for an application that is one container.
	Container string `json:"container,omitempty"`
	// Current is the image with the digest that runs now.
	Current string `json:"current"`
	// Next is empty when there is nothing newer.
	Next string `json:"next,omitempty"`
	// Major is a newer tag that an update takes only on request.
	Major string `json:"major,omitempty"`
	// Source is where the image says that it comes from, with its release notes.
	Source string `json:"source,omitempty"`
}

// newest returns the tag to update to: the newest that follows, or the same.
func newest(current reference, tags []string, breaking bool) string {
	version, ok := updaterule.ParseVersion(current.tag)
	if !ok {
		return current.tag
	}
	result, best := current.tag, version
	for _, tag := range tags {
		next, ok := updaterule.ParseVersion(tag)
		if ok && updaterule.Follows(version, next, breaking) && updaterule.Follows(best, next, true) {
			result, best = tag, next
		}
	}
	return result
}

func (control Control) lookUp(ctx context.Context, container, image string, breaking bool) (result imageUpdate, err error) {
	current, err := parseReference(image)
	if err != nil {
		return result, err
	}
	local, err := control.restore.Digests(ctx, image)
	if err != nil {
		return result, fmt.Errorf("the build of %s that runs is unknown: %w", image, err)
	}
	// Podman also names the same build in other repositories.
	local = slices.DeleteFunc(local, func(name string) bool { return !strings.HasPrefix(name, current.repository+"@") })
	next := current
	var major string
	if _, versioned := updaterule.ParseVersion(current.tag); versioned {
		var list struct{ Tags []string }
		if err := control.skopeoJSON(ctx, &list, "list-tags", "docker://"+current.repository); err != nil {
			return result, err
		}
		next.tag = newest(current, list.Tags, breaking)
		major = newest(current, list.Tags, true)
	}
	var remote struct {
		Digest string
		Labels map[string]string
	}
	if err := control.skopeoJSON(ctx, &remote, "inspect", "--no-tags", "docker://"+next.tagged()); err != nil {
		return result, err
	}
	next.digest = remote.Digest
	same := next.tag == current.tag && (current.digest == next.digest || slices.Contains(local, current.repository+"@"+next.digest))
	if current.digest == "" {
		switch {
		case same:
			current.digest = next.digest
		case len(local) != 0:
			_, current.digest, _ = strings.Cut(local[len(local)-1], "@")
		default:
			return result, fmt.Errorf("the build of %s that runs has no digest", image)
		}
	}
	if !inputrule.Image(current.pinned()) || !inputrule.Image(next.pinned()) {
		return result, fmt.Errorf("the registry gave an unusable answer for %s", image)
	}
	result = imageUpdate{Container: container, Current: current.pinned()}
	if !same {
		result.Next = next.pinned()
	}
	if major != next.tag {
		result.Major = major
	}
	for _, label := range []string{"org.opencontainers.image.source", "org.opencontainers.image.url"} {
		if strings.HasPrefix(remote.Labels[label], "https://") {
			result.Source = remote.Labels[label]
			break
		}
	}
	return result, nil
}
