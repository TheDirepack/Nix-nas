package appbackup

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
)

// Writer is a container that writes to a resource. The format of the data
// belongs to its image.
type Writer struct {
	Application string `json:"application"`
	// Container is empty for an application that is one container.
	Container string `json:"container,omitempty"`
	// Image is empty for an application without one, such as a systemd unit.
	Image string `json:"image"`
	// ImageID is the build that the name stood for when the backup ran.
	ImageID string `json:"imageId,omitempty"`
}

// identify adds the present builds of the images. A build stays unknown when
// Podman does not have the image.
func identify(ctx context.Context, podman string, writers []Writer) []Writer {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	result := slices.Clone(writers)
	for i := range result {
		if result[i].Image == "" || strings.HasPrefix(result[i].Image, "-") {
			continue
		}
		id, err := runBackupCommand(ctx, podman, "image", "inspect", "--format", "{{.Id}}", result[i].Image)
		if err == nil && inputrule.Exact(id, inputrule.LowerHex, 64) {
			result[i].ImageID = id
		}
	}
	return result
}

// NameWriters records the images of the applications that write each resource.
func (inventory backupInventory) NameWriters(state State, appRoot string) {
	for i := range inventory.Resources {
		resource := &inventory.Resources[i]
		for _, id := range slices.Sorted(maps.Keys(state.Services)) {
			service := state.Services[id]
			if !appmodel.Enabled(service.Managed) {
				continue
			}
			for _, attachment := range service.Storage {
				if attachment.Resource != resource.ID || attachment.Access != "write" {
					continue
				}
				writer := Writer{Application: id, Container: attachment.Target}
				writer.Image = service.Runtime.Of(appRoot, id, attachment.Target)
				if !slices.Contains(resource.Writers, writer) {
					resource.Writers = append(resource.Writers, writer)
				}
			}
		}
	}
}

// Of returns the image of one container, or nothing for a source that cannot be
// read. The renderer of the application reports that error.
func (images Images) Of(appRoot, id, container string) string {
	switch images.Type {
	case "oci":
		return images.Image
	case "python":
		// The declared image is only the base of the build.
		return podman.PythonImage(id)
	case "quadlet":
		if text, err := appsource.ReadQuadlet(appRoot, id, images.Source); err == nil {
			return appsource.QuadletImage(text)
		}
	case "compose":
		if model, err := appsource.ReadCompose(appRoot, id, images.Source, images.Images); err == nil {
			return model.Services[container].Image
		}
	}
	return ""
}
