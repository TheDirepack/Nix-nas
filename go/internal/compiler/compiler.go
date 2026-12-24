// Package compiler turns the desired state of this host into the effective state of its applications.
package compiler

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

var managedSchemaSHA256 string

type Options struct {
	Spec     string
	Schema   string
	Platform string
	Output   string
}

func InstalledOptions() Options {
	platform, present := os.LookupEnv("NAS_V2_PLATFORM")
	if !present {
		platform = "/etc/nas-control/platform-capabilities.json"
	}
	if info, err := os.Stat(platform); err != nil || !info.Mode().IsRegular() {
		platform = ""
	}
	return Options{
		Spec:     cmp.Or(os.Getenv("NAS_V2_DESIRED"), os.Getenv("NAS_V2_SPEC"), documentrule.DefaultAuthority),
		Schema:   cmp.Or(os.Getenv("NAS_V2_SCHEMA"), "/etc/nas-control/managed-services-v3.schema.json"),
		Platform: platform,
	}
}

func Compile(document map[string]any, options Options, resolveDevices bool) (map[string]any, error) {
	return CompileAvailable(document, options, resolveDevices, func(string, error) bool { return false })
}

// CompileAvailable leaves out the applications that tolerate accepts when the
// platform lacks a capability or a GPU that they need.
func CompileAvailable(document map[string]any, options Options, resolveDevices bool, tolerate appspec.Tolerate) (map[string]any, error) {
	schema, err := LoadSchema(options.Schema)
	if err != nil {
		return nil, err
	}
	var inventory appspec.Platform
	if options.Platform != "" {
		if err := statefile.ReadDescriptor(options.Platform, &inventory); err != nil {
			return nil, fmt.Errorf("unable to read platform capability inventory: %w", err)
		}
		if inventory.SchemaVersion != 1 || inventory.Capabilities == nil {
			return nil, errors.New("platform capability inventory must be a schemaVersion 1 object with capabilities")
		}
	}
	effective, err := schema.CompileAvailable(document, inventory.Capabilities, tolerate)
	if err != nil {
		return nil, err
	}
	if resolveDevices && options.Platform != "" {
		if err := appspec.ResolveAccelerators(effective, inventory, tolerate); err != nil {
			return nil, err
		}
	}
	return effective, nil
}

func LoadSchema(path string) (*appspec.Schema, error) {
	raw, err := ReadSchema(path)
	if err != nil {
		return nil, err
	}
	return appspec.LoadSchema(bytes.NewReader(raw))
}

func ReadSchema(path string) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- schema path is explicitly selected by --schema
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const maxSchemaBytes = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(file, maxSchemaBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSchemaBytes {
		return nil, errors.New("V3 JSON Schema exceeds 1 MiB")
	}
	if managedSchemaSHA256 != "" {
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) != managedSchemaSHA256 {
			return nil, errors.New("V3 JSON Schema differs from the installed schema")
		}
	}
	return raw, nil
}

// ReadDocument accepts the same files as the live authority. The
// selected path itself may be a symbolic link, such as a Nix build result.
func ReadDocument(path string) (map[string]any, string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", err
	}
	snapshot, err := desiredstate.Read(resolved)
	if err != nil {
		return nil, "", err
	}
	document, err := snapshot.Document()
	return document, snapshot.Revision(), err
}
