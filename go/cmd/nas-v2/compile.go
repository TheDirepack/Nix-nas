package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
)

var managedSchemaSHA256 string

type offlineOptions struct {
	spec     string
	schema   string
	platform string
	output   string
}

func environmentOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func initialOfflineOptions() offlineOptions {
	platform, present := os.LookupEnv("NAS_V2_PLATFORM")
	if !present {
		platform = "/etc/nas-control/platform-capabilities.json"
	}
	if info, err := os.Stat(platform); err != nil || !info.Mode().IsRegular() {
		platform = ""
	}
	return offlineOptions{
		spec:     environmentOr("NAS_V2_DESIRED", environmentOr("NAS_V2_SPEC", documentrule.DefaultAuthority)),
		schema:   environmentOr("NAS_V2_SCHEMA", "/etc/nas-control/managed-services-v3.schema.json"),
		platform: platform,
	}
}

func compileDocument(document map[string]any, options offlineOptions, resolveDevices bool) (map[string]any, error) {
	return compileAvailable(document, options, resolveDevices, func(string, error) bool { return false })
}

// compileAvailable leaves out the applications that tolerate accepts when the
// platform lacks a capability or a GPU that they need.
func compileAvailable(document map[string]any, options offlineOptions, resolveDevices bool, tolerate appspec.Tolerate) (map[string]any, error) {
	schema, err := loadOfflineSchema(options.schema)
	if err != nil {
		return nil, err
	}
	var inventory appspec.Platform
	if options.platform != "" {
		if err := readDescriptor(options.platform, &inventory); err != nil {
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
	if resolveDevices && options.platform != "" {
		if err := appspec.ResolveAccelerators(effective, inventory, tolerate); err != nil {
			return nil, err
		}
	}
	return effective, nil
}

func loadOfflineSchema(path string) (*appspec.Schema, error) {
	raw, err := readInstalledSchema(path)
	if err != nil {
		return nil, err
	}
	return appspec.LoadSchema(bytes.NewReader(raw))
}

func readInstalledSchema(path string) ([]byte, error) {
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

// readOfflineDocument accepts the same files as the live authority. The
// selected path itself may be a symbolic link, such as a Nix build result.
func readOfflineDocument(path string) (map[string]any, string, error) {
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

func runOffline(command string, args []string, input io.Reader, stdout, stderr io.Writer) int {
	options := initialOfflineOptions()
	flags := flag.NewFlagSet("nas-v2 "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	fromStdin := command == "compile-snapshot" || command == "validate-snapshot"
	if fromStdin {
		options.spec = ""
	}
	flags.StringVar(&options.spec, "spec", options.spec, "path to desired YAML or a directory of documents")
	flags.StringVar(&options.schema, "schema", options.schema, "path to the V3 JSON Schema")
	flags.StringVar(&options.platform, "platform", options.platform, "path to the platform capability inventory")
	flags.StringVar(&options.output, "output", "", "output JSON file")
	var sources bool
	var appRoot string
	if command == "validate" {
		flags.BoolVar(&sources, "sources", false, "also check the Quadlet, Compose and VM sources")
		flags.StringVar(&appRoot, "app-root", appspec.AppRoot, "root of per-service source directories")
	}
	noPlatform := flags.Bool("no-platform", false, "compile without platform capabilities")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	conflicting := false
	if *noPlatform {
		flags.Visit(func(parsed *flag.Flag) {
			conflicting = conflicting || parsed.Name == "platform"
		})
		options.platform = ""
	}
	if conflicting || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid arguments: --platform and --no-platform are mutually exclusive")
		return 2
	}
	var document map[string]any
	var revision string
	var err error
	if options.spec == "" {
		var raw []byte
		if raw, err = appspec.ReadYAML(input); err == nil {
			digest := sha256.Sum256(raw)
			revision = hex.EncodeToString(digest[:])
			document, err = appspec.Parse(raw)
		}
	} else {
		document, revision, err = readOfflineDocument(options.spec)
	}
	var effective map[string]any
	if err == nil {
		effective, err = compileDocument(document, options, command != "validate-snapshot")
	}
	if err == nil && sources {
		err = checkSources(effective, appRoot)
	}
	if err == nil && command == "validate" && options.platform != "" {
		err = checkUnits(effective, appRoot)
	}
	if err == nil {
		output := effective
		switch command {
		case "validate":
			output = map[string]any{"ok": true, "schemaVersion": effective["schemaVersion"], "review": appspec.Review(effective)}
		case "plan":
			output = appspec.Plan(effective)
		case "compile-snapshot":
			provenance := map[string]string{"desiredSha256": revision}
			effective["provenance"] = provenance
			plan := appspec.Plan(effective)
			plan["provenance"] = provenance
			output = map[string]any{"effective": effective, "plan": plan}
		}
		if options.output == "" {
			encoder := json.NewEncoder(stdout)
			encoder.SetIndent("", "  ")
			err = encoder.Encode(output)
		} else {
			err = writeJSONFile(options.output, output, 0o600)
		}
	}
	if err != nil {
		details := map[string]any{"message": err.Error()}
		var documentErr *appspec.DocumentError
		if errors.As(err, &documentErr) {
			details["type"] = "ManagedServicesV2Error"
			details["code"] = documentErr.Code
			details["path"] = documentErr.Path
		}
		_ = json.NewEncoder(stderr).Encode(map[string]any{"ok": false, "error": details})
		return 2
	}
	return 0
}
