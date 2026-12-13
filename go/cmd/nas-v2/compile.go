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

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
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
		spec:     environmentOr("NAS_V2_DESIRED", environmentOr("NAS_V2_SPEC", "/var/lib/nas-control/services.yaml")),
		schema:   environmentOr("NAS_V2_SCHEMA", "/etc/nas-control/managed-services-v3.schema.json"),
		platform: platform,
	}
}

func compileDocument(document map[string]any, options offlineOptions, resolveDevices bool) (map[string]any, error) {
	schema, err := loadOfflineSchema(options.schema)
	if err != nil {
		return nil, err
	}
	var inventory /*@@@*/ v2spec.Platform
	if options.platform != "" {
		if err := readDescriptor(options.platform, &inventory); err != nil {
			return nil, fmt.Errorf("unable to read platform capability inventory: %w", err)
		}
		if inventory.SchemaVersion != 1 || inventory.Capabilities == nil {
			return nil, errors.New("platform capability inventory must be a schemaVersion 1 object with capabilities")
		}
	}
	effective, err := schema.Compile(document, inventory.Capabilities)
	if err != nil {
		return nil, err
	}
	if resolveDevices && options.platform != "" {
		if err := v2spec.ResolveAccelerators(effective, inventory); err != nil {
			return nil, err
		}
	}
	return effective, nil
}

func loadOfflineSchema(path string) (*v2spec.Schema, error) {
	raw, err := readInstalledSchema(path)
	if err != nil {
		return nil, err
	}
	return v2spec.LoadSchema(bytes.NewReader(raw))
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
		digest /*@@@*/ := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) != managedSchemaSHA256 {
			return nil, errors.New("V3 JSON Schema differs from the installed schema")
		}
	}
	return raw, nil
}

func runOffline(command string, args []string, input io.Reader, stdout, stderr io.Writer) int {
	options /*@@@*/ := initialOfflineOptions()
	flags := flag.NewFlagSet("nas-v2 "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	fromStdin := command == "compile-snapshot" || command == "validate-snapshot"
	if !fromStdin {
		flags.StringVar(&options.spec, "spec", options.spec, "path to desired YAML or a directory of documents")
	}
	flags.StringVar(&options.schema, "schema", options.schema, "path to the V3 JSON Schema")
	flags.StringVar(&options.platform, "platform", options.platform, "path to the platform capability inventory")
	flags.StringVar(&options.output, "output", "", "output JSON file")
	noPlatform := flags.Bool("no-platform", false, "compile without platform capabilities")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	conflicting /*@@@*/ := false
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
	var snapshot []byte
	var err error
	if fromStdin {
		snapshot, err = v2spec.ReadYAML(input)
		if err == nil {
			document, err = v2spec.Parse(snapshot)
		}
	} else {
		document, err = v2spec.Read(options.spec)
	}
	var effective map[string]any
	if err == nil {
		effective, err = compileDocument(document, options, command != "validate-snapshot")
	}
	if err == nil {
		output := effective
		switch command {
		case "validate":
			output = map[string]any{"ok": true, "schemaVersion": effective["schemaVersion"]}
		case "plan":
			output = v2spec.Plan(effective)
		case "compile-snapshot":
			digest /*@@@*/ := sha256.Sum256(snapshot)
			provenance := map[string]string{"desiredSha256": hex.EncodeToString(digest[:])}
			effective["provenance"] = provenance
			plan := v2spec.Plan(effective)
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
		var documentErr /*@@@*/ *v2spec.DocumentError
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
