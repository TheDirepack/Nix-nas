package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runEditor(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("editor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options compiler.Options
	flags.StringVar(&options.Spec, "authority", documentrule.DefaultAuthority, "desired-state authority")
	flags.StringVar(&options.Schema, "schema", "/etc/nas-control/managed-services-v3.schema.json", "V3 schema path")
	flags.StringVar(&options.Platform, "platform", "", "platform capability file")
	expected := flags.String("revision", "", "expected authority SHA-256")
	application := flags.String("application", "", "application file to edit")
	effectivePath := flags.String("effective", "", "last generated effective model")
	if len(args) == 0 || flags.Parse(args[1:]) != nil || flags.NArg() != 0 || !filepath.IsAbs(options.Spec) {
		return 2
	}
	var result map[string]any
	var err error
	switch args[0] {
	case "document":
		result, err = editor.Inspect(options.Spec, options.Schema)
	case "status":
		result, err = editor.Status(options.Spec, options.Schema, *effectivePath)
	case "set-modes":
		var modes map[string]string
		if err = statefile.DecodeDescriptor(io.LimitReader(input, 16<<20), &modes); err == nil && modes != nil {
			result, err = editor.EditModes(modes, options)
		} else if err == nil {
			err = errors.New("service modes must be a JSON object")
		}
	case "replace-yaml", "replace-json":
		result, err = editor.Replace(input, options, editor.Input{Revision: *expected, Application: *application, JSON: args[0] == "replace-json"})
	case "remove-application":
		result, err = editor.RemoveApplication(options, *expected, *application)
	case "split":
		result, err = editor.Split(options, *expected)
	default:
		err = errors.New("unknown editor action")
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
