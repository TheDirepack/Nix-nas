package appspec

import (
	"errors"
	"fmt"
	"io"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaURL = "https://nixos-nas.local/schemas/managed-services-v3.schema.json"

type localSchemaOnly struct{}

func (localSchemaOnly) Load(_ string) (any, error) {
	return nil, errors.New("external schema references are disabled")
}

type Schema struct {
	compiled *jsonschema.Schema
}

func LoadSchema(input io.Reader) (*Schema, error) {
	value, err := jsonschema.UnmarshalJSON(input)
	if err != nil {
		return nil, documentError("schema-read", "$", err)
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, documentError("schema-invalid", "$", errors.New("JSON Schema must be an object"))
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(localSchemaOnly{})
	if err := compiler.AddResource(schemaURL, value); err != nil {
		return nil, documentError("schema-invalid", "$", err)
	}
	compiled, err := compiler.Compile(schemaURL)
	if err != nil {
		return nil, documentError("schema-invalid", "$", err)
	}
	return &Schema{compiled: compiled}, nil
}

func (s *Schema) Validate(document map[string]any) error {
	if err := s.compiled.Validate(document); err != nil {
		return documentError("schema-validation", "$", fmt.Errorf("V3 validation failed: %w", err))
	}
	return nil
}
