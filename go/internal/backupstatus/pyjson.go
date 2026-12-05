package backupstatus

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// parseJSON decodes exactly one JSON document, keeping numbers as json.Number.
func parseJSON(text string) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON document")
	}
	return value, nil
}

// dumps renders value as JSON with sorted keys; indent < 0 selects compact form.
func dumps(value any, indent int) string {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if indent >= 0 {
		encoder.SetIndent("", strings.Repeat(" ", indent))
	}
	if err := encoder.Encode(value); err != nil {
		panic("backupstatus: unencodable value: " + err.Error())
	}
	return strings.TrimSuffix(out.String(), "\n")
}
