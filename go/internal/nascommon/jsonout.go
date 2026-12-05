package nascommon

import (
	"bytes"
	"encoding/json"
)

// MarshalIndentJSON encodes value as deterministic JSON: object keys sorted,
// two-space indent, no HTML escaping, trailing newline. NaN and infinities
// are errors.
func MarshalIndentJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
