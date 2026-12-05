package nasstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf16"
)

// The schema-2 wire format signs compact ASCII JSON with sorted object keys.
func canonicalBundleJSON(raw []byte, omitSignature bool) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var fields any
	if err := decoder.Decode(&fields); err != nil {
		return nil, err
	}
	if omitSignature {
		manifest, ok := fields.(map[string]any)
		if !ok {
			return nil, errors.New("state bundle manifest must be a JSON object")
		}
		delete(manifest, "signature")
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(fields); err != nil {
		return nil, err
	}
	raw = bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	asciified := make([]byte, 0, len(raw))
	for _, character := range string(raw) {
		switch {
		case 0 <= character && character < 0x7f:
			asciified = append(asciified, byte(character))
		case character < 0x10000:
			asciified = fmt.Appendf(asciified, "\\u%04x", character)
		default:
			high, low := utf16.EncodeRune(character)
			asciified = fmt.Appendf(asciified, "\\u%04x\\u%04x", high, low)
		}
	}
	return asciified, nil
}
