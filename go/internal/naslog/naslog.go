// Package naslog bounds and redacts structured values retained by
// control-plane journals and logs. It ports services/nas_logging.py.
package naslog

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"
)

// Bounds applied to every sanitized value.
const (
	// MaxTextLength is the maximum number of characters kept in one string.
	MaxTextLength = 4096
	// MaxCollectionItems is the maximum number of map entries or list items kept.
	MaxCollectionItems = 64
	// MaxDepth is the nesting depth at which values are replaced by DepthLimit.
	MaxDepth = 4
)

// Placeholders substituted for withheld content.
const (
	Redacted        = "[redacted]"
	DepthLimit      = "[depth-limit]"
	truncatedSuffix = "[truncated]"
)

var sensitiveKeys = map[string]struct{}{
	"authorization": {}, "cookie": {}, "cookies": {}, "credential": {},
	"credentials": {}, "password": {}, "passwd": {}, "token": {},
	"api_key": {}, "apikey": {}, "access_key": {}, "secret": {},
	"secret_key": {}, "private_key": {}, "client_secret": {},
	"access_token": {}, "refresh_token": {}, "session_token": {},
}

// Compound names (providerAuthorization, peer.credentials) are sensitive when
// they end at a normalized component boundary; authorizationMethod is not.
//
// @ mayInit
func sensitiveSuffixesI() []string {
	out := make([]string, 0, len(sensitiveKeys))
	for key := range sensitiveKeys {
		out = append(out, "_"+key)
	}
	sort.Strings(out)
	return out
}

var sensitiveSuffixes = sensitiveSuffixesI()

// NormalizedKey lowercases key and maps camelCase, kebab-case and dotted
// names to snake_case so naming style cannot bypass redaction.
func NormalizedKey(key string) string {
	var b strings.Builder
	var prev rune
	for i, r := range key {
		if i > 0 && r >= 'A' && r <= 'Z' && (prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9') {
			b.WriteByte('_')
		}
		b.WriteRune(r)
		prev = r
	}
	lowered := strings.ToLower(b.String())
	lowered = strings.ReplaceAll(lowered, "-", "_")
	return strings.ReplaceAll(lowered, ".", "_")
}

// SensitiveKey reports whether a field name denotes secret material.
func SensitiveKey(key string) bool {
	lowered := NormalizedKey(key)
	if _, ok := sensitiveKeys[lowered]; ok {
		return true
	}
	for _, suffix := range sensitiveSuffixes {
		if strings.HasSuffix(lowered, suffix) {
			return true
		}
	}
	return false
}

// BoundedText removes NUL bytes and truncates to MaxTextLength characters.
func BoundedText(text string) string {
	text = strings.ReplaceAll(text, "\x00", "")
	if len(text) <= MaxTextLength || utf8.RuneCountInString(text) <= MaxTextLength {
		return text
	}
	count := 0
	for i := range text {
		if count == MaxTextLength {
			return text[:i] + truncatedSuffix
		}
		count++
	}
	return text
}

// DecodeUTF8Replace decodes b as UTF-8 substituting U+FFFD for each maximal
// invalid subpart, matching Python's errors="replace".
func DecodeUTF8Replace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	for i := 0; i < len(b); {
		if r, size := utf8.DecodeRune(b[i:]); r != utf8.RuneError || size > 1 {
			out.Write(b[i : i+size])
			i += size
			continue
		}
		out.WriteRune(utf8.RuneError)
		i += invalidPrefixLength(b[i:])
	}
	return out.String()
}

func invalidPrefixLength(b []byte) int {
	lead := b[0]
	var need int
	lo, hi := byte(0x80), byte(0xBF)
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		need = 1
	case lead == 0xE0:
		need, lo = 2, 0xA0
	case lead >= 0xE1 && lead <= 0xEC, lead == 0xEE, lead == 0xEF:
		need = 2
	case lead == 0xED:
		need, hi = 2, 0x9F
	case lead == 0xF0:
		need, lo = 3, 0x90
	case lead >= 0xF1 && lead <= 0xF3:
		need = 3
	case lead == 0xF4:
		need, hi = 3, 0x8F
	default:
		return 1
	}
	n := 1
	for ; n <= need && n < len(b); n++ {
		if b[n] < lo || b[n] > hi {
			break
		}
		lo, hi = 0x80, 0xBF
	}
	return n
}

// Sanitize returns a JSON-safe, bounded copy of value with secret-like
// fields redacted. Maps are returned as map[string]any and lists as []any.
// Map entries are retained in sorted key order; Python retained insertion
// order, which Go maps do not have.
func Sanitize(value any) any { return SanitizeField(value, "", 0) }

// SanitizeField is Sanitize for a value stored under key at the given depth.
func SanitizeField(value any, key string, depth int) any {
	if key != "" && SensitiveKey(key) {
		return Redacted
	}
	switch v := value.(type) {
	case nil:
		return nil
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr, json.Number:
		return v
	case float64:
		return finiteFloat(v, v)
	case float32:
		return finiteFloat(float64(v), v)
	case []byte:
		return BoundedText(DecodeUTF8Replace(v))
	}
	rv := reflect.ValueOf(value)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	// Other reflection kinds use the general fallback.
	//exhaustive:ignore
	switch rv.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Interface()
	case reflect.Float32, reflect.Float64:
		return finiteFloat(rv.Float(), rv.Interface())
	}
	if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
		return BoundedText(DecodeUTF8Replace(rv.Bytes()))
	}
	if depth >= MaxDepth {
		return DepthLimit
	}
	// Other reflection kinds use the general fallback.
	//exhaustive:ignore
	switch rv.Kind() {
	case reflect.Map:
		if rv.Type().Elem().Kind() == reflect.Struct && rv.Type().Elem().NumField() == 0 {
			return sanitizeSet(rv, depth)
		}
		return sanitizeMap(rv, depth)
	case reflect.Slice, reflect.Array:
		items := make([]any, rv.Len())
		for i := range items {
			items[i] = rv.Index(i).Interface()
		}
		return sanitizeList(items, depth)
	}
	return BoundedText(textOf(rv))
}

func finiteFloat(f float64, original any) any {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	return original
}

func textOf(rv reflect.Value) string {
	if rv.Kind() == reflect.String {
		return rv.String()
	}
	return fmt.Sprint(rv.Interface())
}

func sanitizeMap(rv reflect.Value, depth int) any {
	type entry struct {
		key   string
		value any
	}
	entries := make([]entry, 0, rv.Len())
	iter := rv.MapRange()
	for iter.Next() {
		entries = append(entries, entry{textOf(iter.Key()), iter.Value().Interface()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })
	output := make(map[string]any, len(entries))
	for index, item := range entries {
		if index >= MaxCollectionItems {
			output["_truncated"] = true
			break
		}
		// Classify the original key: truncating first could drop a trailing
		// sensitive token.
		output[BoundedText(item.key)] = SanitizeField(item.value, item.key, depth+1)
	}
	return output
}

func sanitizeSet(rv reflect.Value, depth int) any {
	items := make([]any, 0, rv.Len())
	for _, key := range rv.MapKeys() {
		items = append(items, key.Interface())
	}
	sort.Slice(items, func(i, j int) bool { return fmt.Sprint(items[i]) < fmt.Sprint(items[j]) })
	return sanitizeList(items, depth)
}

func sanitizeList(items []any, depth int) any {
	limit := min(len(items), MaxCollectionItems)
	output := make([]any, 0, limit+1)
	for _, item := range items[:limit] {
		output = append(output, SanitizeField(item, "", depth+1))
	}
	if len(items) > MaxCollectionItems {
		output = append(output, truncatedSuffix)
	}
	return output
}
