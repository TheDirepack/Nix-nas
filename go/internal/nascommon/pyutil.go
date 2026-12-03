package nascommon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValueError is the Go counterpart of the Python ValueError raised for
// invalid input and rejected authority documents.
type ValueError struct{ Msg string }

// Error returns the message.
func (e *ValueError) Error() string { return e.Msg }

func valueErrorf(format string, args ...any) error {
	return &ValueError{Msg: fmt.Sprintf(format, args...)}
}

// IsPySpace reports whether r is whitespace under Python's str.isspace,
// which additionally counts U+001C through U+001F.
func IsPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// PyStrip trims Python str.strip() whitespace from both ends of s.
func PyStrip(s string) string { return strings.TrimFunc(s, IsPySpace) }

// PySplitLines splits s at the boundaries recognised by Python's
// str.splitlines(), without keeping line endings.
func PySplitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		case '\r':
			lines = append(lines, s[start:i])
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			i++
			start = i
			continue
		default:
			i += size
			continue
		}
		lines = append(lines, s[start:i])
		i += size
		start = i
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// JSONLoads decodes one JSON document like Python's json.loads: whole-input,
// big numbers preserved as json.Number, and top-level NaN/Infinity accepted
// as floats. Objects are map[string]any, arrays []any.
func JSONLoads(text string) (any, error) {
	if !utf8.ValidString(text) {
		return nil, errors.New("invalid UTF-8")
	}
	switch strings.TrimFunc(text, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
	case "NaN":
		return math.NaN(), nil
	case "Infinity":
		return math.Inf(1), nil
	case "-Infinity":
		return math.Inf(-1), nil
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("extra data after JSON document")
	}
	return value, nil
}

// TypeName returns the Python type name of a decoded JSON value, as used in
// error messages ("dict", "list", "str", "int", "float", "bool", "NoneType").
func TypeName(v any) string {
	switch t := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case string:
		return "str"
	case json.Number:
		if strings.ContainsAny(string(t), ".eE") {
			return "float"
		}
		return "int"
	case float32, float64:
		return "float"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return "int"
	case []byte:
		return "bytes"
	}
	// Other reflection kinds use the general fallback.
	//exhaustive:ignore
	switch reflect.ValueOf(v).Kind() {
	case reflect.Map:
		return "dict"
	case reflect.Slice, reflect.Array:
		return "list"
	case reflect.String:
		return "str"
	}
	return reflect.TypeOf(v).String()
}

// Number returns the numeric value of a decoded JSON number (not a bool).
func Number(v any) (float64, bool) {
	switch t := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		return f, err == nil
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int8:
		return float64(t), true
	case int16:
		return float64(t), true
	case int32:
		return float64(t), true
	case int64:
		return float64(t), true
	case uint:
		return float64(t), true
	case uint8:
		return float64(t), true
	case uint16:
		return float64(t), true
	case uint32:
		return float64(t), true
	case uint64:
		return float64(t), true
	}
	return 0, false
}

// EqualsInt reports whether v == n under Python equality, where True == 1
// and 2.0 == 2.
func EqualsInt(v any, n int) bool {
	if b, ok := v.(bool); ok {
		return (n == 1 && b) || (n == 0 && !b)
	}
	f, ok := Number(v)
	return ok && f == float64(n)
}

// Truthy reports Python truthiness of a decoded JSON value.
func Truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	}
	if f, ok := Number(v); ok {
		return f != 0
	}
	rv := reflect.ValueOf(v)
	// Other reflection kinds use the general fallback.
	//exhaustive:ignore
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Array:
		return rv.Len() > 0
	}
	return true
}

// Repr renders a decoded JSON value the way Python's repr() does. Dict keys
// are sorted because Go maps carry no insertion order.
func Repr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return reprString(t)
	case json.Number:
		if f, ok := Number(t); ok && strings.ContainsAny(string(t), ".eE") {
			return floatRepr(f)
		}
		return string(t)
	case float64:
		return floatRepr(t)
	case float32:
		return floatRepr(float64(t))
	}
	rv := reflect.ValueOf(v)
	// Other reflection kinds use the general fallback.
	//exhaustive:ignore
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		parts := make([]string, rv.Len())
		for i := range parts {
			parts[i] = Repr(rv.Index(i).Interface())
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case reflect.Map:
		type pair struct{ key, text string }
		var pairs []pair
		for iter := rv.MapRange(); iter.Next(); {
			pairs = append(pairs, pair{fmt.Sprint(iter.Key().Interface()), Repr(iter.Key().Interface()) + ": " + Repr(iter.Value().Interface())})
		}
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].key < pairs[j].key })
		parts := make([]string, len(pairs))
		for i, p := range pairs {
			parts[i] = p.text
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case reflect.String:
		return reprString(rv.String())
	}
	return fmt.Sprint(v)
}

func reprString(s string) string {
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(quote):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == ' ' || unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

// floatRepr renders f exactly as Python's float.__repr__.
func floatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case f == 0:
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	sign := ""
	if s[0] == '-' {
		sign, s = "-", s[1:]
	}
	mantissa, expText, _ := strings.Cut(s, "e")
	exp, _ := strconv.Atoi(expText)
	digits := strings.Replace(mantissa, ".", "", 1)
	if exp >= -4 && exp < 16 {
		switch {
		case exp < 0:
			return sign + "0." + strings.Repeat("0", -exp-1) + digits
		case len(digits) <= exp+1:
			return sign + digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
		default:
			return sign + digits[:exp+1] + "." + digits[exp+1:]
		}
	}
	if len(digits) > 1 {
		digits = digits[:1] + "." + digits[1:]
	}
	expSign := "+"
	if exp < 0 {
		expSign, exp = "-", -exp
	}
	return fmt.Sprintf("%s%se%s%02d", sign, digits, expSign, exp)
}
