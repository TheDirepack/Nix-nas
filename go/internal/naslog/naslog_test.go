package naslog

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("not a map: %#v", v)
	}
	return m
}

func TestSecretRedactionPreservesSafeValues(t *testing.T) {
	out := asMap(t, Sanitize(map[string]any{
		"token":   "must-not-appear",
		"details": map[string]any{"password": "also-secret", "safe": "value"},
	}))
	details := asMap(t, out["details"])
	if out["token"] != Redacted || details["password"] != Redacted || details["safe"] != "value" {
		t.Fatalf("unexpected: %#v", out)
	}
}

func TestValuesAreBounded(t *testing.T) {
	out := asMap(t, Sanitize(map[string]any{"output": strings.Repeat("x", 5000)}))
	text := out["output"].(string)
	if len(text) > MaxTextLength+len("[truncated]") || !strings.HasSuffix(text, "[truncated]") {
		t.Fatalf("not bounded: %d", len(text))
	}
	multibyte := asMap(t, Sanitize(map[string]any{"o": strings.Repeat("é", MaxTextLength)}))
	if strings.HasSuffix(multibyte["o"].(string), "[truncated]") {
		t.Fatal("limit counts characters, not bytes")
	}
}

func TestBytesUseTextPolicyAndSensitiveKeyPolicyIsExact(t *testing.T) {
	out := asMap(t, Sanitize(map[string]any{
		"stdout":              []byte("ok\xff"),
		"API-Key":             "secret",
		"authorizationMethod": "oidc",
		"authorizationScope":  "admin",
		"username":            "operator",
		"uid":                 1000,
		"gid":                 100,
	}))
	want := map[string]any{
		"stdout": "ok�", "API-Key": Redacted, "authorizationMethod": "oidc",
		"authorizationScope": "admin", "username": "operator", "uid": 1000, "gid": 100,
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("got %#v", out)
	}
}

func TestInvalidUTF8ReplacementMatchesPython(t *testing.T) {
	cases := map[string]string{
		"\xff\xff":     "��",
		"a\xe2\x82":    "a�",
		"\xe2\x82x":    "�x",
		"\xf0\x9f\x98": "�",
		"\xed\xa0\x80": "���",
		"\xc0\xaf":     "��",
		"oké":          "oké",
	}
	for in, want := range cases {
		if got := DecodeUTF8Replace([]byte(in)); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestCamelKebabDottedAndSnakeSecretNamesAreRedacted(t *testing.T) {
	secret := "TOP-SECRET-SENTINEL"
	keys := []string{
		"clientSecret", "accessToken", "refreshToken", "sessionToken", "privateKey",
		"apiKey", "providerApiKey", "providerAuthorization", "provider_authorization",
		"peer.credentials", "db-password", "peer.access.token", "nested_secret",
	}
	input := map[string]any{}
	for _, key := range keys {
		input[key] = secret
	}
	out := asMap(t, Sanitize(input))
	for _, key := range keys {
		if out[key] != Redacted {
			t.Errorf("%s not redacted", key)
		}
	}
	encoded, _ := json.Marshal(out)
	if strings.Contains(string(encoded), secret) {
		t.Fatal("secret leaked")
	}
}

func TestLongSensitiveMappingKeyIsClassifiedBeforeDisplayTruncation(t *testing.T) {
	sentinel := "LONG-KEY-SECRET-SENTINEL"
	raw := strings.Repeat("x", MaxTextLength+256) + "_password"
	out := asMap(t, Sanitize(map[string]any{raw: sentinel}))
	if len(out) != 1 {
		t.Fatalf("len %d", len(out))
	}
	for key, value := range out {
		if !strings.HasSuffix(key, "[truncated]") || value != Redacted {
			t.Fatalf("bad entry %q=%v", key[len(key)-20:], value)
		}
	}
}

func TestNestedSecretsRedactUntilDepthLimitAndNeverEscapeAfterIt(t *testing.T) {
	sentinel := "SECRET-NEVER-LOG"
	value := map[string]any{"level1": map[string]any{
		"clientSecret": sentinel,
		"level2": map[string]any{
			"apiKey": sentinel,
			"safe": []any{
				map[string]any{"password": sentinel},
				map[string]any{"message": "too-deep-to-retain"},
			},
		},
	}}
	out := asMap(t, Sanitize(value))
	level1 := asMap(t, out["level1"])
	level2 := asMap(t, level1["level2"])
	if level1["clientSecret"] != Redacted || level2["apiKey"] != Redacted {
		t.Fatalf("not redacted: %#v", out)
	}
	encoded, _ := json.Marshal(out)
	if strings.Contains(string(encoded), sentinel) || strings.Contains(string(encoded), "too-deep-to-retain") ||
		!strings.Contains(string(encoded), DepthLimit) {
		t.Fatalf("unexpected: %s", encoded)
	}
}

func TestStringsAtDepthLimitAreWithheld(t *testing.T) {
	out := asMap(t, Sanitize(map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": "x", "n": 1, "nil": nil}}}}))
	c := asMap(t, asMap(t, asMap(t, out["a"])["b"])["c"])
	if c["d"] != DepthLimit {
		t.Fatalf("string at depth 4: %#v", c)
	}
	if c["n"] != 1 || c["nil"] != nil {
		t.Fatalf("scalars bypass depth limit: %#v", c)
	}
}

func TestNonFiniteNumbersNeverEmitNonstandardJSON(t *testing.T) {
	out := Sanitize(map[string]any{
		"metric": math.NaN(),
		"nested": map[string]any{"positive": math.Inf(1), "negative": math.Inf(-1)},
	})
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"metric":"nan","nested":{"negative":"-inf","positive":"inf"}}` {
		t.Fatalf("got %s", encoded)
	}
	if got := Sanitize(1.5); got != 1.5 {
		t.Fatalf("finite float changed: %v", got)
	}
}

func TestControlCharactersCannotForgeAdditionalLogRecords(t *testing.T) {
	out := Sanitize(map[string]any{
		"event":   "attempt\r\nforged",
		"actor":   "admin\nPRIORITY=0",
		"details": map[string]any{"safe": "line1\r\nline2", "authorization": "Bearer secret"},
	})
	encoded, _ := json.Marshal(out)
	if strings.ContainsAny(string(encoded), "\r\n") || strings.Contains(string(encoded), "Bearer secret") {
		t.Fatalf("unexpected: %s", encoded)
	}
	if asMap(t, asMap(t, out)["details"])["authorization"] != Redacted {
		t.Fatal("authorization not redacted")
	}
}

func TestCollectionsAreBoundedAndNULStripped(t *testing.T) {
	list := make([]string, MaxCollectionItems+5)
	for i := range list {
		list[i] = "v"
	}
	got := Sanitize(list).([]any)
	if len(got) != MaxCollectionItems+1 || got[MaxCollectionItems] != "[truncated]" {
		t.Fatalf("list not bounded: %d", len(got))
	}
	big := map[string]int{}
	for i := 0; i < MaxCollectionItems+3; i++ {
		big[string(rune('A'+i/26))+string(rune('a'+i%26))] = i
	}
	m := asMap(t, Sanitize(big))
	if m["_truncated"] != true || len(m) != MaxCollectionItems+1 {
		t.Fatalf("map not bounded: %d", len(m))
	}
	if Sanitize("a\x00b") != "ab" {
		t.Fatal("NUL kept")
	}
	set := Sanitize(map[string]struct{}{"b": {}, "a": {}}).([]any)
	if !reflect.DeepEqual(set, []any{"a", "b"}) {
		t.Fatalf("set: %#v", set)
	}
	if Sanitize((*int)(nil)) != nil {
		t.Fatal("nil pointer")
	}
}

func TestSensitiveKeyBoundaries(t *testing.T) {
	for key, want := range map[string]bool{
		"token": true, "Token": true, "myToken": true, "tokens": false, "tokenizer": false,
		"authorization": true, "authorizationMethod": false, "x_secret": true, "secrets": false,
		"": false,
	} {
		if SensitiveKey(key) != want {
			t.Errorf("%q: want %v", key, want)
		}
	}
}

func FuzzSanitizeNeverLeaksSecretsAndStaysSerializable(f *testing.F) {
	for _, seed := range []string{"", "plain", "line\nbreak", "\x00nul", strings.Repeat("s", 5000), "é\xffx"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, suffix string) {
		const sentinel = "SENTINEL-SECRET-DO-NOT-LOG:"
		value := sentinel + suffix
		payload := map[string]any{
			"request": map[string]any{
				"clientSecret": value,
				"provider":     map[string]any{"apiKey": value},
				"headers":      map[string]any{"authorization": value, "cookie": value},
			},
			"safe": "visible",
		}
		before := reflect.ValueOf(payload["request"]).Len()
		raw, err := json.Marshal(Sanitize(map[string]any{"payload": payload}))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), sentinel) || strings.ContainsAny(string(raw), "\n\r") {
			t.Fatalf("secret or record break escaped: %s", raw)
		}
		if reflect.ValueOf(payload["request"]).Len() != before || payload["request"].(map[string]any)["clientSecret"] != value {
			t.Fatal("input mutated")
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		request := asMap(t, asMap(t, decoded["payload"])["request"])
		if request["clientSecret"] != "[redacted]" || asMap(t, request["provider"])["apiKey"] != "[redacted]" {
			t.Fatalf("%s", raw)
		}
	})
}
