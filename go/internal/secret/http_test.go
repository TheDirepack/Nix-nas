package secret

import (
	"context"
	"io"
	"net/http"
	"testing"
)

func TestTokenHeaderAndPayloadRequest(t *testing.T) {
	token, err := NewAPIToken(FromBytes([]byte("token-0123456789abcdef")), "token")
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{}
	token.SetHeader(header, "Authorization", "Bearer ")
	if got := header.Get("Authorization"); got != "Bearer token-0123456789abcdef" {
		t.Fatalf("header = %q", got)
	}
	request, err := Exact(token).Request(context.Background(), http.MethodPost, "http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil || string(body) != "token-0123456789abcdef" || request.ContentLength != int64(len(body)) {
		t.Fatalf("body = %q, %v", body, err)
	}
}

func TestCutLine(t *testing.T) {
	for _, tc := range []struct {
		input, line, rest string
		ok                bool
	}{
		{"a\nb\nc", "a", "b\nc", true}, {"\n", "", "", true}, {"a\n", "a", "", true}, {"a", "", "", false}, {"", "", "", false},
	} {
		whole := FromBytes([]byte(tc.input))
		line, rest, ok := whole.CutLine()
		if string(line.bytes()) != tc.line || string(rest.bytes()) != tc.rest || ok != tc.ok {
			t.Errorf("CutLine(%q) = %q, %q, %v", tc.input, line.bytes(), rest.bytes(), ok)
		}
		if !whole.Empty() {
			t.Errorf("CutLine(%q) kept its input", tc.input)
		}
	}
	line, rest, ok := (Secret{}).CutLine()
	if ok || !line.Empty() || !rest.Empty() {
		t.Error("the zero secret has a line")
	}
}
