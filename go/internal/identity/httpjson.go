package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const (
	requestTimeout   = 30 * time.Second
	maxResponseBytes = 16 << 20
)

// Seams for tests.
var (
	sleep    = time.Sleep
	now      = time.Now
	logWrite = func(message string) error {
		writer, err := syslog.New(syslog.LOG_ERR, "nas-identity-sync")
		if err != nil {
			return err
		}
		defer writer.Close()
		return writer.Err(message)
	}
)

func diagnostic(message string) {
	if err := logWrite(message); err != nil && os.Getenv("NAS_DIAGNOSTICS_STDERR") == "1" {
		fmt.Fprintln(os.Stderr, message)
	}
}

func endpointLabel(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "invalid-endpoint"
	}
	parsed.RawQuery, parsed.Fragment, parsed.User = "", "", nil
	return parsed.String()
}

// withheld reports whether the value of a field stays out of the diagnostics.
// Beyond the names that every log of the NAS withholds, an upstream names its
// credentials as it likes: Authentik has the fields key and signing_key.
func withheld(field string) bool {
	lowered := strings.ToLower(field)
	return naslog.SensitiveKey(field) || strings.Contains(lowered, "token") || strings.Contains(lowered, "password") ||
		strings.Contains(lowered, "secret") || strings.Contains(lowered, "key")
}

func sanitizeErrorPayload(payload []byte) string {
	var value any
	if err := json.Unmarshal(payload, &value); err != nil {
		return "non-JSON response"
	}
	var redact func(any) any
	redact = func(item any) any {
		switch t := item.(type) {
		case map[string]any:
			out := make(map[string]any, len(t))
			for key, nested := range t {
				if withheld(key) {
					out[key] = naslog.Redacted
				} else {
					out[key] = redact(nested)
				}
			}
			return out
		case []any:
			out := make([]any, 0, min(len(t), 10))
			for _, nested := range t[:min(len(t), 10)] {
				out = append(out, redact(nested))
			}
			return out
		case string:
			if utf8.RuneCountInString(t) > 120 {
				return string([]rune(t)[:120])
			}
		}
		return item
	}
	encoded, err := json.Marshal(redact(value))
	if err != nil {
		return "non-JSON response"
	}
	if text := string(encoded); utf8.RuneCountInString(text) > 500 {
		return string([]rune(text)[:500])
	}
	return string(encoded)
}

// retryDelay honours a bounded Retry-After in seconds, else backs off with jitter.
func retryDelay(attempt int, retryAfter string) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil {
		return identityrule.RetryAfter(seconds)
	}
	base := identityrule.Backoff(attempt)
	// #nosec G404 -- retry jitter does not protect any security decision.
	return base + rand.N(base/8)
}

// httpDoer sends JSON requests with explicit timeouts and bounded reads.
type httpDoer struct{ client *http.Client }

func newHTTPDoer() *httpDoer {
	return &httpDoer{client: &http.Client{
		Timeout: requestTimeout,
		// Never hand a credential to a proxy named in the environment.
		Transport: &http.Transport{Proxy: nil},
		// A redirect would forward credentials to an unvetted location.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// dialFailure reports an error raised while connecting, before any request byte
// was sent.
func dialFailure(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// credential is the header that authenticates a request.
type credential struct {
	header string
	scheme secret.Lit
	token  secret.APIToken
}

func (d *httpDoer) send(url, method string, body any, auth credential) (*http.Response, []byte, error) {
	var request *http.Request
	var err error
	switch body := body.(type) {
	case nil:
		request, err = http.NewRequestWithContext(context.Background(), method, url, nil)
	case secret.Payload:
		request, err = body.Request(context.Background(), method, url)
	case []byte:
		request, err = http.NewRequestWithContext(context.Background(), method, url, bytes.NewReader(body))
	default:
		err = errors.New("unsupported request body")
	}
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	auth.token.SetHeader(request.Header, auth.header, auth.scheme)
	response, err := d.client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	payload, err := readBounded(response.Body)
	return response, payload, err
}

// JSON performs one request below endpoint. body is nil, a secret.Payload or a
// value to encode. Reads retry on transient failures; a mutation is sent once
// and reports an ambiguous error when the provider state is unknown.
func (d *httpDoer) JSON(endpoint identityrule.Endpoint, path, method string, body any, auth credential) (json.RawMessage, error) {
	if _, rendered := body.(secret.Payload); body != nil && !rendered {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, syncErrFrom(err, "Unable to encode the upstream request")
		}
		body = encoded
	}
	readOnly := method == http.MethodGet
	// #nosec G404 -- the diagnostic correlation ID is neither a secret nor an authorization token.
	reference := fmt.Sprintf("%012x", rand.Uint64()&0xffffffffffff)
	url := endpoint.String() + path
	label := endpointLabel(url)

	for attempt := 1; ; attempt++ {
		response, payload, err := d.send(url, method, body, auth)
		if err != nil {
			unreachable := dialFailure(err)
			diagnostic(fmt.Sprintf("nas-identity-sync: request %s attempt=%d endpoint=%s unreachable=%t reason=%s",
				reference, attempt, label, unreachable, transportReason(err)))
			switch {
			case identityrule.MayResend(readOnly, attempt):
				sleep(retryDelay(attempt, ""))
				continue
			case unreachable:
				return nil, syncErrFrom(err, "Unable to reach upstream (reference %s)", reference)
			case readOnly:
				return nil, syncErrFrom(err, "Upstream request failed (reference %s)", reference)
			}
			return nil, &SyncError{Ambiguous: true, Err: err, Msg: fmt.Sprintf(
				"Upstream mutation outcome is uncertain after a transport failure (reference %s)", reference)}
		}
		status := response.StatusCode
		outcome := identityrule.Classify(status, readOnly)
		if outcome == identityrule.Accepted {
			if len(payload) == 0 {
				return nil, nil
			}
			if !json.Valid(payload) {
				diagnostic(fmt.Sprintf("nas-identity-sync: request %s invalid-json endpoint=%s", reference, label))
				return nil, &SyncError{Ambiguous: !readOnly, Msg: fmt.Sprintf("Upstream returned invalid JSON (reference %s)", reference)}
			}
			return json.RawMessage(payload), nil
		}
		diagnostic(fmt.Sprintf("nas-identity-sync: request %s HTTP %d attempt=%d endpoint=%s upstream_request=%q detail=%s",
			reference, status, attempt, label, response.Header.Get("X-Request-ID"), sanitizeErrorPayload(payload)))
		if identityrule.Transient(status) && identityrule.MayResend(readOnly, attempt) {
			sleep(retryDelay(attempt, response.Header.Get("Retry-After")))
			continue
		}
		if outcome == identityrule.Uncertain {
			return nil, &SyncError{Ambiguous: true, Status: status, Msg: fmt.Sprintf(
				"Upstream mutation outcome is uncertain after HTTP %d (reference %s)", status, reference)}
		}
		return nil, &SyncError{Status: status, Msg: fmt.Sprintf("Upstream request failed with HTTP %d (reference %s)", status, reference)}
	}
}

func transportReason(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "ConnectionRefusedError"
	case errors.Is(err, syscall.ECONNRESET):
		return "ConnectionResetError"
	case errors.Is(err, syscall.ECONNABORTED):
		return "ConnectionAbortedError"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "EOF"
	}
	var t interface{ Timeout() bool }
	if errors.As(err, &t) && t.Timeout() {
		return "TimeoutError"
	}
	return "OSError"
}

func readBounded(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("upstream response exceeds the size limit")
	}
	return data, nil
}
