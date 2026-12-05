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
)

const (
	requestTimeout   = 30 * time.Second
	maxResponseBytes = 16 << 20
	maxReadAttempts  = 3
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

// quoteAll percent-encodes everything but the RFC 3986 unreserved set.
func quoteAll(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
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
				lowered := strings.ToLower(key)
				if strings.Contains(lowered, "token") || strings.Contains(lowered, "password") ||
					strings.Contains(lowered, "secret") || strings.Contains(lowered, "key") {
					out[key] = "[redacted]"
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

func retryDelay(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if seconds, err := strconv.ParseFloat(strings.TrimSpace(retryAfter), 64); err == nil && seconds == seconds {
			return time.Duration(min(max(seconds, 0.25), 5.0) * float64(time.Second))
		}
	}
	base := min(0.25*float64(uint(1)<<uint(max(attempt-1, 0))), 2.0)
	// #nosec G404 -- retry jitter does not protect any security decision.
	jitter := rand.Float64() * min(base*0.25, 0.25)
	return time.Duration((base + jitter) * float64(time.Second))
}

// httpDoer sends JSON requests with explicit timeouts and bounded reads.
type httpDoer struct{ client *http.Client }

func newHTTPDoer() *httpDoer {
	return &httpDoer{client: &http.Client{
		Timeout: requestTimeout,
		// A redirect would forward credentials to an unvetted location.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// dialFailure reports an error raised before any request byte was sent
// (refused, unreachable, or unresolvable), as opposed to a timeout.
func dialFailure(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return !dns.IsTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		var timeout interface{ Timeout() bool }
		return !(errors.As(err, &timeout) && timeout.Timeout())
	}
	return false
}

// JSON performs one request. Reads retry up to three times on transient
// failures; mutations are never retried and report AmbiguousMutation when the
// provider state is unknown.
func (d *httpDoer) JSON(rawURL, method string, body any, headers map[string]string) (json.RawMessage, error) {
	var data []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, syncErrFrom(err, "Unable to encode the upstream request")
		}
		data = encoded
	}
	method = strings.ToUpper(method)
	readOnly := method == "GET" || method == "HEAD"
	attempts := 1
	if readOnly {
		attempts = maxReadAttempts
	}
	// #nosec G404 -- the diagnostic correlation ID is neither a secret nor an authorization token.
	reference := fmt.Sprintf("%012x", rand.Uint64()&0xffffffffffff)
	label := endpointLabel(rawURL)

	var payload []byte
	for attempt := 1; ; attempt++ {
		request, err := http.NewRequestWithContext(context.Background(), method, rawURL, bytes.NewReader(data))
		if err != nil {
			return nil, syncErrFrom(err, "Invalid upstream request (reference %s)", reference)
		}
		request.Header.Set("Accept", "application/json")
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := d.client.Do(request)
		var readErr error
		if err == nil {
			payload, readErr = readBounded(response.Body)
			_ = response.Body.Close()
		}
		if err == nil && readErr == nil {
			status := response.StatusCode
			if status >= 200 && status < 300 {
				break
			}
			requestID := response.Header.Get("X-Request-ID")
			if requestID == "" {
				requestID = "-"
			}
			diagnostic(fmt.Sprintf("nas-identity-sync: request %s HTTP %d attempt=%d/%d endpoint=%s upstream_request=%s detail=%s",
				reference, status, attempt, attempts, label, requestID, sanitizeErrorPayload(payload)))
			transient := status == 408 || status == 425 || status == 429 || status >= 500 && status <= 599
			if transient && attempt < attempts {
				sleep(retryDelay(attempt, response.Header.Get("Retry-After")))
				continue
			}
			if !readOnly && (status == 408 || status >= 500 && status <= 599) {
				return nil, &SyncError{Ambiguous: true, Status: status, Msg: fmt.Sprintf(
					"Upstream mutation outcome is uncertain after HTTP %d (reference %s)", status, reference)}
			}
			return nil, &SyncError{Status: status, Msg: fmt.Sprintf("Upstream request failed with HTTP %d (reference %s)", status, reference)}
		}
		if readErr != nil {
			err = readErr
		}
		unreachable := dialFailure(err)
		reason := "interrupted"
		if unreachable {
			reason = "unreachable"
		}
		diagnostic(fmt.Sprintf("nas-identity-sync: request %s %s attempt=%d/%d endpoint=%s reason=%s",
			reference, reason, attempt, attempts, label, transportReason(err)))
		if attempt < attempts {
			sleep(retryDelay(attempt, ""))
			continue
		}
		timeout := false
		var t interface{ Timeout() bool }
		if errors.As(err, &t) && t.Timeout() {
			timeout = true
		}
		if !readOnly && (!unreachable || timeout) {
			return nil, &SyncError{Ambiguous: true, Err: err, Msg: fmt.Sprintf(
				"Upstream mutation outcome is uncertain after a transport failure (reference %s)", reference)}
		}
		if unreachable {
			return nil, syncErrFrom(err, "Unable to reach upstream (reference %s)", reference)
		}
		return nil, syncErrFrom(err, "Upstream request failed (reference %s)", reference)
	}

	if len(payload) == 0 {
		return nil, nil
	}
	if !json.Valid(payload) {
		diagnostic(fmt.Sprintf("nas-identity-sync: request %s invalid-json endpoint=%s", reference, label))
		return nil, syncErr("Upstream returned invalid JSON (reference %s)", reference)
	}
	return json.RawMessage(payload), nil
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
