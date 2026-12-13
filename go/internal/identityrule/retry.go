package identityrule

import "time"

// MaxReadAttempts bounds how often one read is sent.
const MaxReadAttempts = 3

const (
	minDelay      = 250 * time.Millisecond
	maxDelay      = 2 * time.Second
	maxRetryAfter = 5 * time.Second
)

// Backoff is the wait before the attempt that follows attempt. It stays within
// its bounds for every attempt number, so a long wait never becomes a busy loop.
//
// @ ensures minDelay <= res && res <= maxDelay
// @ ensures attempt >= 4 ==> res == maxDelay
// @ decreases
func Backoff(attempt int) (res time.Duration) {
	if attempt <= 1 {
		return minDelay
	}
	if attempt == 2 {
		return 2 * minDelay
	}
	if attempt == 3 {
		return 4 * minDelay
	}
	return maxDelay
}

// RetryAfter bounds a wait in seconds that the server asked for.
//
// @ ensures minDelay <= res && res <= maxRetryAfter
// @ ensures 1 <= seconds && seconds <= 5 ==> res == time.Duration(seconds) * time.Second
// @ decreases
func RetryAfter(seconds int) (res time.Duration) {
	if seconds <= 0 {
		return minDelay
	}
	if seconds >= 5 {
		return maxRetryAfter
	}
	return time.Duration(seconds) * time.Second
}

// Outcome is what a response proves about a request.
type Outcome int

// Outcomes. Uncertain means that a change may have been applied.
const (
	Uncertain Outcome = iota
	Accepted
	Refused
)

// Classify reports what an HTTP status proves. A change counts as refused only
// when the server rejected the request itself.
//
// @ ensures (res == Accepted) == (200 <= status && status <= 299)
// @ ensures !readOnly && res == Refused ==> 400 <= status && status <= 499 && status != 408
// @ ensures readOnly ==> res != Uncertain
// @ decreases
func Classify(status int, readOnly bool) (res Outcome) {
	if status >= 200 && status <= 299 {
		return Accepted
	}
	if readOnly || (status >= 400 && status <= 499 && status != 408) {
		return Refused
	}
	return Uncertain
}

// Transient reports a status that a repeated read can clear.
//
// @ ensures res ==> status < 200 || status > 299
// @ decreases
func Transient(status int) (res bool) {
	return status == 408 || status == 425 || status == 429 || (status >= 500 && status <= 599)
}

// MayResend reports whether a request may be sent again. A change never is.
//
// @ ensures res == (readOnly && attempt < MaxReadAttempts)
// @ decreases
func MayResend(readOnly bool, attempt int) (res bool) { return readOnly && attempt < MaxReadAttempts }
