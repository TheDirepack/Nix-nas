// +gobra

package unlockapi

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	FailureBackoffBase = 5 * time.Second
	FailureBackoffMax  = 300 * time.Second
	// maxFailures is the count from which the backoff stays at its maximum.
	maxFailures = 7
)

// Throttle is single-flight activation with exponential delay after refused
// passwords. KDBX key derivation already slows each guess; this bounds how
// fast an authenticated session can drive guesses through root.
type Throttle struct {
	mu       sync.Mutex
	running  bool
	failures int
	until    time.Time
	// The answer to a failed attempt can get lost.
	lastFailure string
}

/*@
pred ThrottleInv(t *Throttle) {
	acc(&t.failures) && acc(&t.until) && acc(&t.lastFailure) && acc(&t.running, 1/2) &&
	(!t.running ==> acc(&t.running, 1/2)) && 0 <= t.failures && t.failures <= maxFailures
}

pred (t *Throttle) Ready() {
	acc(t.mu.LockP(), _) && t.mu.LockInv() == ThrottleInv{t}
}

pred (s *Slot) Token() {
	acc(s) && !s.done && s.t != nil && acc(s.t.Ready(), _) && acc(&s.t.running, 1/2) && s.t.running
}
@*/

// NewThrottle starts without any recorded failure.
// @ ensures res != nil && res.Ready()
func NewThrottle() (res *Throttle) {
	res = &Throttle{}
	// @ fold ThrottleInv{res}()
	// @ res.mu.SetInv(ThrottleInv{res})
	// @ fold res.Ready()
	return res
}

// remaining is the wait until a deadline in whole seconds. No backoff exceeds
// FailureBackoffMax, so a clock that stepped back cannot extend the wait.
//
// @ ensures wait <= 0 ==> res == 0
// @ ensures wait > 0 ==> 1 <= res
// @ ensures 0 <= res && res <= 300
// @ decreases
func remaining(wait time.Duration) (res int) {
	if wait <= 0 {
		return 0
	}
	if wait > FailureBackoffMax {
		wait = FailureBackoffMax
	}
	return ceilSeconds(wait)
}

// @ requires 0 < d && d <= FailureBackoffMax
// @ ensures 1 <= res && res <= 300
// @ decreases
func ceilSeconds(d time.Duration) (res int) {
	return int((d + time.Second - 1) / time.Second)
}

// RetryAfter is the remaining backoff in whole seconds.
// @ requires acc(t.Ready(), _)
// @ ensures 0 <= res && res <= 300
func (t *Throttle) RetryAfter(now time.Time) (res int) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	res = remaining(t.until.Sub(now))
	// @ fold ThrottleInv{t}()
	return res
}

// Busy reports a running attempt.
// @ requires acc(t.Ready(), _)
func (t *Throttle) Busy() (res bool) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	res = t.running
	// @ fold ThrottleInv{t}()
	return res
}

// SetLastFailure keeps the reason of a failed attempt for the page, which can
// lose the answer: an unlock restarts the sign-in service.
// @ requires acc(t.Ready(), _)
func (t *Throttle) SetLastFailure(reason string) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	t.lastFailure = reason
	// @ fold ThrottleInv{t}()
}

// LastFailure is the reason of the last failed attempt.
// @ requires acc(t.Ready(), _)
func (t *Throttle) LastFailure() (res string) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	res = t.lastFailure
	// @ fold ThrottleInv{t}()
	return res
}

// Slot is held for the duration of one attempt.
type Slot struct {
	t    *Throttle
	done bool
}

// Acquire claims the single flight slot.
// @ requires acc(t.Ready(), _)
// @ ensures aerr == nil ==> res != nil && res.Token()
// @ ensures aerr != nil ==> res == nil && acc(aerr) && (aerr.status == http.StatusConflict || aerr.status == http.StatusTooManyRequests)
// @ ensures wasRunning ==> aerr != nil && aerr.status == http.StatusConflict
// @ ensures !wasRunning && gWait > 0 ==> aerr != nil && aerr.status == http.StatusTooManyRequests && 1 <= aerr.retryAfter && aerr.retryAfter <= 300
// @ ensures aerr == nil ==> !wasRunning && gWait <= 0
func (t *Throttle) Acquire(now time.Time) (res *Slot, aerr *apiError /*@, ghost wasRunning bool, ghost gWait time.Duration @*/) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	if t.running {
		// @ fold ThrottleInv{t}()
		return nil, reject(http.StatusConflict, "An unlock attempt is already running.") /*@, true, 0 @*/
	}
	wait := t.until.Sub(now)
	if wait > 0 {
		s := remaining(wait)
		// @ fold ThrottleInv{t}()
		return nil, &apiError{status: http.StatusTooManyRequests, retryAfter: s,
			msg: fmt.Sprintf("Too many failed unlock attempts; retry in %d seconds.", s)} /*@, false, wait @*/
	}
	t.running = true
	res = &Slot{t: t}
	// @ fold ThrottleInv{t}()
	// @ fold acc(t.Ready(), _)
	// @ fold res.Token()
	return res, nil /*@, false, wait @*/
}

// Release ends the attempt and updates the backoff.
// @ requires s.Token()
func (s *Slot) Release(succeeded bool, now time.Time) {
	s.finish(true, succeeded, now)
}

// @ requires s.Token()
func (s *Slot) abandon() {
	s.finish(false, false, time.Time{})
}

// @ requires s.Token()
func (s *Slot) finish(attempted, succeeded bool, now time.Time) {
	// @ unfold s.Token()
	t := s.t
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	if s.done {
		// @ fold ThrottleInv{t}()
		return
	}
	s.done = true
	t.running = false
	if !attempted {
		// @ fold ThrottleInv{t}()
		return
	}
	if succeeded {
		t.failures = 0
		t.until = time.Time{}
		// @ fold ThrottleInv{t}()
		return
	}
	if t.failures < maxFailures {
		t.failures++
	}
	t.until = now.Add(backoff(t.failures))
	// @ fold ThrottleInv{t}()
}

// @ ghost
// @ requires n >= 0
// @ pure
// @ decreases n
// @ func pow2(n int) int { return n == 0 ? 1 : 2 * pow2(n-1) }

// @ requires failures >= 1
// @ ensures FailureBackoffBase <= res && res <= FailureBackoffMax
// @ ensures failures <= 6 ==> res == FailureBackoffBase * time.Duration(pow2(failures-1))
// @ ensures failures >= 7 ==> res == FailureBackoffMax
// @ decreases
func backoff(failures int) (res time.Duration) {
	// @ assert 0 < FailureBackoffBase && 32*FailureBackoffBase <= FailureBackoffMax && FailureBackoffMax <= 4611686018427387904
	switch failures {
	case 1:
		// @ assert pow2(0) == 1
		return FailureBackoffBase
	case 2:
		// @ assert pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 2 * FailureBackoffBase
	case 3:
		// @ assert pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 4 * FailureBackoffBase
	case 4:
		// @ assert pow2(3) == 2 * pow2(2) && pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 8 * FailureBackoffBase
	case 5:
		// @ assert pow2(4) == 2 * pow2(3) && pow2(3) == 2 * pow2(2) && pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 16 * FailureBackoffBase
	case 6:
		// @ assert pow2(5) == 2 * pow2(4) && pow2(4) == 2 * pow2(3) && pow2(3) == 2 * pow2(2) && pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 32 * FailureBackoffBase
	}
	return FailureBackoffMax
}
