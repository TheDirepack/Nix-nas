package cockpitapi

import "testing"

func TestCapabilityExpiresWithinFractionalSecond(t *testing.T) {
	env := newTestEnv(t)
	job := repeat("a", 24)
	env.writeJob(t, job, "running")
	now := int64(1000_250_000_000)
	env.app.Now = func() int64 { return now }
	token := issue(t, env, job)
	if _, ok := lookupJob(env, token); !ok {
		t.Fatal("fresh capability rejected")
	}
	now += capabilityInactivitySeconds*1e9 - 1_000_000
	if _, ok := lookupJob(env, token); !ok {
		t.Fatal("capability expired early")
	}
	now += capabilityInactivitySeconds*1e9 + 1_000_000
	if _, ok := lookupJob(env, token); ok {
		t.Fatal("accepted capability one millisecond past expiry")
	}
}
