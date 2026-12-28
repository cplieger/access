package access

import (
	"testing"
	"time"
)

// TestOneSessionPolicy pins that a stored session lives under the policy's
// limits since its last use and its own caps alone, and is granted over HTTPS: a record
// written with no transport, as an earlier release stored a session signed
// in over plain HTTP, is no exception (NIST SP 800-63B-4 sec. 2.2.3, the
// idle and overall reauthentication timeouts; OWASP Session Management
// Cheat Sheet, "Session Expiration").
func TestOneSessionPolicy(t *testing.T) {
	t.Parallel()
	created := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	active := created.Add(3 * time.Hour)
	day := SessionTimeouts{Idle: time.Hour, TrustedIdle: 24 * time.Hour}
	t.Run("deadlines_are_the_policy", func(t *testing.T) {
		t.Parallel()
		for trusted, limit := range map[bool]time.Duration{false: time.Hour, true: 24 * time.Hour} {
			idle, absolute := SessionDeadlines(&Session{CreatedAt: created, LastActivity: active, TrustedDevice: trusted}, day)
			if !idle.Equal(active.Add(limit)) || !absolute.IsZero() {
				t.Errorf("trusted %t: SessionDeadlines = (%v, %v), want (%v, none)", trusted, idle, absolute, active.Add(limit))
			}
		}
	})
	t.Run("idle_31m_under_a_week", func(t *testing.T) {
		t.Parallel()
		week := SessionTimeouts{Idle: 7 * 24 * time.Hour, TrustedIdle: 30 * 24 * time.Hour}
		if err := ValidateSession(&Session{CreatedAt: created, LastActivity: created}, week, created.Add(31*time.Minute)); err != nil {
			t.Errorf("ValidateSession(idle 31m under a week's policy) = %v, want nil", err)
		}
	})
	t.Run("granted_over_https", func(t *testing.T) {
		t.Parallel()
		s := &Session{ID: "s", CreatedAt: sessionT0.Add(-13 * time.Hour), LastActivity: sessionT0.Add(-40 * time.Minute)}
		a, store, _, token := clockedSession(t, s, Config{IdleTimeout: 24 * time.Hour, TrustedIdleTimeout: 30 * 24 * time.Hour})
		r := sessionRequest(t.Context(), token)
		p, err := a.Authenticate(r)
		if err != nil || p.SessionID != "s" || !p.Secure {
			t.Fatalf("Authenticate = (%q, secure %t, %v), want the secure session", p.SessionID, p.Secure, err)
		}
		if !p.AbsoluteDeadline.IsZero() {
			t.Errorf("AbsoluteDeadline = %v, want none", p.AbsoluteDeadline)
		}
		if n := store.activities.Load(); n != 1 {
			t.Errorf("activity writes = %d, want 1", n)
		}
		if _, found, err := store.SessionByHash(t.Context(), SessionHash(token)); err != nil || !found {
			t.Errorf("SessionByHash after the grant = (%t, %v), want the session kept", found, err)
		}
	})
}
