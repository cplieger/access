package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/cplieger/access/internal/sessioncookie"
	"github.com/cplieger/go/core/masked"
)

// Sentinel errors for session operations.
var (
	ErrSessionExpired  = errors.New("session expired")
	ErrSessionNotFound = errors.New("session not found")
)

// generateRandomHex returns n cryptographically random bytes, hex-encoded.
//
// It cannot fail, and so returns no error: since Go 1.24 [crypto/rand.Read] is
// documented never to return an error — it fills its argument entirely and
// crashes the program irrecoverably rather than reporting a failure a caller
// could mishandle. An always-nil error here would propagate to every token
// constructor below and invite the one fallback that must never exist in an
// auth library: degrading to a weaker source when "randomness failed".
func generateRandomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never returns an error (Go 1.24+); it crashes instead
	return hex.EncodeToString(b)
}

// GenerateSessionToken generates a cryptographically random session token
// (256 bits / 32 bytes). It returns the hex-encoded plaintext token, to
// Reveal only into the cookie, and its [SessionHash], to store. It cannot
// fail; see [generateRandomHex].
func GenerateSessionToken() (plaintext masked.Secret, hash Hash) {
	tok := generateRandomHex(32)
	return masked.NewSecret(tok), SessionHash(tok)
}

// SessionTimeouts is how long a session lasts since its last use. A session in
// use has no fixed end, unless it holds an AbsoluteCap. Both fields are
// required: a zero field, a partial literal included, expires its sessions
// instantly, and a zero pair passed to a store's CleanupExpiredSessions would
// delete every session, which account never passes and a store may refuse. It
// fails closed (lockout, never a bypass).
type SessionTimeouts struct {
	// Idle is the limit of a session on a device nobody called trusted.
	Idle time.Duration
	// TrustedIdle is the limit of a session with TrustedDevice.
	TrustedIdle time.Duration
}

// Of is s's limit in t, before its IdleCap. s must not be nil.
func (t SessionTimeouts) Of(s *Session) time.Duration {
	if s.TrustedDevice {
		return t.TrustedIdle
	}
	return t.Idle
}

// SessionDeadlines returns the instants after which s is expired: its last
// activity plus its limit in t, lowered to a positive IdleCap, and its
// creation plus a positive AbsoluteCap, the zero time without one. s must not
// be nil.
func SessionDeadlines(s *Session, t SessionTimeouts) (idle, absolute time.Time) {
	limit := t.Of(s)
	if s.IdleCap > 0 {
		limit = min(limit, s.IdleCap)
	}
	if s.AbsoluteCap > 0 {
		absolute = s.CreatedAt.Add(s.AbsoluteCap)
	}
	return s.LastActivity.Add(limit), absolute
}

// ValidateSession returns [ErrSessionExpired] when now is after either of the
// session's [SessionDeadlines], and [ErrSessionNotFound] for a nil session.
func ValidateSession(sess *Session, timeouts SessionTimeouts, now time.Time) error {
	if sess == nil {
		return ErrSessionNotFound
	}
	idle, absolute := SessionDeadlines(sess, timeouts)
	if now.After(idle) || !absolute.IsZero() && now.After(absolute) {
		return ErrSessionExpired
	}
	return nil
}

// HexSHA256 returns the hex-encoded SHA-256 hash of s.
func HexSHA256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SessionHash returns the hash the session of a cookie's value is stored
// under: the hex-encoded SHA-256 of the token its sign-in gave. Every cookie
// the session had since gives the same one (account.Service.RenewSession).
func SessionHash(cookie string) Hash {
	token, _ := sessioncookie.Split(cookie)
	return NewHash(HexSHA256(token))
}
