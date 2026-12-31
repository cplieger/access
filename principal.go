package access

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/cplieger/access/internal/failreason"
)

// Principal is the outcome of authenticating one request.
type Principal struct {
	// AuthTime and StepUpTime are the session's Session.AuthTime and
	// Session.StepUpTime; session principals only.
	AuthTime   time.Time
	StepUpTime time.Time
	// IdleDeadline and AbsoluteDeadline are when this principal lapses if
	// nothing else happens. A session's are its [SessionDeadlines]; a key's
	// AbsoluteDeadline is its non-zero ExpiresAt, or for a previous secret
	// the earlier of that and PreviousUntil, and its IdleDeadline zero; both
	// are zero for a key with no expiry and for every other principal.
	// [Authenticator.Hold] ends a held request at AbsoluteDeadline without a
	// store read.
	IdleDeadline     time.Time
	AbsoluteDeadline time.Time
	// keyUsedAt, keyOverlapUntil and viaPrevious are what RecordUse needs of
	// a built-in key principal's key as it was read: its LastUsedAt, its
	// PreviousUntil while it holds a previous secret, and whether that
	// previous secret is the one presented.
	keyUsedAt       time.Time
	keyOverlapUntil time.Time
	// IP is the client address of the request Authenticate verified,
	// Recheck's input's for a rechecked principal; zero for a principal
	// built elsewhere.
	IP   netip.Addr
	User *User
	// credential is the looked-up session or key hash, for Recheck and
	// rotation.
	credential Hash
	Method     Method
	// SessionID names the session; session principals only.
	SessionID string
	// KeyLabel is the authenticating key's Label; built-in API-key
	// principals only, and empty for a key stored with no label.
	KeyLabel string
	// Rights are the key's own rights ([Principal.May] asks its user too); nil
	// for every other principal.
	Rights []string
	// KeyID is the authenticating key; MethodAPIKey only.
	KeyID int64
	// source is set only by the built-in session and API-key verifiers and
	// the bypass, so a custom verifier that fills SessionID and AuthTime, or
	// Method and KeyID, cannot pass IsSession, RequireRecentAuth or IsAPIKey.
	source principalSource
	// Secure is the [ClientAddr.Secure] of the request Authenticate verified,
	// or Recheck's input's; false for a principal built elsewhere.
	Secure bool
	// TrustedDevice is Session.TrustedDevice; session principals only.
	TrustedDevice bool
	viaPrevious   bool
	// renewal is the hash of what a change added to the cookie p's request
	// came with, and cookieOver, on a principal Recheck answers, whether that
	// cookie works no more; session principals only.
	renewal    Hash
	cookieOver bool
	// since is the hold registry's Now before Authenticate read anything,
	// which Recheck keeps: the app may have read its own rule in between. It
	// is 0 for a principal built elsewhere.
	since uint64
}

// principalSource is which verifier produced a Principal. Its zero value is
// a custom verifier, so a Principal built outside this package carries no
// built-in provenance.
type principalSource uint8

const (
	sourceExternal principalSource = iota
	sourceSession
	sourceAPIKey
	sourceBypass
)

// SessionTokenHash returns the stored hash of the session that produced p,
// or the zero Hash for any other principal.
func (p Principal) SessionTokenHash() Hash {
	if p.source != sourceSession {
		return Hash{}
	}
	return p.credential
}

// KeyHash returns the hash of the key secret that produced p, the previous
// secret's for a principal verified during a rotation's overlap, or the zero
// Hash for any other principal.
func (p Principal) KeyHash() Hash {
	if p.source != sourceAPIKey {
		return Hash{}
	}
	return p.credential
}

// PreviousSecret reports that p was authenticated by a key's old secret, in the
// overlap after its rotation. An app that lets a key make credentials of its own
// refuses to issue or renew one then, since whoever kept the old secret would
// outlive it. A held request keeps the answer of its first check, so there ask
// [Authenticator.Recheck] first. It is false for a custom verifier's principal,
// whatever that verifier saw.
func (p Principal) PreviousSecret() bool {
	return p.source == sourceAPIKey && p.viaPrevious
}

// IsSession reports a principal the built-in session verifier produced.
// Keys, custom verifiers and the bypass never pass it.
func (p Principal) IsSession() bool {
	return p.source == sourceSession
}

// IsAPIKey reports a principal the built-in API-key verifier produced. A
// custom verifier's principal never passes it, whatever its Method and
// KeyID.
func (p Principal) IsAPIKey() bool {
	return p.source == sourceAPIKey
}

// LogValue emits the method, the user's ID, the session ID, the key ID and
// the rights; never the credential hash.
func (p Principal) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("method", string(p.Method))}
	if p.User != nil {
		attrs = append(attrs, slog.Int64("user_id", p.User.ID))
	}
	return slog.GroupValue(append(attrs,
		slog.String("session_id", p.SessionID),
		slog.Int64("api_key_id", p.KeyID),
		slog.Any("rights", p.Rights),
	)...)
}

// RequireRecentAuth returns nil only for a secure principal for which
// IsSession is true and whose AuthTime or StepUpTime is within maxAge of now
// and not after it. A plain principal (Secure false) gets [ErrHTTPSRequired],
// so plain HTTP never satisfies a recent sign-in; every other principal, a
// custom verifier's included, gets [ErrRecentAuthRequired]. A time after now
// is refused on purpose: this gate guards a sensitive operation and fails
// closed where it cannot place the proof of a sign-in.
func RequireRecentAuth(p Principal, maxAge time.Duration, now time.Time) error {
	switch {
	case !p.Secure:
		return ErrHTTPSRequired
	case p.IsSession() && (within(p.AuthTime, maxAge, now) || within(p.StepUpTime, maxAge, now)):
		return nil
	default:
		return ErrRecentAuthRequired
	}
}

// RequireRecentFullAuth is [RequireRecentAuth] reading AuthTime alone, so a
// step-up by an authenticator-app code, one factor without the password,
// does not satisfy it. Its refusal of a secure principal is
// [ErrRecentAuthRequired] with the reason full_sign_in, which [ErrorFor]
// answers, so a client asks for a full sign-in and not a code.
func RequireRecentFullAuth(p Principal, maxAge time.Duration, now time.Time) error {
	switch {
	case !p.Secure:
		return ErrHTTPSRequired
	case p.IsSession() && within(p.AuthTime, maxAge, now):
		return nil
	default:
		return failreason.Wrap(ErrRecentAuthRequired, failreason.FullSignIn)
	}
}

// within reports at in [now-maxAge, now].
func within(at time.Time, maxAge time.Duration, now time.Time) bool {
	return !at.Before(now.Add(-maxAge)) && !at.After(now)
}

type passiveKey struct{}

// Passive marks a request whose verification must not count as activity:
// presence receipts, polling, stream reconnects. The credential is still
// fully verified; only the session's activity write and
// [Authenticator.RecordUse]'s key touch are skipped. A key's first use,
// LastUsedAt zero, is still recorded, because it ends a rotation's overlap.
func Passive(ctx context.Context) context.Context {
	return context.WithValue(ctx, passiveKey{}, true)
}

// IsPassive reports whether ctx carries [Passive].
func IsPassive(ctx context.Context) bool {
	v, _ := ctx.Value(passiveKey{}).(bool)
	return v
}
