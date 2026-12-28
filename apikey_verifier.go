package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/warnlimit"
)

// apiKeyVerifier authenticates a request by its Authorization: Bearer key.
// [New] builds it over the Authenticator's own configuration.
type apiKeyVerifier struct {
	store AuthenticatorStore
	cfg   *Config
	// now is the verifier's only clock.
	now  func() time.Time
	warn warnlimit.Limiter
}

// Verify grants the key in r's one Authorization: Bearer header. Another
// scheme, a value outside token68, or no single Authorization header, is
// not its credential. A key it
// cannot use is [ErrInvalidCredential] with [MethodAPIKey]; a value
// [GenerateAPIKey] cannot return is refused so with no store read. A store
// error is [ErrAuthBackend]. It writes nothing. Keys are never read from a
// URL query parameter, which leaks into access logs, browser history and
// the Referer header (CWE-598).
func (v *apiKeyVerifier) Verify(ctx context.Context, r *http.Request) (Principal, bool, error) {
	key, ok := bearerToken(r)
	if !ok {
		return Principal{}, false, nil
	}
	if !parseAPIKey(key) {
		v.cfg.log().Debug("access: Bearer value is not an API key")
		return Principal{}, false, failreason.Wrap(&InvalidCredentialError{Err: ErrInvalidAPIKey, Method: MethodAPIKey}, failreason.KeyUnknown)
	}
	hash := APIKeyHash(key)
	k, user, previous, err := v.resolve(ctx, hash, v.now())
	if err != nil {
		return Principal{}, false, err
	}
	return keyPrincipal(k, user, hash, previous), true, nil
}

// RecordUse records p's key use once the route's admission admits p, before
// its handler runs: a key the admission refuses changes nothing, and a
// handler's later refusal keeps the record. It writes LastUsedAt once
// the stored one is [Config].ActivityThrottle old and ctx is not [Passive],
// and a first use, which ends a rotation's overlap and, once written, the
// holds of its previous secret before it returns, always. A failed first
// write while the previous secret still verifies is [ErrAuthBackend], which
// the caller answers; any other failure is logged. It writes nothing for a
// previous secret's principal or a principal not from the API-key verifier.
func (a *Authenticator) RecordUse(ctx context.Context, p Principal) error {
	if !p.IsAPIKey() || p.viaPrevious {
		return nil
	}
	v := a.keys
	now := v.now()
	if !p.keyUsedAt.IsZero() && (IsPassive(ctx) || now.Sub(p.keyUsedAt) < v.cfg.ActivityThrottle) {
		return nil
	}
	err := v.store.TouchAPIKey(ctx, p.KeyID, p.credential, now)
	endsOverlap := p.keyUsedAt.IsZero() && now.Before(p.keyOverlapUntil)
	switch {
	case err == nil:
		if endsOverlap {
			a.holds.EndKey(p.KeyID, true, holdEnded(keyRefusal(p.KeyID, ErrInvalidAPIKey, failreason.KeyRetired)))
		}
		return nil
	case endsOverlap:
		return fmt.Errorf("%w: %w", ErrAuthBackend, err)
	default:
		v.warn.Log(v.cfg.log(), "access: API key touch failed", "key_id", p.KeyID, "err_class", errclass.Of(err))
		return nil
	}
}

// recheck re-reads p's key and user and returns its principal anew by the
// presented hash, writing nothing.
func (v *apiKeyVerifier) recheck(ctx context.Context, p *Principal) (Principal, error) {
	k, user, previous, err := v.resolve(ctx, p.credential, v.now())
	if err != nil {
		return Principal{}, err
	}
	return keyPrincipal(k, user, p.credential, previous), nil
}

// resolve reads the key stored under hash and its user, and refuses either
// at now; previous reports that hash is the key's previous secret. A refusal
// names the key by its KeyID only once the store found it, and carries its
// audit reason.
func (v *apiKeyVerifier) resolve(ctx context.Context, hash Hash, now time.Time) (key *Key, user *User, previous bool, err error) {
	key, previous, err = findAPIKey(ctx, v.store, hash)
	if errors.Is(err, ErrInvalidAPIKey) {
		v.cfg.log().Debug("access: API key not found")
		return nil, nil, false, failreason.Wrap(&InvalidCredentialError{Err: ErrInvalidAPIKey, Method: MethodAPIKey}, failreason.KeyUnknown)
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrAuthBackend, err)
	}
	if keyExpired(key, now) {
		v.cfg.log().Debug("access: API key expired", "key_id", key.ID)
		return nil, nil, false, keyRefusal(key.ID, ErrInvalidAPIKey, failreason.KeyExpired)
	}
	if key.Paused {
		v.cfg.log().Debug("access: API key paused", "key_id", key.ID)
		return nil, nil, false, keyRefusal(key.ID, ErrInvalidAPIKey, failreason.KeyPaused)
	}
	if previous && !key.PreviousSecretUsable(now) {
		v.cfg.log().Debug("access: API key previous secret retired", "key_id", key.ID)
		return nil, nil, false, keyRefusal(key.ID, ErrInvalidAPIKey, failreason.KeyRetired)
	}
	user, found, err := v.store.UserByID(ctx, key.UserID)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrAuthBackend, err)
	}
	if !found || user == nil || !user.Enabled {
		v.cfg.log().Debug("access: API key resolved to missing or disabled user", "key_id", key.ID, "user_id", key.UserID)
		return nil, nil, false, keyRefusal(key.ID, ErrAccountDisabled, failreason.AccountDisabled)
	}
	return key, user, previous, nil
}

// keyRefusal is the refusal of the stored key id, cause for the client and
// reason for the audit.
func keyRefusal(id int64, cause error, reason string) error {
	return failreason.Wrap(&InvalidCredentialError{Err: cause, Method: MethodAPIKey, KeyID: id}, reason)
}

// keyPrincipal is key's principal for the presented hash. A previous
// secret lapses at PreviousUntil, so its principal's AbsoluteDeadline is the
// earlier of that and a set ExpiresAt.
func keyPrincipal(key *Key, user *User, hash Hash, previous bool) Principal {
	deadline := key.ExpiresAt
	if previous && (deadline.IsZero() || key.PreviousUntil.Before(deadline)) {
		deadline = key.PreviousUntil
	}
	var overlap time.Time
	if !key.PreviousHash.IsZero() {
		overlap = key.PreviousUntil
	}
	return Principal{
		keyUsedAt:        key.LastUsedAt,
		keyOverlapUntil:  overlap,
		viaPrevious:      previous,
		User:             user,
		Method:           MethodAPIKey,
		KeyID:            key.ID,
		KeyLabel:         key.Label,
		Rights:           key.Rights,
		AbsoluteDeadline: deadline,
		credential:       hash,
		source:           sourceAPIKey,
	}
}

// findAPIKey returns the key stored under hash, and whether hash is its
// non-zero PreviousHash rather than its KeyHash. It is [ErrInvalidAPIKey]
// when the store finds none, answers found with a nil key, or holds a key
// with neither hash. A store error is returned as is.
func findAPIKey(ctx context.Context, store APIKeyReader, hash Hash) (key *Key, previous bool, err error) {
	key, found, err := store.APIKeyByHash(ctx, hash)
	if err != nil {
		return nil, false, err
	}
	if !found || key == nil {
		return nil, false, ErrInvalidAPIKey
	}
	// A store doing a loose or prefix lookup cannot match another key.
	switch {
	case hash.Equal(key.KeyHash):
		return key, false, nil
	case !key.PreviousHash.IsZero() && hash.Equal(key.PreviousHash):
		return key, true, nil
	default:
		return nil, false, ErrInvalidAPIKey
	}
}

// keyExpired reports a key whose ExpiresAt is set and not after now.
func keyExpired(key *Key, now time.Time) bool {
	return !key.ExpiresAt.IsZero() && !now.Before(key.ExpiresAt)
}

// bearerToken returns the credential of r's one Authorization header when
// its scheme is Bearer, compared case-insensitively (RFC 9110 §11.1), and
// its value a token68 (RFC 6750 §2.1).
func bearerToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	token = strings.TrimLeft(token, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !token68(token) {
		return "", false
	}
	return token, true
}

// token68 reports whether v is RFC 9110 sec. 11.2's token68, the value RFC
// 6750 sec. 2.1 gives a Bearer credential: 1*( ALPHA / DIGIT / "-" / "." /
// "_" / "~" / "+" / "/" ) *"=". Any other value is no credential.
func token68(v string) bool {
	body := strings.TrimRight(v, "=")
	if body == "" {
		return false
	}
	for _, c := range []byte(body) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}
