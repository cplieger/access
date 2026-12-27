// Package accesswiretest is the test kit of an app whose httpwire table a
// accesswire.Guard admits: a Guard over fixture accounts, the
// httpwiretest.Credential set of those accounts, and Expect, the code the
// Guard answers each credential on a row, the three
// httpwiretest.AccessMatrix takes.
package accesswiretest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/httpwire/httpwiretest"
)

// fixtureAccount is one of the accounts Guard stores, each with a session
// past its recent sign-in, one that stepped up by a code since and one
// that signed in in full within it.
type fixtureAccount struct {
	name  string
	role  access.Role
	owner bool
}

var fixtureAccounts = []fixtureAccount{
	{name: "owner", role: access.RoleAdmin, owner: true},
	{name: "admin", role: access.RoleAdmin},
	{name: "user", role: access.RoleUser},
}

// The names of the keys Guard stores, the admin's but keyUser.
const (
	keyAll     = "key, every scope"
	keyNone    = "key, no scope"
	keyExpired = "key, expired"
	keyUser    = "user's key, every scope"
)

// Guard is a accesswire.Guard with the gate's default Allow and scopes as
// Config.Scopes, over an in-memory store holding an owner, an admin and a
// user, each with the three sessions of fixtureAccount, and the admin's
// keys holding every scope, none, and every scope but expired, and the
// user's holding every scope: the accounts Credentials presents, given the
// same scopes. It fails t on
// scopes accesswire.New refuses; its account service stops at t's cleanup.
func Guard(t testing.TB, scopes ...string) *accesswire.Guard {
	t.Helper()
	ctx := t.Context()
	store := accesstest.Direct(accesstest.NewMemStore())
	logger := slog.New(slog.NewTextHandler(t.Output(), nil))
	authn, err := access.New(store, access.Config{Cookie: cookieConfig(), Logger: logger})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: access.New: %v", err)
	}
	now := time.Now()
	var admin, user int64
	for _, a := range fixtureAccounts {
		u := &access.User{Username: a.name, Role: a.role, Owner: a.owner, Enabled: true}
		if err = store.CreateUser(ctx, u); err != nil {
			t.Fatalf("accesswiretest: Guard: %v", err)
		}
		switch a.name {
		case "admin":
			admin = u.ID
		case "user":
			user = u.ID
		}
		addSession(ctx, t, store, u.ID, a.name+" session", now.Add(-time.Hour), time.Time{})
		addSession(ctx, t, store, u.ID, a.name+" session, stepped up", now.Add(-time.Hour), now)
		addSession(ctx, t, store, u.ID, a.name+" session, recent", now, time.Time{})
	}
	addKey(ctx, t, store, admin, keyAll, scopes, time.Time{})
	addKey(ctx, t, store, admin, keyNone, nil, time.Time{})
	addKey(ctx, t, store, admin, keyExpired, scopes, now.Add(-time.Hour))
	addKey(ctx, t, store, user, keyUser, scopes, time.Time{})
	g, err := accesswire.New(accesswire.Config{Accounts: service(t, store, authn, logger), Logger: logger, Scopes: scopes})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	return g
}

// Credentials are one httpwiretest.Credential per principal of a Guard
// built with the same scopes: no credential; the owner's, the admin's and
// the user's sessions, Session past their recent sign-in, SessionStepUp
// stepped up by a code since and SessionRecent signed in in full within
// it; the admin's Key holding every scope and the one holding none; the
// user's Key; and the expired key, KeyInvalid. Its Scopes are those the
// default Allow passes the credential: every scope for the owner's and the
// admin's sessions, none for the user's session and key. It fails t on
// scopes accesswire.New refuses.
func Credentials(t testing.TB, scopes ...string) []httpwiretest.Credential {
	t.Helper()
	vocab, err := policy.Scopes(scopes)
	if err != nil {
		t.Fatalf("accesswiretest: Credentials: %v", err)
	}
	out := []httpwiretest.Credential{{Name: "no credential", Kind: httpwiretest.None, Apply: present(nil)}}
	for _, a := range fixtureAccounts {
		passed := vocab
		if a.role != access.RoleAdmin {
			passed = nil
		}
		out = append(out,
			sessionCredential(a.name+" session", httpwiretest.Session, passed),
			sessionCredential(a.name+" session, stepped up", httpwiretest.SessionStepUp, passed),
			sessionCredential(a.name+" session, recent", httpwiretest.SessionRecent, passed))
	}
	return append(out,
		keyCredential(keyAll, httpwiretest.Key, vocab),
		keyCredential(keyNone, httpwiretest.Key, nil),
		keyCredential(keyUser, httpwiretest.Key, nil),
		keyCredential(keyExpired, httpwiretest.KeyInvalid, nil))
}

// Expect is the code a Guard refuses c with on row ep, "" where it admits
// c, for the Credentials of its scopes, in the order the Guard decides: a
// key's scopes against the Scope of the gate row the guard decides the row by,
// a kind the row does not take, a user's session on a row with a Scope,
// then a session's recent sign-in on a RecentAuth row and, on a PersonOnly
// row, for each of its PersonActions, which Person decides. The owner's and
// the admin's sessions pass every Scope, as the default Allow does.
func Expect(ep *httpwire.Endpoint, c httpwiretest.Credential) errcode.Code {
	a := ep.Access
	row, ok := policy.RowOf(a)
	if !ok {
		return ""
	}
	var code errcode.Code
	switch c.Kind {
	case httpwiretest.None:
		code = access.CodeAuthRequired
	case httpwiretest.KeyInvalid:
		code = access.CodeKeyInvalid
	case httpwiretest.Key:
		switch {
		case row.Gate.Scope != "" && !slices.Contains(c.Scopes, row.Gate.Scope):
			code = access.CodeScopeRequired
		case !row.Keys:
			code = access.CodePersonRequired
		}
	case httpwiretest.Session, httpwiretest.SessionStepUp, httpwiretest.SessionRecent:
		switch {
		case !row.Sessions:
			code = access.CodeKeyRequired
		case row.Scope != "" && !adminSession(c.Name):
			code = access.CodeForbidden
		case !passes(c.Kind, a.RecentAuth) || a.PersonOnly && slices.ContainsFunc(ep.PersonActions, func(action string) bool {
			return !passes(c.Kind, personRecency(action))
		}):
			code = access.CodeRecentAuthRequired
		}
	}
	return code
}

// adminSession reports whether name is a session Credentials presents of an
// account with the admin role.
func adminSession(name string) bool {
	return slices.ContainsFunc(fixtureAccounts, func(a fixtureAccount) bool {
		return a.role == access.RoleAdmin && strings.HasPrefix(name, a.name+" session")
	})
}

// passes reports whether a session credential of kind passes a recent
// sign-in of form r, the zero form asking none.
func passes(kind httpwiretest.CredentialKind, r httpwire.Recency) bool {
	switch kind {
	case httpwiretest.SessionRecent:
		return true
	case httpwiretest.SessionStepUp:
		return r != httpwire.RecentFullSignIn
	default:
		return r == 0
	}
}

// personRecency is the recent sign-in the Guard's Person asks for action.
func personRecency(action string) httpwire.Recency {
	if policy.FullSignIn(action) {
		return httpwire.RecentFullSignIn
	}
	return httpwire.RecentStepUp
}

var _ httpwiretest.Expect = Expect

// secret is the fixture secret named label, 64 hex characters, the same
// at every call, so Credentials presents what Guard stores.
func secret(label string) string {
	sum := sha256.Sum256([]byte("accesswiretest " + label))
	return hex.EncodeToString(sum[:])
}

func keySecret(name string) string { return "ak_" + secret(name) }

// cookieConfig names the kit's session cookie, one of its own so the
// Authenticator does not warn of the default name.
func cookieConfig() access.CookieConfig { return access.CookieConfig{Name: "accesswiretest_session"} }

func sessionCredential(name string, kind httpwiretest.CredentialKind, vocab []string) httpwiretest.Credential {
	c := cookieConfig()
	// A request's cookie carries only its name and value; the attributes
	// G124 asks for are a Set-Cookie's (RFC 6265 section 5.4).
	cookie := &http.Cookie{Name: c.CookieName(), Value: secret(name)} //nolint:gosec // G124: see above
	return httpwiretest.Credential{Name: name, Kind: kind, Scopes: slices.Clone(vocab), Apply: present(func(r *http.Request) { r.AddCookie(cookie) })}
}

func keyCredential(name string, kind httpwiretest.CredentialKind, scopes []string) httpwiretest.Credential {
	bearer := "Bearer " + keySecret(name)
	return httpwiretest.Credential{Name: name, Kind: kind, Scopes: slices.Clone(scopes), Apply: present(func(r *http.Request) { r.Header.Set("Authorization", bearer) })}
}

// present is an Apply that adds a credential to a copy of its request.
func present(add func(*http.Request)) func(*http.Request) *http.Request {
	return func(r *http.Request) *http.Request {
		c := r.Clone(r.Context())
		if add != nil {
			add(c)
		}
		return c
	}
}

// addSession stores user's session signed in at authTime, stepped up by a
// code at stepUp (zero for never) and last active a minute ago, so neither
// of its timeouts has run.
func addSession(ctx context.Context, t testing.TB, store accesstest.DirectStore, user int64, name string, authTime, stepUp time.Time) {
	t.Helper()
	s := &access.Session{
		ID: secret("session id " + name)[:32], UserID: user, TokenHash: access.SessionHash(secret(name)),
		AuthMethod: access.MethodPassword, CreatedAt: authTime, LastActivity: time.Now().Add(-time.Minute), AuthTime: authTime, StepUpTime: stepUp,
	}
	if err := store.CreateSession(ctx, s); err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
}

// addKey stores user's key holding scopes, expiring at expires (zero for
// never).
func addKey(ctx context.Context, t testing.TB, store accesstest.DirectStore, user int64, name string, scopes []string, expires time.Time) {
	t.Helper()
	plain := keySecret(name)
	k := &access.Key{
		UserID: user, Label: name, Scopes: slices.Clone(scopes), KeyHash: access.APIKeyHash(plain),
		KeyPrefix: plain[:8], KeySuffix: plain[len(plain)-4:], CreatedAt: time.Now().Add(-2 * time.Hour), ExpiresAt: expires,
	}
	if err := store.CreateAPIKey(ctx, k); err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
}

func service(t testing.TB, store accesstest.DirectStore, authn *access.Authenticator, logger *slog.Logger) *account.Service {
	t.Helper()
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	lcfg := ratelimit.DefaultConfig()
	lcfg.Devices = access.NewEphemeralSealer()
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	failureKey := sha256.Sum256([]byte("accesswiretest failure key"))
	svc, err := account.New(t.Context(), account.Config{
		Store: store, Policy: account.RolePolicy{}, Authenticator: authn, Hasher: hasher, Limiter: limiter,
		Rules: func() account.Rules { return account.Rules{} }, Logger: logger, FailureKey: failureKey[:],
	})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	return svc
}
