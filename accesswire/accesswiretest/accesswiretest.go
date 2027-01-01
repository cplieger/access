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
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/httpwire/httpwiretest"
)

// fixtureAccount is one of the accounts Guard stores, each with a session
// past its recent sign-in, one that stepped up by a code since and one
// that signed in in full within it.
type fixtureAccount struct {
	name  string
	every bool // it has every right of the app: ticked, or as the owner
	owner bool
}

var fixtureAccounts = []fixtureAccount{
	{name: "owner", every: true, owner: true},
	{name: "admin", every: true},
	{name: "user"},
}

// The names of the keys Guard stores, the admin's but keyUser.
const (
	keyAll     = "key, every right"
	keyNone    = "key, no right"
	keyExpired = "key, expired"
	keyUser    = "user's key, every right"
)

// Guard is a accesswire.Guard over an account service with rights as its
// account.Config.Rights and an in-memory store. The store holds an owner, an
// admin with every one of them and a user with none, each with the three
// sessions of fixtureAccount, the admin's keys with every right, with none and
// with every right but expired, and the user's key with every right, none of
// which its user has: the accounts Credentials presents, given the same
// rights. It fails t on rights account.New refuses; the account service stops
// at t's cleanup.
func Guard(t testing.TB, rights []account.Right) *accesswire.Guard {
	t.Helper()
	ctx := t.Context()
	store := accesstest.Direct(accesstest.NewMemStore())
	logger := slog.New(slog.NewTextHandler(t.Output(), nil))
	authn, err := access.New(store, access.Config{Cookie: cookieConfig(), Logger: logger})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: access.New: %v", err)
	}
	now, every := time.Now(), names(rights)
	var admin, user int64
	for _, a := range fixtureAccounts {
		u := &access.User{Username: a.name + "@home", Owner: a.owner, Enabled: true}
		if a.every && !a.owner {
			u.Rights = counting(every, false)
		}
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
	addKey(ctx, t, store, admin, keyAll, every, time.Time{})
	addKey(ctx, t, store, admin, keyNone, nil, time.Time{})
	addKey(ctx, t, store, admin, keyExpired, every, now.Add(-time.Hour))
	addKey(ctx, t, store, user, keyUser, every, time.Time{})
	g, err := accesswire.New(accesswire.Config{Accounts: service(t, store, authn, logger, rights), Logger: logger})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	return g
}

// names is the names of rights, sorted.
func names(rights []account.Right) []string {
	out := make([]string, len(rights))
	for i := range rights {
		out[i] = rights[i].Name
	}
	slices.Sort(out)
	return out
}

// counting is which of every, the names of the app's rights, count for the admin, who
// was given them all and is no owner: access.RightSignIn is an owner's, and
// access.RightBackups comes with access.RightUsers, to a session also in an app that
// does not list it.
func counting(every []string, session bool) []string {
	out := slices.DeleteFunc(slices.Clone(every), func(r string) bool { return r == access.RightSignIn || r == access.RightBackups })
	if slices.Contains(every, access.RightUsers) && (session || slices.Contains(every, access.RightBackups)) {
		out = append(out, access.RightBackups)
	}
	slices.Sort(out)
	return out
}

// Credentials are one httpwiretest.Credential per principal of a Guard
// built with the same rights: no credential; the owner's, the admin's and
// the user's sessions, Session past their recent sign-in, SessionStepUp
// stepped up by a code since and SessionRecent signed in in full within
// it; the admin's Key with every right and the one with none; the user's
// Key; and the expired key, KeyInvalid. Its Scopes are the rights that count
// for the credential: every one for the owner's session, with access.RightOwner,
// access.RightSignIn and access.RightBackups, every one but access.RightSignIn for the
// admin's sessions and key, and none for the user's.
func Credentials(t testing.TB, rights []account.Right) []httpwiretest.Credential {
	t.Helper()
	every := names(rights)
	out := []httpwiretest.Credential{{Name: "no credential", Kind: httpwiretest.None, Apply: present(nil)}}
	for _, a := range fixtureAccounts {
		var counts []string
		switch {
		case a.owner:
			counts = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(every), access.RightOwner, access.RightSignIn, access.RightBackups))))
		case a.every:
			counts = counting(every, true)
		}
		out = append(out,
			sessionCredential(a.name+" session", httpwiretest.Session, counts),
			sessionCredential(a.name+" session, stepped up", httpwiretest.SessionStepUp, counts),
			sessionCredential(a.name+" session, recent", httpwiretest.SessionRecent, counts))
	}
	return append(out,
		keyCredential(keyAll, httpwiretest.Key, counting(every, false)),
		keyCredential(keyNone, httpwiretest.Key, nil),
		keyCredential(keyUser, httpwiretest.Key, nil),
		keyCredential(keyExpired, httpwiretest.KeyInvalid, nil))
}

// Expect is the code a Guard refuses c with on row ep, "" where it admits
// c, for the Credentials of its rights, in the order the Guard decides: a kind
// the row's gate class does not take, the right the row's Scope names, a kind
// its Schemes leave out, then a session's recent sign-in on a RecentAuth row
// and, on a PersonOnly row, for each of its PersonActions, which Person
// decides.
func Expect(ep *httpwire.Endpoint, c httpwiretest.Credential) errcode.Code {
	a := ep.Access
	if policy.IsSetup(a) {
		return accesswire.CodeSetupRefused // the kit's app is set up
	}
	row, ok := policy.RowOf(a)
	if !ok {
		return ""
	}
	lacks := a.Scope != "" && !slices.Contains(c.Scopes, a.Scope) // from the row itself, not from what the guard reads
	switch c.Kind {
	case httpwiretest.None:
		return access.CodeAuthRequired
	case httpwiretest.KeyInvalid:
		return access.CodeKeyInvalid
	case httpwiretest.Key:
		switch {
		case !row.Keys:
			return access.CodePersonRequired
		case lacks:
			return access.CodeRightRequired
		}
	case httpwiretest.Session, httpwiretest.SessionStepUp, httpwiretest.SessionRecent:
		return expectSession(ep, c, &row, lacks)
	}
	return ""
}

func expectSession(ep *httpwire.Endpoint, c httpwiretest.Credential, row *policy.Row, lacks bool) errcode.Code {
	a := ep.Access
	switch {
	case row.Gate.Class == gate.Key:
		return access.CodeKeyRequired
	case lacks:
		return access.CodeRightRequired
	case !row.Sessions:
		return access.CodeKeyRequired
	case passes(c.Kind, a.RecentAuth) && a.PersonOnly && lacksFirst(ep.PersonActions, c):
		return access.CodeRightRequired
	case !passes(c.Kind, a.RecentAuth) || a.PersonOnly && slices.ContainsFunc(ep.PersonActions, func(action string) bool {
		return !passes(c.Kind, personRecency(action))
	}):
		return access.CodeRecentAuthRequired
	}
	return ""
}

// lacksFirst reports whether the first of actions that Person refuses c is refused for
// the right it takes.
func lacksFirst(actions []string, c httpwiretest.Credential) bool {
	for _, action := range actions {
		if right := policy.ActionRight(action); right != "" && !slices.Contains(c.Scopes, right) {
			return true
		}
		if !passes(c.Kind, personRecency(action)) {
			return false
		}
	}
	return false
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

func sessionCredential(name string, kind httpwiretest.CredentialKind, counting []string) httpwiretest.Credential {
	c := cookieConfig()
	// A request's cookie carries only its name and value; the attributes
	// G124 asks for are a Set-Cookie's (RFC 6265 section 5.4).
	cookie := &http.Cookie{Name: c.CookieName(), Value: secret(name)} //nolint:gosec // G124: see above
	return httpwiretest.Credential{Name: name, Kind: kind, Scopes: slices.Clone(counting), Apply: present(func(r *http.Request) { r.AddCookie(cookie) })}
}

func keyCredential(name string, kind httpwiretest.CredentialKind, counting []string) httpwiretest.Credential {
	bearer := "Bearer " + keySecret(name)
	return httpwiretest.Credential{Name: name, Kind: kind, Scopes: slices.Clone(counting), Apply: present(func(r *http.Request) { r.Header.Set("Authorization", bearer) })}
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

// addKey stores user's key with rights, expiring at expires (zero for
// never).
func addKey(ctx context.Context, t testing.TB, store accesstest.DirectStore, user int64, name string, rights []string, expires time.Time) {
	t.Helper()
	plain := keySecret(name)
	k := &access.Key{
		UserID: user, Label: name, Rights: slices.Clone(rights), KeyHash: access.APIKeyHash(plain),
		KeyPrefix: plain[:8], KeySuffix: plain[len(plain)-4:], CreatedAt: time.Now().Add(-2 * time.Hour), ExpiresAt: expires,
	}
	if err := store.CreateAPIKey(ctx, k); err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
}

func service(t testing.TB, store accesstest.DirectStore, authn *access.Authenticator, logger *slog.Logger, rights []account.Right) *account.Service {
	t.Helper()
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	lcfg := ratelimit.DefaultConfig()
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	svc, err := account.New(t.Context(), account.Config{
		Store: store, Policy: account.RightsPolicy{}, Authenticator: authn, Hasher: hasher, Limiter: limiter,
		Rules: func(context.Context, account.Tx) (account.Rules, error) { return account.Rules{}, nil }, Logger: logger, Rights: rights,
	})
	if err != nil {
		t.Fatalf("accesswiretest: Guard: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	return svc
}
