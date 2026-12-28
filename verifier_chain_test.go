package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/errcode"
)

// stubVerifier answers every request with p, ok and err, and counts its
// calls.
type stubVerifier struct {
	err   error
	calls *atomic.Int32
	p     Principal
	ok    bool
}

func (s stubVerifier) Verify(context.Context, *http.Request) (Principal, bool, error) {
	if s.calls != nil {
		s.calls.Add(1)
	}
	return s.p, s.ok, s.err
}

// A custom verifier that hands back a principal a built-in verifier made, such
// as one kept behind a short-lived ticket, grants its own: no session, no key
// and no right.
func TestCustomVerifierGrantsNoBuiltInPrincipal(t *testing.T) {
	t.Parallel()
	for name, source := range map[string]principalSource{"session": sourceSession, "key": sourceAPIKey, "bypass": sourceBypass} {
		kept := Principal{User: &User{ID: 7, Username: "root", Owner: true, Enabled: true}, Method: "ticket", Rights: adminRights, source: source}
		a, err := New(newFakeSessionStore(), Config{Verifier: stubVerifier{p: kept, ok: true}})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, err := a.Authenticate(bearerRequest("ticket"))
		if err != nil {
			t.Fatalf("%s: Authenticate = %v", name, err)
		}
		if got.IsSession() || got.IsAPIKey() || got.May("read") {
			t.Errorf("%s: session %t, key %t, May(read) %t; want none", name, got.IsSession(), got.IsAPIKey(), got.May("read"))
		}
	}
}

// isZeroPrincipal reports whether every field of p is zero.
func isZeroPrincipal(p Principal) bool {
	return reflect.ValueOf(p).IsZero()
}

// agentVerifier grants one fixed Bearer value and answers "not mine" for
// every other request.
type agentVerifier struct {
	calls *atomic.Int32
	token string
}

func (v agentVerifier) Verify(_ context.Context, r *http.Request) (Principal, bool, error) {
	v.calls.Add(1)
	if r.Header.Get("Authorization") != "Bearer "+v.token {
		return Principal{}, false, nil
	}
	return Principal{User: &User{Username: "agent", Rights: adminRights, Enabled: true}, Method: "agent_key"}, true, nil
}

// recordingStore counts its reads and writes, can fail each read, and can
// answer UserByID for chosen IDs in place of the store. Set every field but
// writeFails and beforeWrite before the first request.
type recordingStore struct {
	*fakeSessionStore
	keyErr     error
	sessErr    error
	userErr    error
	users      map[int64]userAnswer
	userReads  atomic.Int32
	keyReads   atomic.Int32
	sessReads  atomic.Int32
	activities atomic.Int32
	touches    atomic.Int32
	// beforeWrite, when set, runs at the start of each activity write and
	// touch, so a test can hold a write in flight. Change it only while no
	// request is.
	beforeWrite func()
	// afterSessionRead, when set, runs after each session read has its
	// answer, so a test can change the store between a read and its use.
	// Change it only while no request is.
	afterSessionRead func()
	// writeFails is how many of the next activity writes and touches fail
	// with errWriteFailed, each counted and storing nothing.
	writeFails atomic.Int32
}

var errWriteFailed = errors.New("recordingStore: write failed")

// failWrite reports whether this write fails, using up one of writeFails.
func (s *recordingStore) failWrite() bool {
	for {
		n := s.writeFails.Load()
		if n <= 0 {
			return false
		}
		if s.writeFails.CompareAndSwap(n, n-1) {
			return true
		}
	}
}

// userAnswer is a UserByID answer recordingStore gives for one ID.
type userAnswer struct {
	user  *User
	found bool
}

func newRecordingStore() *recordingStore {
	return &recordingStore{fakeSessionStore: newFakeSessionStore()}
}

func (s *recordingStore) SessionByHash(ctx context.Context, h Hash) (*Session, bool, error) {
	s.sessReads.Add(1)
	if s.sessErr != nil {
		return nil, false, s.sessErr
	}
	sess, ok, err := s.fakeSessionStore.SessionByHash(ctx, h)
	if s.afterSessionRead != nil {
		s.afterSessionRead()
	}
	return sess, ok, err
}

func (s *recordingStore) SessionByID(ctx context.Context, ref SessionRef) (*Session, bool, error) {
	s.sessReads.Add(1)
	if s.sessErr != nil {
		return nil, false, s.sessErr
	}
	sess, ok, err := s.fakeSessionStore.SessionByID(ctx, ref)
	if s.afterSessionRead != nil {
		s.afterSessionRead()
	}
	return sess, ok, err
}

func (s *recordingStore) UserByID(ctx context.Context, id int64) (*User, bool, error) {
	s.userReads.Add(1)
	if s.userErr != nil {
		return nil, false, s.userErr
	}
	if a, ok := s.users[id]; ok {
		return a.user, a.found, nil
	}
	return s.fakeSessionStore.UserByID(ctx, id)
}

func (s *recordingStore) APIKeyByHash(ctx context.Context, h Hash) (*Key, bool, error) {
	s.keyReads.Add(1)
	if s.keyErr != nil {
		return nil, false, s.keyErr
	}
	return s.fakeSessionStore.APIKeyByHash(ctx, h)
}

func (s *recordingStore) UpdateSessionActivity(ctx context.Context, h Hash, act SessionActivity) error {
	s.activities.Add(1)
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	if s.failWrite() {
		return errWriteFailed
	}
	return s.fakeSessionStore.UpdateSessionActivity(ctx, h, act)
}

func (s *recordingStore) TouchAPIKey(ctx context.Context, keyID int64, hash Hash, at time.Time) error {
	s.touches.Add(1)
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	if s.failWrite() {
		return errWriteFailed
	}
	return s.fakeSessionStore.TouchAPIKey(ctx, keyID, hash, at)
}

// writes is the number of activity writes and key touches s has seen.
func (s *recordingStore) writes() int32 { return s.activities.Load() + s.touches.Load() }

// chainFixture is a store holding one enabled user with a live session and
// a persisted key labelled "ci".
type chainFixture struct {
	store   *recordingStore
	user    *User
	session string
	key     string
	keyID   int64
}

func newChainFixture(t *testing.T) chainFixture {
	t.Helper()
	ctx := t.Context()
	store := &recordingStore{fakeSessionStore: newFakeSessionStore()}
	user := &User{Username: "alice", Rights: userRights, Enabled: true}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	plaintext, hash := GenerateSessionToken()
	now := time.Now()
	if err := store.CreateSession(ctx, &Session{
		ID: "sess-1", TokenHash: hash, UserID: user.ID, AuthMethod: MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now,
	}); err != nil {
		t.Fatal(err)
	}
	key, err := GenerateAPIKey("ak_")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAPIKey(ctx, &Key{
		ID: 77, UserID: user.ID, KeyHash: key.Hash, KeyPrefix: key.DisplayPrefix, Label: "ci", Rights: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	return chainFixture{store: store, user: user, session: plaintext.Reveal(), key: key.Plaintext.Reveal(), keyID: 77}
}

// addSession stores s, with a new token, and returns the token.
func (f chainFixture) addSession(t *testing.T, s *Session) string {
	t.Helper()
	plaintext, hash := GenerateSessionToken()
	s.TokenHash = hash
	if err := f.store.CreateSession(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	return plaintext.Reveal()
}

// storedSession is the session token names, read past the store's
// counters; it fails t when the session is gone.
func (f chainFixture) storedSession(t *testing.T, token string) *Session {
	t.Helper()
	s, found, err := f.store.fakeSessionStore.SessionByHash(t.Context(), SessionHash(token))
	if err != nil || !found {
		t.Fatalf("SessionByHash = %v, %t, %v; want the stored session", s, found, err)
	}
	return s
}

// addUserKey stores a new enabled user with one key and returns the key.
func (f chainFixture) addUserKey(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	user := &User{Username: "bob", Rights: userRights, Enabled: true}
	if err := f.store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	k, err := GenerateAPIKey("ak_")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.CreateAPIKey(ctx, &Key{UserID: user.ID, KeyHash: k.Hash, KeyPrefix: k.DisplayPrefix}); err != nil {
		t.Fatal(err)
	}
	return k.Plaintext.Reveal()
}

// withSession adds the default session cookie carrying token to r.
func withSession(r *http.Request, token string) *http.Request {
	r.AddCookie(&http.Cookie{Name: defaultSecureCookieName, Value: token})
	return r
}

// answer authenticates r and returns the status and code ErrorFor answers
// its refusal with, or 200 for a grant.
func answer(t *testing.T, a *Authenticator, r *http.Request) (status int, code errcode.Code) {
	t.Helper()
	_, err := a.Authenticate(r)
	if err == nil {
		return http.StatusOK, ""
	}
	e, ok := ErrorFor(err)
	if !ok {
		t.Fatalf("ErrorFor(%v) is unmapped", err)
	}
	return e.Status, e.Code
}

func bearerRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://app.example/api", nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func TestVerifierChainOrder(t *testing.T) {
	t.Parallel()
	const agentToken = "agent-boot-key"

	t.Run("custom value authenticates through custom", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		var calls atomic.Int32
		a := mustAuthenticator(t, f.store, Config{Verifier: agentVerifier{token: agentToken, calls: &calls}})
		p, err := a.Authenticate(bearerRequest(agentToken))
		if err != nil {
			t.Fatalf("Authenticate(agent key) error = %v, want nil", err)
		}
		if p.Method != "agent_key" || p.User == nil || p.User.Username != "agent" {
			t.Errorf("Authenticate(agent key) = %+v, want the custom verifier's principal", p)
		}
	})
	t.Run("persisted key passes custom and reaches the API-key verifier", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		var calls atomic.Int32
		a := mustAuthenticator(t, f.store, Config{Verifier: agentVerifier{token: agentToken, calls: &calls}})
		p, err := a.Authenticate(bearerRequest(f.key))
		if err != nil {
			t.Fatalf("Authenticate(persisted key) error = %v, want nil", err)
		}
		if p.Method != MethodAPIKey || p.KeyID != f.keyID || p.User.ID != f.user.ID || !p.May("read") {
			t.Errorf("Authenticate(persisted key) = %+v, want MethodAPIKey with KeyID %d, user %d and right read", p, f.keyID, f.user.ID)
		}
		if calls.Load() != 1 {
			t.Errorf("custom verifier called %d times, want 1 (it runs before the API-key verifier)", calls.Load())
		}
	})
	t.Run("unknown Bearer value is refused", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		var calls atomic.Int32
		a := mustAuthenticator(t, f.store, Config{Verifier: agentVerifier{token: agentToken, calls: &calls}})
		unknown, err := GenerateAPIKey("ak_")
		if err != nil {
			t.Fatal(err)
		}
		p, err := a.Authenticate(bearerRequest(unknown.Plaintext.Reveal()))
		if !errors.Is(err, ErrInvalidCredential) {
			t.Errorf("Authenticate(unknown Bearer) error = %v, want ErrInvalidCredential", err)
		}
		var ice *InvalidCredentialError
		if !errors.As(err, &ice) || *ice != (InvalidCredentialError{Err: ErrInvalidAPIKey, Method: MethodAPIKey}) {
			t.Errorf("Authenticate(unknown Bearer) detail = %+v, want Method api_key, ErrInvalidAPIKey and no KeyID", ice)
		}
		if !isZeroPrincipal(p) {
			t.Errorf("Authenticate(unknown Bearer) = %+v, want the zero Principal", p)
		}
	})
	t.Run("session runs before custom", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		var calls atomic.Int32
		grantAll := Principal{User: &User{Username: "agent", Rights: adminRights, Enabled: true}, Method: "agent_key"}
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{p: grantAll, ok: true, calls: &calls}})
		p, err := a.Authenticate(withSession(bearerRequest(""), f.session))
		if err != nil || !p.IsSession() {
			t.Fatalf("Authenticate(session cookie, a verifier granting everything after it) = (%+v, %v), want the session principal", p, err)
		}
		if calls.Load() != 0 {
			t.Errorf("custom verifier called %d times after a session grant, want 0", calls.Load())
		}
	})
}

// notMineRechecker answers ok false and a nil error for every request and
// every principal, beside a principal with a user and a method.
type notMineRechecker struct{ p Principal }

var _ Rechecker = notMineRechecker{}

func (v notMineRechecker) Verify(context.Context, *http.Request) (Principal, bool, error) {
	return v.p, false, nil
}

func (v notMineRechecker) Recheck(context.Context, Principal) (Principal, bool, error) {
	return v.p, false, nil
}

// TestVerifierNotMine pins that ok, not the returned Principal, is a custom
// verifier's verdict.
func TestVerifierNotMine(t *testing.T) {
	t.Parallel()
	dressed := Principal{User: &User{Username: "agent", Rights: adminRights, Enabled: true}, Method: "agent_key", Rights: []string{"all"}}

	t.Run("ok false passes the request on", func(t *testing.T) {
		t.Parallel()
		for name, p := range map[string]Principal{"zero principal": {}, "principal with a user and a method": dressed} {
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{p: p}})
			got, err := a.Authenticate(bearerRequest(f.key))
			if err != nil || got.Method != MethodAPIKey || got.KeyID != f.keyID {
				t.Errorf("%s: Authenticate = (%+v, %v), want the API-key verifier's principal", name, got, err)
			}
			if _, err := a.Authenticate(bearerRequest("")); err != ErrUnauthenticated { //nolint:errorlint // bare: nothing granted
				t.Errorf("%s: Authenticate(no credential) error = %v, want bare ErrUnauthenticated", name, err)
			}
		}
	})
	t.Run("ok true with a refusal stops the chain", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		refusal := &InvalidCredentialError{Err: ErrInvalidAPIKey, Method: "agent_key"}
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{p: dressed, ok: true, err: refusal}})
		p, err := a.Authenticate(bearerRequest(f.key))
		if !errors.Is(err, refusal) || !isZeroPrincipal(p) {
			t.Errorf("Authenticate = (%+v, %v), want (zero, the verifier's refusal)", p, err)
		}
		if n := f.store.keyReads.Load(); n != 0 {
			t.Errorf("store saw %d APIKeyByHash calls after the refusal, want 0", n)
		}
	})
	t.Run("a grant with a nil user is refused", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{p: Principal{Method: "agent_key"}, ok: true}})
		p, err := a.Authenticate(bearerRequest(f.key))
		if !errors.Is(err, ErrInvalidCredential) || !errors.Is(err, ErrAccountDisabled) || !isZeroPrincipal(p) {
			t.Errorf("Authenticate = (%+v, %v), want (zero, ErrInvalidCredential wrapping ErrAccountDisabled)", p, err)
		}
	})
	t.Run("a Rechecker answering ok false", func(t *testing.T) {
		t.Parallel()
		a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: notMineRechecker{p: dressed}})
		if q, err := a.Recheck(t.Context(), dressed); !errors.Is(err, ErrNotRecheckable) || !isZeroPrincipal(q) {
			t.Errorf("Recheck = (%+v, %v), want (zero, ErrNotRecheckable)", q, err)
		}
	})
}

func TestPresentedButUnusable(t *testing.T) {
	t.Parallel()
	expired := fmt.Errorf("%w: %w", ErrUnauthenticated, ErrSessionExpired)

	t.Run("unusable custom credential before a valid key lets the key grant", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{err: expired}})
		p, err := a.Authenticate(bearerRequest(f.key))
		if err != nil || p.KeyID != f.keyID {
			t.Errorf("Authenticate = (%+v, %v), want the key's principal", p, err)
		}
	})
	t.Run("unusable custom credential alone is the result", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{err: expired}})
		if _, err := a.Authenticate(bearerRequest("")); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionExpired) {
			t.Errorf("Authenticate error = %v, want ErrUnauthenticated wrapping ErrSessionExpired", err)
		}
	})
	t.Run("unusable custom credential then a refused key", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{err: expired}})
		_, err := a.Authenticate(bearerRequest("ak_unknownunknownunknown"))
		if !errors.Is(err, ErrInvalidCredential) || errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Authenticate error = %v, want ErrInvalidCredential alone", err)
		}
	})
	t.Run("unusable custom credential then a key store outage", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		f.store.keyErr = errors.New("db down")
		a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{err: expired}})
		_, err := a.Authenticate(bearerRequest(f.key))
		if !errors.Is(err, ErrAuthBackend) || !errors.Is(err, f.store.keyErr) {
			t.Errorf("Authenticate error = %v, want ErrAuthBackend wrapping the store's error", err)
		}
	})
	stale := func(t *testing.T, f chainFixture) string {
		old := time.Now().Add(-48 * time.Hour)
		return f.addSession(t, &Session{ID: "stale", UserID: f.user.ID, CreatedAt: old, LastActivity: old})
	}
	t.Run("stale cookie alone is session expired", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		token := stale(t, f)
		if _, err := a.Authenticate(withSession(bearerRequest(""), token)); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionExpired) {
			t.Errorf("Authenticate error = %v, want ErrUnauthenticated wrapping ErrSessionExpired", err)
		}
		if status, code := answer(t, a, withSession(bearerRequest(""), token)); status != http.StatusUnauthorized || code != "auth_session_expired" {
			t.Errorf("answer = %d %s, want 401 auth_session_expired", status, code)
		}
	})
	t.Run("revoked session cookie is session not found", func(t *testing.T) {
		t.Parallel()
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		f.store.deleteUserSessions(f.user.ID)
		if _, err := a.Authenticate(withSession(bearerRequest(""), f.session)); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("Authenticate error = %v, want ErrUnauthenticated wrapping ErrSessionNotFound", err)
		}
		if status, code := answer(t, a, withSession(bearerRequest(""), f.session)); status != http.StatusUnauthorized || code != "auth_session_expired" {
			t.Errorf("answer = %d %s, want 401 auth_session_expired", status, code)
		}
	})
	for name, ans := range map[string]userAnswer{
		"missing":  {},
		"nil":      {found: true},
		"disabled": {user: &User{Username: "alice", Rights: userRights}, found: true},
	} {
		t.Run("session user "+name+" at lookup", func(t *testing.T) {
			t.Parallel()
			f := newChainFixture(t)
			f.store.users = map[int64]userAnswer{f.user.ID: ans}
			a := mustAuthenticator(t, f.store, Config{})
			if _, err := a.Authenticate(withSession(bearerRequest(""), f.session)); !errors.Is(err, ErrUnauthenticated) || !errors.Is(err, ErrSessionNotFound) {
				t.Errorf("Authenticate error = %v, want ErrUnauthenticated wrapping ErrSessionNotFound", err)
			}
			if status, code := answer(t, a, withSession(bearerRequest(""), f.session)); status != http.StatusUnauthorized || code != "auth_session_expired" {
				t.Errorf("answer = %d %s, want 401 auth_session_expired", status, code)
			}
			if n := f.store.activities.Load(); n != 0 {
				t.Errorf("store saw %d activity writes, want 0", n)
			}
		})
	}
	t.Run("the first unusable error is kept", func(t *testing.T) {
		t.Parallel()
		notFound := fmt.Errorf("%w: %w", ErrUnauthenticated, ErrSessionNotFound)
		a := mustAuthenticator(t, newFakeSessionStore(), Config{})
		a.chain = []verifyStep{addrless(stubVerifier{err: notFound}), addrless(stubVerifier{err: expired}), addrless(stubVerifier{})}
		if _, err := a.Authenticate(bearerRequest("")); !errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionExpired) {
			t.Errorf("Authenticate error = %v, want the first unusable error (ErrSessionNotFound)", err)
		}
	})
	t.Run("a refusal or an outage stops the chain", func(t *testing.T) {
		t.Parallel()
		for name, stop := range map[string]error{
			"refusal": &InvalidCredentialError{Method: "custom"},
			"outage":  fmt.Errorf("%w: %w", ErrAuthBackend, errors.New("db down")),
			"other":   errors.New("custom failure"),
			// An error matching both stops: a refusal never falls through.
			"refusal wrapping unauthenticated": fmt.Errorf("%w: %w", ErrUnauthenticated, ErrInvalidCredential),
		} {
			var later atomic.Int32
			a := mustAuthenticator(t, newFakeSessionStore(), Config{})
			grant := Principal{User: &User{ID: 1, Enabled: true}, Method: "custom"}
			a.chain = []verifyStep{addrless(stubVerifier{err: stop}), addrless(stubVerifier{p: grant, ok: true, calls: &later})}
			if p, err := a.Authenticate(bearerRequest("")); !errors.Is(err, stop) || !isZeroPrincipal(p) {
				t.Errorf("%s: Authenticate = (%+v, %v), want (zero, %v)", name, p, err, stop)
			}
			if later.Load() != 0 {
				t.Errorf("%s: a verifier after the stopping error ran %d times, want 0", name, later.Load())
			}
		}
	})
}

func TestCustomPrincipalRefused(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		wantErr error
		name    string
		reason  string
		p       Principal
	}{
		{name: "nil user", p: Principal{Method: "custom", Rights: []string{"all"}}, wantErr: ErrAccountDisabled, reason: failreason.AccountDisabled},
		{name: "disabled user", p: Principal{User: &User{ID: 5, Enabled: false}, Method: "custom"}, wantErr: ErrAccountDisabled, reason: failreason.AccountDisabled},
		{name: "empty method", p: Principal{User: &User{ID: 5, Enabled: true}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{Verifier: stubVerifier{p: tt.p, ok: true}})
			p, err := a.Authenticate(bearerRequest(f.key))
			if !errors.Is(err, ErrInvalidCredential) || !isZeroPrincipal(p) {
				t.Fatalf("Authenticate = (%+v, %v), want (zero, ErrInvalidCredential)", p, err)
			}
			var ice *InvalidCredentialError
			if !errors.As(err, &ice) {
				t.Fatalf("Authenticate error %v carries no *InvalidCredentialError", err)
			}
			if ice.Method != tt.p.Method || !errors.Is(ice.Err, tt.wantErr) || (tt.wantErr == nil && ice.Err != nil) {
				t.Errorf("detail = {Method: %q, Err: %v}, want {Method: %q, Err: %v}", ice.Method, ice.Err, tt.p.Method, tt.wantErr)
			}
			if got := failreason.Of(err); got != tt.reason {
				t.Errorf("reason = %q, want %q", got, tt.reason)
			}
		})
	}
}

// TestBearerShapeGate pins that only a value GenerateAPIKey could return is
// looked up; every malformed row breaks one part of that shape. A value
// outside token68 is no credential at all (RFC 6750 sec. 2.1).
func TestBearerShapeGate(t *testing.T) {
	t.Parallel()
	random := strings.Repeat("0123abcd", 8)
	for _, tt := range []struct {
		name, value string
		lookedUp    bool
		none        bool // not a token68: no credential
	}{
		{name: "prefixed key", value: "ak_" + random, lookedUp: true},
		{name: "unprefixed key", value: random, lookedUp: true},
		{name: "one-byte prefix", value: "a" + random, lookedUp: true},
		{name: "16-byte prefix", value: "Abcd_0123456789x" + random, lookedUp: true},
		{name: "17-byte prefix", value: "Abcd_0123456789xy" + random},
		{name: "81 bytes of a", value: strings.Repeat("a", 81)},
		{name: "dash in the prefix", value: "ak-" + random},
		{name: "dot in the prefix", value: "ak." + random},
		{name: "non-ASCII prefix", value: "ключ" + random, none: true},
		{name: "space inside", value: "ak_ " + random, none: true},
		{name: "equals sign inside", value: "ak_=" + random, none: true},
		{name: "random part one byte short", value: random[1:]},
		{name: "exactly 8 bytes", value: "abcdefgh"},
		{name: "non-hex g in the random part", value: strings.Repeat("a", 63) + "g"},
		{name: "uppercase hex in the random part", value: "ak_" + random[1:] + "A"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := &recordingStore{fakeSessionStore: newFakeSessionStore()}
			a := mustAuthenticator(t, store, Config{})
			_, err := a.Authenticate(bearerRequest(tt.value))
			switch {
			case tt.none && err != ErrUnauthenticated: //nolint:errorlint // bare: no verifier claimed the header
				t.Fatalf("Authenticate error = %v, want bare ErrUnauthenticated", err)
			case !tt.none && (!errors.Is(err, ErrInvalidCredential) || !errors.Is(err, ErrInvalidAPIKey)):
				t.Fatalf("Authenticate error = %v, want ErrInvalidCredential wrapping ErrInvalidAPIKey", err)
			}
			wantReads := int32(0)
			if tt.lookedUp {
				wantReads = 1
			}
			if n := store.keyReads.Load(); n != wantReads {
				t.Errorf("store saw %d APIKeyByHash calls, want %d", n, wantReads)
			}
		})
	}
}

// TestGrantedPrincipalCopied pins that a verifier handing out one shared
// User and Rights cannot let a handler's change reach a later request.
func TestGrantedPrincipalCopied(t *testing.T) {
	t.Parallel()
	shared := Principal{
		User:   &User{Username: "agent", Rights: adminRights, Enabled: true, WebAuthnHandle: []byte{1}},
		Method: "agent_key", Rights: []string{"read"},
	}
	a := mustAuthenticator(t, newFakeSessionStore(), Config{Verifier: stubVerifier{p: shared, ok: true}})
	first, err := a.Authenticate(bearerRequest(""))
	if err != nil {
		t.Fatalf("Authenticate error = %v, want nil", err)
	}
	first.User.Rights = userRights
	first.User.WebAuthnHandle[0] = 9
	first.Rights[0] = "admin"

	second, err := a.Authenticate(bearerRequest(""))
	if err != nil {
		t.Fatalf("Authenticate error = %v, want nil", err)
	}
	if second.User == first.User || second.User == shared.User {
		t.Error("Authenticate returned a User pointer another caller holds")
	}
	if !second.User.May(RightUsers) || second.User.WebAuthnHandle[0] != 1 || second.Rights[0] != "read" {
		t.Errorf("second principal = {Rights: %s, handle: %v, rights: %v}, want the verifier's unchanged values",
			second.User.Rights, second.User.WebAuthnHandle, second.Rights)
	}
	if !shared.User.May(RightUsers) || shared.Rights[0] != "read" {
		t.Error("a handler's change reached the verifier's own principal")
	}
}

func TestSynthesisedPrincipal(t *testing.T) {
	t.Parallel()
	store := &recordingStore{fakeSessionStore: newFakeSessionStore()}
	var calls atomic.Int32
	a := mustAuthenticator(t, store, Config{Verifier: agentVerifier{token: "boot-key", calls: &calls}})

	p, err := a.Authenticate(bearerRequest("boot-key"))
	if err != nil {
		t.Fatalf("Authenticate(synthesised user) error = %v, want nil", err)
	}
	if p.User == nil || p.User.ID != 0 || p.Method != "agent_key" {
		t.Errorf("Authenticate = %+v, want the synthesised user with ID 0", p)
	}
	if n := store.userReads.Load(); n != 0 {
		t.Errorf("store saw %d UserByID calls, want 0 (a custom principal is never looked up)", n)
	}
	if p.IsSession() {
		t.Error("synthesised principal passes IsSession, want not")
	}
}

// verifierFunc, verifierMap, verifierSlice and verifierChan are the non-pointer
// nilable kinds a verifier can have; New refuses a nil value of each.
type verifierFunc func(context.Context, *http.Request) (Principal, bool, error)

func (f verifierFunc) Verify(ctx context.Context, r *http.Request) (Principal, bool, error) {
	return f(ctx, r)
}

type verifierMap map[string]Principal

func (m verifierMap) Verify(_ context.Context, r *http.Request) (Principal, bool, error) {
	p, ok := m[r.Header.Get("Authorization")]
	return p, ok, nil
}

type verifierSlice []Principal

func (s verifierSlice) Verify(context.Context, *http.Request) (Principal, bool, error) {
	return s[0], true, nil
}

type verifierChan chan Principal

func (c verifierChan) Verify(ctx context.Context, _ *http.Request) (Principal, bool, error) {
	select {
	case p := <-c:
		return p, true, nil
	case <-ctx.Done():
		return Principal{}, false, ctx.Err()
	}
}
