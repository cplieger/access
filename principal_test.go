package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/masked/maskedtest"
)

func TestPrincipalPrinting(t *testing.T) {
	t.Parallel()
	const (
		known  = "kn0wn-pr1nc1pal-h4sh-0451"
		marker = "4242"
	)
	p := Principal{
		User:       &User{ID: 7, Username: "alice", Role: RoleUser, PasswordHash: NewHash(known)},
		Method:     MethodAPIKey,
		KeyID:      4242,
		Scopes:     []string{"read"},
		SessionID:  "sess-1",
		credential: NewHash(known),
		source:     sourceSession,
	}
	values := map[string]any{"Principal": p, "*Principal": &p}
	// The same marker exceptions as TestRecordPrinting.
	noMarker := []string{"%T", "%q", "%x", "%X"}
	for name, v := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			isPointer := reflect.ValueOf(v).Kind() == reflect.Pointer
			for route, got := range recordRenderings(t, v) {
				if maskedtest.Leak(got, known) {
					t.Errorf("%s printed the hash: %s", route, got)
				}
				verb, nested := strings.CutPrefix(route, "[]any ")
				addressOnly := (verb == "%p" && (nested || isPointer)) || (nested && isPointer)
				if !slices.Contains(noMarker, verb) && !addressOnly && !strings.Contains(got, marker) {
					t.Errorf("%s = %s, want the principal's %s in it", route, got, marker)
				}
			}
		})
	}
	t.Run("type_graph", func(t *testing.T) {
		t.Parallel()
		checkTypes(t, principalFields, []reflect.Type{reflect.TypeFor[time.Time](), reflect.TypeFor[netip.Addr]()}, reflect.TypeFor[*Principal]())
	})
}

// principalFields are the text fields a principal reaches that hold no
// secret: its own identifiers and enums, and its user's (recordFields).
var principalFields = []string{
	"access.Principal.Method", "access.Principal.SessionID", "access.Principal.Scopes",
	"access.Principal.KeyLabel",
	"access.User.Username", "access.User.Email", "access.User.DisplayName", "access.User.Role",
	"access.User.WebAuthnHandle", "access.OIDCIdentity.Issuer", "access.OIDCIdentity.Subject",
}

func TestPrincipalLogValue(t *testing.T) {
	t.Parallel()
	p := Principal{
		User: &User{ID: 5}, Method: MethodPassword, SessionID: "sid",
		KeyID: 3, Scopes: []string{"read"}, credential: NewHash("h"),
	}
	want := map[string]any{
		"method": "password", "user_id": int64(5), "session_id": "sid",
		"key_id": int64(3), "scopes": []string{"read"},
	}
	if got := logAttrs(t, p); !reflect.DeepEqual(got, want) {
		t.Errorf("LogValue() = %v, want %v", got, want)
	}
	if _, ok := logAttrs(t, Principal{Method: "custom"})["user_id"]; ok {
		t.Error("LogValue() of a principal with no user has a user_id")
	}
}

func TestPrincipalAccessors(t *testing.T) {
	t.Parallel()
	hash := NewHash("h")
	full := Principal{User: &User{ID: 1, Enabled: true}, Method: MethodPassword, credential: hash, source: sourceSession}
	key := Principal{User: &User{ID: 1, Enabled: true}, Method: MethodAPIKey, KeyID: 2, credential: hash, source: sourceAPIKey}
	custom := Principal{User: &User{Enabled: true}, Method: "custom", SessionID: "forged", AuthTime: time.Now()}
	customKey := Principal{User: &User{Enabled: true}, Method: MethodAPIKey, KeyID: 2, credential: hash}
	for _, tt := range []struct {
		name              string
		p                 Principal
		session           bool
		tokenHash, apiKey bool
	}{
		{name: "session", p: full, session: true, tokenHash: true},
		{name: "key", p: key, apiKey: true},
		{name: "custom filling session fields", p: custom},
		{name: "custom filling key fields", p: customKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.p.IsSession(); got != tt.session {
				t.Errorf("IsSession() = %v, want %v", got, tt.session)
			}
			if got := tt.p.SessionTokenHash(); got.Equal(hash) != tt.tokenHash || got.IsZero() == tt.tokenHash {
				t.Errorf("SessionTokenHash() zero = %v, want zero %v", got.IsZero(), !tt.tokenHash)
			}
			if got := tt.p.IsAPIKey(); got != tt.apiKey {
				t.Errorf("IsAPIKey() = %v, want %v", got, tt.apiKey)
			}
		})
	}
	t.Run("HasScope", func(t *testing.T) {
		t.Parallel()
		p := Principal{Scopes: []string{"read", "write"}}
		if !p.HasScope("write") || p.HasScope("admin") || (Principal{}).HasScope("") {
			t.Errorf("HasScope over %v answered wrongly", p.Scopes)
		}
	})
}

type labelVerifier struct{ p Principal }

var _ Rechecker = labelVerifier{}

func (v labelVerifier) Verify(_ context.Context, r *http.Request) (Principal, bool, error) {
	if r.Header.Get("Authorization") != "Bearer label" {
		return Principal{}, false, nil
	}
	return v.p, true, nil
}

func (v labelVerifier) Recheck(context.Context, Principal) (Principal, bool, error) {
	return v.p, true, nil
}

// TestPrincipalKeyIdentity pins what marks a built-in API-key principal:
// IsAPIKey, the presented key's hash from KeyHash and the key's Label as
// KeyLabel. A session, the bypass and a custom verifier's principal that
// fills the key fields carry neither the mark nor the hash.
func TestPrincipalKeyIdentity(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	label := Principal{User: &User{ID: 900, Enabled: true}, Method: MethodAPIKey, KeyID: f.keyID, Scopes: []string{"read"}, credential: APIKeyHash(f.key)}
	a := mustAuthenticator(t, f.store, Config{Verifier: labelVerifier{p: label}})
	key := mustAuthenticate(t, a, bearerRequest(f.key))
	session := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
	custom := mustAuthenticate(t, a, bearerRequest("label"))
	bypass := mustAuthenticate(t, mustAuthenticator(t, f.store, Config{Bypass: func() bool { return true }}), bearerRequest(""))
	for name, tc := range map[string]struct {
		p    Principal
		want bool
	}{
		"key": {p: key, want: true}, "session": {p: session}, "custom_labelled_key": {p: custom}, "bypass": {p: bypass},
	} {
		if got := tc.p.IsAPIKey(); got != tc.want {
			t.Errorf("%s: IsAPIKey() = %v, want %v", name, got, tc.want)
		}
		if got := tc.p.KeyHash(); got.Equal(APIKeyHash(f.key)) != tc.want || got.IsZero() == tc.want {
			t.Errorf("%s: KeyHash() zero = %v, want the presented key's hash %v", name, got.IsZero(), tc.want)
		}
	}
	if key.KeyLabel != "ci" {
		t.Errorf("key principal KeyLabel = %q, want the stored label ci", key.KeyLabel)
	}
	q, err := a.Recheck(t.Context(), key)
	if err != nil || !q.IsAPIKey() || q.KeyID != f.keyID || q.KeyLabel != "ci" || !q.KeyHash().Equal(APIKeyHash(f.key)) {
		t.Errorf("Recheck(key) = %+v, %v, want the key principal again", q, err)
	}
	reads := f.store.keyReads.Load()
	q, err = a.Recheck(t.Context(), custom)
	if err != nil || q.IsAPIKey() || !q.KeyHash().IsZero() || q.User.ID != 900 {
		t.Errorf("Recheck(custom labelled key) = %+v, %v, want its own verifier's principal", q, err)
	}
	if n := f.store.keyReads.Load() - reads; n != 0 {
		t.Errorf("Recheck(custom labelled key) made %d key reads, want 0", n)
	}
}

func TestRequireRecentAuth(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	now := time.Now()
	a := mustAuthenticator(t, f.store, Config{})
	r := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
	r.AddCookie(&http.Cookie{Name: defaultSecureCookieName, Value: f.session})
	session, err := a.Authenticate(r)
	if err != nil || !session.IsSession() {
		t.Fatalf("Authenticate(session) = (%+v, %v), want a session principal", session, err)
	}
	key, err := a.Authenticate(bearerRequest(f.key))
	if err != nil || key.KeyID == 0 {
		t.Fatalf("Authenticate(key) = (%+v, %v), want a key principal", key, err)
	}
	custom := Principal{User: &User{Enabled: true}, Method: "custom", SessionID: "sess-1", AuthTime: now, Secure: true}
	stale := session
	stale.AuthTime = now.Add(-2 * time.Minute)

	for _, tt := range []struct {
		name string
		p    Principal
		ok   bool
	}{
		{name: "fresh session", p: session, ok: true},
		{name: "session at exactly maxAge", p: func() Principal { s := session; s.AuthTime = now.Add(-time.Minute); return s }(), ok: true},
		{name: "stale session", p: stale},
		{name: "session at exactly now", p: func() Principal { s := session; s.AuthTime = now; return s }(), ok: true},
		{name: "session in the future", p: func() Principal { s := session; s.AuthTime = now.Add(24 * time.Hour); return s }()},
		{name: "key", p: key},
		{name: "custom filling SessionID and AuthTime", p: custom},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := RequireRecentAuth(tt.p, time.Minute, now)
			if tt.ok && err != nil {
				t.Errorf("RequireRecentAuth = %v, want nil", err)
			}
			if !tt.ok && !errors.Is(err, ErrRecentAuthRequired) {
				t.Errorf("RequireRecentAuth = %v, want ErrRecentAuthRequired", err)
			}
		})
	}
}

func TestRequestMarks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	if IsPassive(ctx) {
		t.Error("IsPassive() = true on an unmarked context")
	}
	if !IsPassive(Passive(ctx)) {
		t.Error("IsPassive(Passive(ctx)) = false")
	}
}

// TestPrincipalSecure pins Principal.Secure as the resolver's answer for the
// request Authenticate verified, whichever verifier granted it, the bypass
// included, and as Recheck's input's; a plain request is granted nothing.
func TestPrincipalSecure(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	// A custom verifier's own Secure is not the request's.
	custom := Principal{User: &User{Username: "agent", Enabled: true}, Method: "agent_key", Secure: false}
	at := func(target string, r *http.Request) *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		req.Header = r.Header
		return req
	}
	for _, tc := range []struct {
		cfg  Config
		req  func() *http.Request
		name string
	}{
		{name: "session", req: func() *http.Request { return withSession(bearerRequest(""), f.session) }},
		{name: "key", req: func() *http.Request { return bearerRequest(f.key) }},
		{name: "custom verifier", cfg: Config{Verifier: stubVerifier{p: custom, ok: true}}, req: func() *http.Request { return bearerRequest("") }},
		{name: "bypass", cfg: Config{Bypass: func() bool { return true }}, req: func() *http.Request { return bearerRequest("") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := mustAuthenticator(t, f.store, tc.cfg)
			if p := mustAuthenticate(t, a, at("https://app.example/api", tc.req())); !p.Secure {
				t.Error("Authenticate(https).Secure = false, want true")
			}
			if p, err := a.Authenticate(at("http://app.example/api", tc.req())); !errors.Is(err, ErrHTTPSRequired) || !isZeroPrincipal(p) {
				t.Errorf("Authenticate(http) = %+v, %v; want ErrHTTPSRequired and no principal", p, err)
			}
		})
	}
	t.Run("recheck", func(t *testing.T) {
		t.Parallel()
		a := mustAuthenticator(t, f.store, Config{})
		for name, p := range map[string]Principal{
			"session": mustAuthenticate(t, a, withSession(bearerRequest(""), f.session)),
			"key":     mustAuthenticate(t, a, bearerRequest(f.key)),
		} {
			for _, secure := range []bool{true, false} {
				p.Secure = secure
				q, err := a.Recheck(t.Context(), p)
				if err != nil {
					t.Fatalf("Recheck(%s, Secure %t) = %v", name, secure, err)
				}
				if q.Secure != secure {
					t.Errorf("Recheck(%s).Secure = %v, want the passed principal's %v", name, q.Secure, secure)
				}
			}
		}
	})
}

// TestRecentAuthReadsEitherTime: the standard's rules 4.2 and 4.3. A recent
// sign-in is a full sign-in or a step-up of any kind within the window, and
// a recent full sign-in (NIST SP 800-63B-4 sec. 2.2.3: at AAL2 one factor
// reauthenticates only as a password or biometric) reads AuthTime alone, so a
// code's step-up meets the first and never the second; no key meets either.
func TestRecentAuthReadsEitherTime(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	now := time.Now()
	a := mustAuthenticator(t, f.store, Config{})
	session := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
	key := mustAuthenticate(t, a, bearerRequest(f.key))
	at := func(auth, stepUp time.Time) Principal {
		p := session
		p.AuthTime, p.StepUpTime = auth, stepUp
		return p
	}
	old, fresh, ahead := now.Add(-time.Hour), now.Add(-time.Second), now.Add(time.Hour)
	for _, tc := range []struct {
		name         string
		p            Principal
		recent, full bool
	}{
		{name: "full_sign_in_fresh", p: at(fresh, time.Time{}), recent: true, full: true},
		{name: "full_sign_in_fresh_older_step_up", p: at(fresh, old), recent: true, full: true},
		{name: "step_up_fresh_sign_in_old", p: at(old, fresh), recent: true},
		{name: "step_up_fresh_no_sign_in_time", p: at(time.Time{}, fresh), recent: true},
		{name: "full_step_up_fresh", p: at(fresh, fresh), recent: true, full: true},
		{name: "both_old", p: at(old, old)},
		{name: "step_up_ahead_sign_in_old", p: at(old, ahead)},
		{name: "sign_in_ahead", p: at(ahead, time.Time{})},
		{name: "key", p: key},
		{name: "custom_filling_both", p: Principal{User: &User{Enabled: true}, Method: "custom", SessionID: "s", AuthTime: fresh, StepUpTime: fresh, Secure: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := RequireRecentAuth(tc.p, time.Minute, now); tc.recent != (err == nil) || err != nil && (!errors.Is(err, ErrRecentAuthRequired) || failreason.Of(err) != "") {
				t.Errorf("RequireRecentAuth = %v (reason %q), want nil %t and otherwise ErrRecentAuthRequired with no reason", err, failreason.Of(err), tc.recent)
			}
			err := RequireRecentFullAuth(tc.p, time.Minute, now)
			if tc.full != (err == nil) {
				t.Fatalf("RequireRecentFullAuth = %v, want nil %t", err, tc.full)
			}
			if err == nil {
				return
			}
			if e, ok := ErrorFor(err); !errors.Is(err, ErrRecentAuthRequired) || !ok || e.Code != CodeRecentAuthRequired || e.Reason != "full_sign_in" || e.Status != http.StatusForbidden {
				t.Errorf("RequireRecentFullAuth = %v answering %+v, want 403 auth_recent_auth_required with reason full_sign_in", err, e)
			}
		})
	}
	for _, p := range []Principal{{}, func() Principal { p := at(fresh, fresh); p.Secure = false; return p }()} {
		if err := RequireRecentFullAuth(p, time.Minute, now); !errors.Is(err, ErrHTTPSRequired) || err.Error() != ErrHTTPSRequired.Error() {
			t.Errorf("RequireRecentFullAuth(Secure false) = %v, want ErrHTTPSRequired", err)
		}
	}
}

// TestRequireRecentAuthPlain pins that plain HTTP never satisfies a recent
// sign-in: a principal whose Secure is false, one an app's own code built,
// gets ErrHTTPSRequired however fresh its AuthTime, while a secure session
// passes only within the window (NIST SP 800-63B-4 sec. 5.1: an
// authenticator output only over an authenticated protected channel).
func TestRequireRecentAuthPlain(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	now := time.Now()
	a := mustAuthenticator(t, f.store, Config{})
	fresh := mustAuthenticate(t, a, withSession(bearerRequest(""), f.session))
	fresh.AuthTime = now
	at := func(p Principal, secure bool, authTime time.Time) Principal {
		p.Secure, p.AuthTime = secure, authTime
		return p
	}
	key := mustAuthenticate(t, a, bearerRequest(f.key))
	for _, tc := range []struct {
		want error
		name string
		p    Principal
	}{
		{name: "fresh_secure_session", p: fresh},
		{name: "stale_secure_session", p: at(fresh, true, now.Add(-2*time.Hour)), want: ErrRecentAuthRequired},
		{name: "future_secure_session", p: at(fresh, true, now.Add(time.Hour)), want: ErrRecentAuthRequired},
		{name: "secure_key", p: key, want: ErrRecentAuthRequired},
		{name: "fresh_plain_session", p: at(fresh, false, now), want: ErrHTTPSRequired},
		{name: "stale_plain_session", p: at(fresh, false, now.Add(-2*time.Hour)), want: ErrHTTPSRequired},
		{name: "plain_key", p: at(key, false, now), want: ErrHTTPSRequired},
		{name: "zero_principal", want: ErrHTTPSRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := RequireRecentAuth(tc.p, time.Minute, now)
			if tc.want == nil && err != nil || tc.want != nil && (!errors.Is(err, tc.want) || err.Error() != tc.want.Error()) {
				t.Errorf("RequireRecentAuth(Secure %t) = %v, want %v", tc.p.Secure, err, tc.want)
			}
		})
	}
}
