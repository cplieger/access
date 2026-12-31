package account_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// anonymousCall is one anonymous single sign-on operation of f from c,
// with the recorder it wrote to.
type anonymousCall func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error)

// bareCallback is a callback request carrying no flow cookie.
func bareCallback(t testing.TB) *http.Request {
	return httptest.NewRequestWithContext(t.Context(), http.MethodGet, oidcCallback+"?state=s&code=c", http.NoBody)
}

func anonymousCalls() map[string]anonymousCall {
	return map[string]anonymousCall{
		"OIDCStart": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			rec := httptest.NewRecorder()
			_, err := f.svc.OIDCStart(c, rec, startRequest(t), "/home")
			return rec, err
		},
		"OIDCStartRecover": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			rec := httptest.NewRecorder()
			_, err := f.svc.OIDCStartRecover(c, rec, startRequest(t))
			return rec, err
		},
		"AcceptInviteOIDCBegin": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			_, rec, err := inviteBegin(t, f.svc, c, storeInvite(t, f.mem, userRights, nil))
			return rec, err
		},
		"OIDCFinish": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			rec := httptest.NewRecorder()
			_, _, err := f.svc.OIDCFinish(t.Context(), c, access.Principal{}, rec, bareCallback(t), access.OIDCCallback{State: "s", Code: "c"})
			return rec, err
		},
		"PendingOIDC": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			_, err := f.svc.PendingOIDC(c, pendingRequest(t.Context(), anonymousPending(t, f)))
			return httptest.NewRecorder(), err
		},
		"CreatePendingOIDC": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			rec := httptest.NewRecorder()
			pending := anonymousPending(t, f)
			_, err := f.svc.CreatePendingOIDC(t.Context(), c, rec, pendingRequest(t.Context(), pending), account.AttemptOf(f.svc, pending), "newcomer@home")
			return rec, err
		},
		"LinkPendingOIDCByAdmin": func(t *testing.T, f *fixture, c account.Client) (*httptest.ResponseRecorder, error) {
			rec := httptest.NewRecorder()
			pending := anonymousPending(t, f)
			_, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), c, rec, pendingRequest(t.Context(), pending), account.AttemptOf(f.svc, pending), "alice@home", masked.NewSecret("AAAA-AAAA-AAAA-AAAA"))
			return rec, err
		},
	}
}

// anonymousPending is a pending cookie of f's Service offering a creation,
// so a pending operation that is admitted has a link to open.
func anonymousPending(t *testing.T, f *fixture) *http.Cookie {
	t.Helper()
	return account.PendingCookie(t, f.svc, account.PendingState{Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: "pending-subject"}, Offer: true})
}

// TestOIDCAnonymousAdmission: the sign-in, recovery and invite begins, the
// callback and the pending-link read, create and admin link answer
// ErrServiceClosed, then access.ErrHTTPSRequired for a plain Client, then
// ErrOIDCUnavailable, each charging nothing, setting no cookie and leaving
// the pending cookie as it is, and only then charge the IP's request
// window.
func TestOIDCAnonymousAdmission(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	for name, call := range anonymousCalls() {
		t.Run(name+"/closed", func(t *testing.T) {
			t.Parallel()
			f, limiter := admitFixture(t, rig.provider)
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			for _, c := range []account.Client{localClient, plainClientOf()} {
				rec, err := call(t, f, c)
				if !errors.Is(err, account.ErrServiceClosed) {
					t.Errorf("%s from a Client secure %t after Shutdown = %v, want ErrServiceClosed", name, c.Secure, err)
				}
				noCookie(t, rec)
			}
			requireUncharged(t, limiter, localClient)
		})
		t.Run(name+"/plain", func(t *testing.T) {
			t.Parallel()
			for _, provider := range []*oidc.Provider{rig.provider, nil} {
				f, limiter := admitFixture(t, provider)
				plain := plainClientOf()
				rec, err := call(t, f, plain)
				if !errors.Is(err, access.ErrHTTPSRequired) {
					t.Errorf("OIDC on %t: plain %s = %v, want ErrHTTPSRequired", provider != nil, name, err)
				}
				noCookie(t, rec)
				requireUncharged(t, limiter, plain)
			}
		})
		t.Run(name+"/unavailable", func(t *testing.T) {
			t.Parallel()
			f, limiter := admitFixture(t, nil)
			rec, err := call(t, f, localClient)
			if !errors.Is(err, account.ErrOIDCUnavailable) {
				t.Errorf("%s with OIDC off = %v, want ErrOIDCUnavailable", name, err)
			}
			noCookie(t, rec)
			requireUncharged(t, limiter, localClient)
		})
		t.Run(name+"/charges_the_request_window", func(t *testing.T) {
			t.Parallel()
			f, _ := admitFixture(t, rig.provider)
			mustOwner(t, f.mem, "owner@home")
			if _, err := call(t, f, localClient); errors.Is(err, ratelimit.ErrRefused) {
				t.Fatalf("first %s from an IP = %v, want admitted", name, err)
			}
			_, err := call(t, f, localClient)
			if _, refused := errors.AsType[*ratelimit.RefusedError](err); !refused {
				t.Errorf("second %s from one IP = %v, want *ratelimit.RefusedError", name, err)
			}
			if _, err := call(t, f, clientAt(1)); errors.Is(err, ratelimit.ErrRefused) {
				t.Errorf("%s from another IP = %v, want admitted", name, err)
			}
		})
	}
}

// sessionCall is the link or the step-up begin of f for p from c.
type sessionCall func(t *testing.T, f *fixture, c account.Client, p access.Principal) (*httptest.ResponseRecorder, error)

func sessionCalls() map[string]sessionCall {
	call := func(start sessionStart) sessionCall {
		return func(t *testing.T, f *fixture, c account.Client, p access.Principal) (*httptest.ResponseRecorder, error) {
			rec := httptest.NewRecorder()
			_, err := start(f.svc, c, p, rec, startRequest(t), "/settings")
			return rec, err
		}
	}
	return map[string]sessionCall{"OIDCStartLink": call(startLink), "OIDCStartStepUp": call(startStepUp)}
}

// TestOIDCSessionStartAdmission: the link and step-up begins answer
// ErrServiceClosed, then access.ErrHTTPSRequired unless the Client and the
// session are both secure, then the session checks, then
// ErrOIDCUnavailable, and charge no limiter, so a signed-in user on an
// address whose anonymous budget is spent still links and steps up.
func TestOIDCSessionStartAdmission(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	// world is a Service over provider and a recent session of alice's,
	// linked at the rig's issuer.
	world := func(t *testing.T, provider *oidc.Provider) (*fixture, *ratelimit.Limiter, access.Principal) {
		t.Helper()
		f, limiter := admitFixture(t, provider)
		u := mustUser(t, f.mem, "alice@home", userRights)
		linkIdentity(t, f.mem, u, rig.identity())
		return f, limiter, f.sessionPrincipal(t, u, time.Now())
	}
	for name, call := range sessionCalls() {
		t.Run(name+"/closed", func(t *testing.T) {
			t.Parallel()
			f, _, p := world(t, rig.provider)
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			plain := p
			plain.Secure = false
			for _, c := range []account.Client{localClient, plainClientOf()} {
				rec, err := call(t, f, c, plain)
				if !errors.Is(err, account.ErrServiceClosed) {
					t.Errorf("%s from a Client secure %t after Shutdown = %v, want ErrServiceClosed", name, c.Secure, err)
				}
				noCookie(t, rec)
			}
		})
		t.Run(name+"/plain", func(t *testing.T) {
			t.Parallel()
			for _, provider := range []*oidc.Provider{rig.provider, nil} {
				f, limiter, p := world(t, provider)
				plainSession := p
				plainSession.Secure = false
				for _, in := range []struct {
					name string
					c    account.Client
					p    access.Principal
				}{
					{"plain_client", plainClientOf(), p},
					{"plain_principal", localClient, plainSession},
					{"both_plain", plainClientOf(), plainSession},
				} {
					rec, err := call(t, f, in.c, in.p)
					if !errors.Is(err, access.ErrHTTPSRequired) {
						t.Errorf("OIDC on %t, %s: %s = %v, want ErrHTTPSRequired", provider != nil, in.name, name, err)
					}
					noCookie(t, rec)
				}
				requireUncharged(t, limiter, localClient)
			}
		})
		t.Run(name+"/not_a_session", func(t *testing.T) {
			t.Parallel()
			f, _, p := world(t, rig.provider)
			key, _ := f.keyPrincipalFor(t, f.authn, p.User, time.Time{}, nil)
			if !key.Secure || key.User == nil {
				t.Fatalf("key principal = %+v, want a secure one naming alice", key)
			}
			userless := p
			userless.User = nil
			for who, q := range map[string]access.Principal{
				"key":                  key,
				"unverified":           {User: p.User, SessionID: p.SessionID, Method: access.MethodPassword, AuthTime: p.AuthTime, Secure: true},
				"session_with_no_user": userless,
			} {
				rec, err := noPanic(func() (*httptest.ResponseRecorder, error) { return call(t, f, localClient, q) })
				if !errors.Is(err, account.ErrSessionRequired) {
					t.Errorf("%s by a %s principal = %v, want ErrSessionRequired", name, who, err)
				}
				noCookie(t, rec)
			}
		})
		t.Run(name+"/unavailable", func(t *testing.T) {
			t.Parallel()
			f, _, p := world(t, nil)
			rec, err := call(t, f, localClient, p)
			if !errors.Is(err, account.ErrOIDCUnavailable) {
				t.Errorf("%s with OIDC off = %v, want ErrOIDCUnavailable", name, err)
			}
			noCookie(t, rec)
		})
		t.Run(name+"/spent_address", func(t *testing.T) {
			t.Parallel()
			f, limiter, p := world(t, rig.provider)
			if err := limiter.Request(ratelimit.IPKey(localClient.IP())); err != nil {
				t.Fatalf("Limiter.Request = %v", err)
			}
			for range 2 {
				rec, err := call(t, f, localClient, p)
				if err != nil || len(rec.Result().Cookies()) != 1 {
					t.Errorf("%s from an address whose request window is spent = %v, cookies %v; want the flow begun", name, err, rec.Result().Cookies())
				}
			}
		})
	}
	// The link needs a session signed in within RecentAuth; a step-up is
	// what renews one.
	t.Run("stale_session", func(t *testing.T) {
		t.Parallel()
		f, _ := admitFixture(t, rig.provider)
		alice := mustUser(t, f.mem, "alice@home", userRights)
		linkIdentity(t, f.mem, alice, rig.identity())
		stale := f.sessionPrincipal(t, alice, time.Now().Add(-time.Hour))
		calls := sessionCalls()
		rec, err := calls["OIDCStartLink"](t, f, localClient, stale)
		if !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("a link from a session signed in an hour ago = %v, want access.ErrRecentAuthRequired", err)
		}
		noCookie(t, rec)
		if _, err := calls["OIDCStartStepUp"](t, f, localClient, stale); err != nil {
			t.Errorf("a step-up from a session signed in an hour ago = %v, want the flow begun", err)
		}
	})
}

// TestOIDCStartBinding: RFC 6749 §10.12, a flow is bound to the
// user-agent session that began it. A link or step-up binds the
// beginning principal's own session and user whatever its redirect, and
// a sign-in binds none.
func TestOIDCStartBinding(t *testing.T) {
	t.Parallel()
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		f, alice := linkFixture(t, pwOptions{})
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		bobSession, _ := f.signedInVia(t, bob, access.MethodPassword)
		p, _ := f.signedInVia(t, alice, access.MethodPassword)
		rec := httptest.NewRecorder()
		authURL, err := f.svc.OIDCStartLink(startClient, p, rec, startRequest(t), "/elsewhere")
		if err != nil {
			t.Fatalf("OIDCStartLink = %v", err)
		}
		cb := f.rig.follow(t, rec, authURL)
		cb.p = p
		is, err := linkOver(t, f.svc, clientAt(2), cb)
		if err != nil || is.Session.ID != p.SessionID {
			t.Fatalf("link = %+v, %v; want alice's session %s linked and rotated", is, err, p.SessionID)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != f.rig.identity() {
			t.Errorf("alice's link = %+v, want %+v", got, f.rig.identity())
		}
		if got := storedUser(t, f.mem, bob.ID).OIDC; !got.IsZero() {
			t.Errorf("bob's link = %+v, want none", got)
		}
		if got := storedSession(t, f.mem, bob.ID, bobSession.SessionID); !got.TokenHash.Equal(bobSession.SessionTokenHash()) {
			t.Error("the link rotated bob's session")
		}
	})
	t.Run("step_up", func(t *testing.T) {
		t.Parallel()
		f, alice := linkFixture(t, pwOptions{})
		linkIdentity(t, f.mem, alice, f.rig.identity())
		other, _ := f.signedInVia(t, alice, access.MethodPassword)
		p, _ := f.signedInVia(t, alice, access.MethodPassword)
		out, err := f.complete(t, clientAt(2), f.sessionFlow(t, startStepUp, p))
		if err != nil || out.Kind != account.OutcomeSteppedUp || out.Issued.Session.ID != p.SessionID {
			t.Fatalf("callback = %+v, %v; want session %s stepped up", out, err, p.SessionID)
		}
		if got := storedSession(t, f.mem, alice.ID, other.SessionID); got.AuthMethod != access.MethodPassword || !got.TokenHash.Equal(other.SessionTokenHash()) {
			t.Errorf("alice's other session = %+v, want it unchanged", got)
		}
	})
	t.Run("sign_in", func(t *testing.T) {
		t.Parallel()
		f, alice := linkFixture(t, pwOptions{})
		linkIdentity(t, f.mem, alice, f.rig.identity())
		held, _ := f.signedInVia(t, alice, access.MethodPassword)
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User.ID != alice.ID || out.SignedIn.Session.ID == held.SessionID {
			t.Fatalf("callback = %+v, %v; want alice signed in on a new session", out, err)
		}
		if got := storedSession(t, f.mem, alice.ID, held.SessionID); got.AuthMethod != access.MethodPassword || !got.TokenHash.Equal(held.SessionTokenHash()) {
			t.Errorf("alice's held session = %+v, want it unchanged", got)
		}
	})
}

// TestOIDCFinishFailureRedirect: a failed link or step-up callback answers
// the redirect its flow cookie sealed, the page of the session it began
// from; a failed sign-in or invite, and a failure before the flow cookie
// opened, answer none, so the caller sends the browser to its sign-in page.
func TestOIDCFinishFailureRedirect(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		arrange func(t *testing.T, f *oidcFixture, alice *access.User) callback
		is      func(error) bool
		rules   func(*account.Rules)
		name    string
		target  string
	}{
		{name: "link_session_gone", is: is(account.ErrSessionGone), target: "/settings", arrange: func(t *testing.T, f *oidcFixture, alice *access.User) callback {
			p, _ := f.signedInVia(t, alice, access.MethodPassword)
			cb := f.sessionFlow(t, startLink, p)
			if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: p.SessionID, UserID: alice.ID}); err != nil {
				t.Fatalf("DeleteSession: %v", err)
			}
			return cb
		}},
		{name: "step_up_other_identity", is: is(account.ErrInvalidCredentials), target: "/settings", arrange: func(t *testing.T, f *oidcFixture, alice *access.User) callback {
			linkIdentity(t, f.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "subject-x"})
			p, _ := f.signedInVia(t, alice, access.MethodPassword)
			return f.sessionFlow(t, startStepUp, p)
		}},
		// RFC 6749 §4.1.2.1: the provider answers the flow with an error.
		{name: "link_provider_error", is: providerError("access_denied"), target: "/settings", arrange: func(t *testing.T, f *oidcFixture, alice *access.User) callback {
			p, _ := f.signedInVia(t, alice, access.MethodPassword)
			cb := f.sessionFlow(t, startLink, p)
			cb.query.Code, cb.query.Error = "", "access_denied"
			return cb
		}},
		{name: "invite_spent", is: is(access.ErrTokenInvalid), arrange: func(t *testing.T, f *oidcFixture, _ *access.User) callback {
			token := storeInvite(t, f.mem, userRights, nil)
			cb := f.rig.inviteFlow(t, f.svc, token)
			if _, found, err := f.mem.ConsumeOneTimeToken(t.Context(), tokenHashOf(token), time.Now()); err != nil || !found {
				t.Fatalf("ConsumeOneTimeToken = %t, %v", found, err)
			}
			return cb
		}},
		{name: "sign_in_not_admitted", is: is(account.ErrNotAdmitted), rules: staffAdmission, arrange: func(t *testing.T, f *oidcFixture, alice *access.User) callback {
			linkIdentity(t, f.mem, alice, f.rig.identity())
			return f.signInFlow(t)
		}},
		{name: "no_flow_cookie", is: is(access.ErrOIDCStateLost), arrange: func(t *testing.T, _ *oidcFixture, _ *access.User) callback {
			return callback{r: bareCallback(t), query: access.OIDCCallback{State: "s", Code: "c"}}
		}},
		{name: "link_service_closed", is: is(account.ErrServiceClosed), arrange: func(t *testing.T, f *oidcFixture, alice *access.User) callback {
			p, _ := f.signedInVia(t, alice, access.MethodPassword)
			cb := f.sessionFlow(t, startLink, p)
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			return cb
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := pwOptions{}
			if tc.rules != nil {
				o.rules = rulesWith(tc.rules)
			}
			f, alice := linkFixture(t, o)
			mustOwner(t, f.mem, "owner@home")
			cb := tc.arrange(t, f, alice)
			out, target, err := finish(t, f.svc, localClient, cb)
			if !tc.is(err) || target != tc.target || !reflect.DeepEqual(out, account.OIDCOutcome{}) {
				t.Errorf("OIDCFinish = %+v, %q, %v; want the zero outcome and %q", out, target, err, tc.target)
			}
		})
	}
}

// noPanic is call's answer, with a panic answered as an error, so the row
// reports it rather than ending the test binary.
func noPanic(call func() (*httptest.ResponseRecorder, error)) (rec *httptest.ResponseRecorder, err error) {
	defer func() {
		if p := recover(); p != nil {
			rec, err = httptest.NewRecorder(), fmt.Errorf("panic: %v", p)
		}
	}()
	return call()
}

// providerError matches an *access.OIDCProviderError carrying code.
func providerError(code string) func(error) bool {
	return func(err error) bool {
		e, ok := errors.AsType[*access.OIDCProviderError](err)
		return ok && e.Code == code
	}
}

// tokenHashOf is the hash a one-time token's plaintext is stored under.
func tokenHashOf(token masked.Secret) access.Hash {
	return access.NewHash(access.HexSHA256(token.Reveal()))
}

// claimIdP is an IdP whose tokens carry claim written as raw JSON, none
// when raw is empty.
func claimIdP(claim, raw string) accesstest.IdPOptions {
	if raw == "" {
		return accesstest.IdPOptions{}
	}
	return accesstest.IdPOptions{Claims: map[string]any{claim: json.RawMessage(raw)}}
}

// rigWith is a rig for o whose IdP signs in subject.
func rigWith(t testing.TB, subject string, o accesstest.IdPOptions) *oidcRig {
	t.Helper()
	o.Subject = &subject
	return newOIDCRig(t, o)
}

// pendingWith is the fresh pending cookie s sets for id carrying claims,
// from a browser holding presented's session (zero: none), offering a
// creation.
func pendingWith(t testing.TB, s *account.Service, id access.OIDCIdentity, claims map[string][]string, presented access.Principal) *http.Cookie {
	t.Helper()
	return account.PendingCookie(t, s, account.PendingState{Identity: id, Fresh: true, Offer: true, Claims: claims, Session: presented.SessionTokenHash()})
}
