package accesshttp

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// invitedPasskeyFinish begins the acceptance of a fresh invite by passkey and
// returns its finish request with a new device's registration, edited, after
// between runs.
func (e *env) invitedPasskeyFinish(t *testing.T, edit func([]byte) []byte, between func(token masked.Secret)) *http.Request {
	t.Helper()
	token := e.invite(t)
	id, options := e.begin(t, "authInviteAcceptPasskeyBegin", "", jsonBody(t, TokenRequest{Token: token.Reveal()}))
	body := accesstest.NewPasskeyDevice(t).Register(options)
	if edit != nil {
		body = edit(body)
	}
	if between != nil {
		between(token)
	}
	return finish(e.route(t, "authInviteAcceptPasskeyFinish"), id, body)
}

// laterInvitePolicy refuses an invited account once refuse is set.
type laterInvitePolicy struct{ refuse *atomic.Bool }

func (laterInvitePolicy) SingleUser() bool { return false }

func (p laterInvitePolicy) Authorize(ctx context.Context, d account.Decision) error {
	if p.refuse.Load() && d.Op == account.OpCreateUser && d.Via == account.ViaInvite {
		return &account.PolicyError{Op: d.Op, Reason: "no_guests"}
	}
	return account.RightsPolicy{}.Authorize(ctx, d)
}

func addInvitePasskeyScenarios(out map[scenarioKey]scenario) {
	const begin = "authInviteAcceptPasskeyBegin"
	beginOf := func(t *testing.T, e *env) *http.Request {
		return e.post(t, begin, jsonBody(t, TokenRequest{Token: e.invite(t).Reveal()}))
	}
	out[scenarioKey{begin, access.CodeForbidden}] = scenario{opts: with(passkeys, envOptions{edit: refuse(account.OpCreateUser)}), arrange: beginOf}
	out[scenarioKey{begin, access.CodeSSOOnly}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOf(t, e)
		if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
			t.Fatalf("SetSSOMode: %v", err)
		}
		return r
	}}
	out[scenarioKey{begin, access.CodeRateLimited}] = scenario{opts: with(passkeys, limited), arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOf(t, e)
		e.spendRequest(t)
		return r
	}}
	out[scenarioKey{begin, access.CodeAccountsUnavailable}] = closing(passkeys, beginOf)
	out[scenarioKey{begin, access.CodePasskeysUnavailable}] = scenario{arrange: beginOf}
	out[scenarioKey{begin, access.CodeTokenInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, begin, jsonBody(t, TokenRequest{Token: "not-an-invite"}))
	}}
	out[scenarioKey{begin, access.CodeOriginRefused}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return atPage(beginOf(t, e), evilOrigin)
	}}

	const route = "authInviteAcceptPasskeyFinish"
	later := &atomic.Bool{}
	out[scenarioKey{route, access.CodeForbidden}] = scenario{opts: with(passkeys, envOptions{edit: func(c *account.Config) { c.Policy = laterInvitePolicy{refuse: later} }}), arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, nil, func(masked.Secret) { later.Store(true) })
	}}
	out[scenarioKey{route, access.CodeSSOOnly}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, nil, func(masked.Secret) {
			if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
		})
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, nil, func(masked.Secret) { e.shutdown(t) })
	}}
	out[scenarioKey{route, access.CodeTokenInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, nil, func(token masked.Secret) {
			hash := access.NewHash(access.HexSHA256(token.Reveal()))
			if _, _, err := e.mem.ConsumeOneTimeToken(t.Context(), hash, time.Now()); err != nil {
				t.Fatalf("ConsumeOneTimeToken: %v", err)
			}
		})
	}}
	out[scenarioKey{route, access.CodePasskeysUnavailable}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, nil, func(masked.Secret) { e.rp.Store(nil) })
	}}
	out[scenarioKey{route, access.CodeCeremonyInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := e.invitedPasskeyFinish(t, nil, nil)
		r.Header.Set(CeremonyHeader, "not-a-ceremony")
		return r
	}}
	out[scenarioKey{route, access.CodeNotDiscoverable}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, func(b []byte) []byte { return notDiscoverable(t, b) }, nil)
	}}
	out[scenarioKey{route, access.CodeRegistrationFailed}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.invitedPasskeyFinish(t, func([]byte) []byte { return []byte(`{}`) }, nil)
	}}
}

// The finish answers the session and its cookie, as the invite's password does.
func TestRouteAuthInviteAcceptPasskey(t *testing.T) {
	e := newEnv(t, passkeys)
	r := e.invitedPasskeyFinish(t, nil, nil)
	w := do(e.route(t, "authInviteAcceptPasskeyFinish"), r)
	got := decoded[SignedInResponse](t, e, w, http.StatusOK)
	e.checkSignedIn(t, w, &got, "invitee@home")
	if u := e.user(t, "invitee@home"); u.May(access.RightUsers) || !u.PasswordHash.IsZero() {
		t.Errorf("rights %s, password set %t; want the invite's rights and no password", u.Rights, !u.PasswordHash.IsZero())
	}
}
