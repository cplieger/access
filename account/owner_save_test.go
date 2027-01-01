package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// The standard's rule 1.4 "inside the change that commits it": a save that
// waited for the store asks again who makes it, through its own transaction.
func TestRequireRightIn(t *testing.T) {
	t.Parallel()
	tooOld := func(err error) bool {
		e, ok := access.ErrorFor(err)
		return errors.Is(err, access.ErrRecentAuthRequired) && ok && e.Reason == "full_sign_in"
	}
	noOwner := func(err error) bool {
		re, ok := errors.AsType[*account.RightError](err)
		return ok && re.Right == access.RightOwner
	}
	is := func(want error) func(error) bool { return func(err error) bool { return errors.Is(err, want) } }
	type world struct {
		*pwFixture
		u *access.User
	}
	change := func(edit func(*access.User)) func(*testing.T, world, account.Tx, *access.Principal) {
		return func(t *testing.T, w world, tx account.Tx, _ *access.Principal) {
			t.Helper()
			u, _, err := tx.UserByID(t.Context(), w.u.ID)
			if err != nil {
				t.Fatalf("UserByID: %v", err)
			}
			edit(u)
			if err := tx.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}
	}
	for name, tc := range map[string]struct {
		signedIn time.Duration // ago
		before   func(*testing.T, world, account.Tx, *access.Principal)
		want     func(error) bool
	}{
		"an_owner":           {},
		"signed_in_long_ago": {signedIn: time.Hour, want: tooOld},
		"no_longer_an_owner": {before: change(func(u *access.User) { u.Owner = false }), want: noOwner},
		"disabled_meanwhile": {before: change(func(u *access.User) { u.Enabled = false }), want: tooOld},
		"signed_out_meanwhile": {before: func(t *testing.T, w world, tx account.Tx, p *access.Principal) {
			if err := tx.DeleteSession(t.Context(), access.SessionRef{ID: p.SessionID, UserID: w.u.ID}); err != nil {
				t.Fatalf("DeleteSession: %v", err)
			}
		}, want: tooOld},
		"over_plain_http": {before: func(_ *testing.T, _ world, _ account.Tx, p *access.Principal) { p.Secure = false }, want: is(access.ErrHTTPSRequired)},
		"an_api_key": {before: func(t *testing.T, w world, _ account.Tx, p *access.Principal) {
			*p = w.keyPrincipal(t, w.u, "read")
		}, want: noOwner},
		"the_bypass": {before: func(t *testing.T, w world, _ account.Tx, p *access.Principal) {
			*p = w.bypassPrincipal(t)
		}, want: is(account.ErrSessionRequired)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			w := world{p, mustOwner(t, p.mem, "root@home")}
			mustOwner(t, p.mem, "second@home")
			pr := p.sessionPrincipal(t, w.u, time.Now().Add(-tc.signedIn))
			if name == "an_api_key" || name == "the_bypass" {
				tc.before(t, w, nil, &pr)
				tc.before = nil
			}
			var got error
			undo := errors.New("the test's end")
			if err := p.mem.Update(t.Context(), func(tx account.Tx) error {
				if tc.before != nil {
					tc.before(t, w, tx, &pr)
				}
				got = p.svc.RequireRightIn(t.Context(), tx, pr, access.RightOwner)
				return undo
			}); !errors.Is(err, undo) {
				t.Fatalf("Update = %v", err)
			}
			if tc.want == nil && got != nil || tc.want != nil && !tc.want(got) {
				t.Errorf("RequireRightIn = %v", got)
			}
		})
	}
	t.Run("somebody_with_every_right", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		mustOwner(t, p.mem, "root@home")
		pr := p.sessionPrincipal(t, mustUser(t, p.mem, "kim@home", adminRights), time.Now())
		if err := p.svc.RequireRightIn(t.Context(), p.mem, pr, access.RightOwner); !noOwner(err) {
			t.Errorf("RequireRightIn = %v, want the owner's right missing", err)
		}
	})
}

// What a new address or another provider takes from people, counted before the
// save: a passkey works for one relying party alone (WebAuthn L3, RP ID), and a
// link for its issuer alone.
func TestRulesImpact(t *testing.T) {
	t.Parallel()
	const elsewhere = "notes.example"
	in := func(rp, issuer string) account.Rules { return countedUnder{RPID: rp, OIDCIssuer: issuer}.rules() }
	p := newPW(t, pwOptions{rules: func() account.Rules { return in(rpID, usableIssuer) }})
	add := func(name string, password bool, rps ...string) *access.User {
		h := p.hasher
		if !password {
			h = nil
		}
		u := passwordUser(t, p.mem, h, name, goodPassword)
		for _, rp := range rps {
			addPasskey(t, p.mem, u, rp)
		}
		return u
	}
	unreached := func(issuer string) account.Rules {
		r := in(rpID, "")
		r.OIDC = oidc.Unreached(&oidc.Config{IssuerURL: issuer, Name: "Authentik"})
		return r
	}
	add("passkeys-alone@home", false, rpID, rpID)
	add("both@home", true, rpID)
	add("older-address@home", false, elsewhere)
	add("moved-already@home", false, rpID, elsewhere)
	linkUser(t, p.mem, add("linked@home", false), usableIssuer)
	off := add("switched-off@home", false, rpID)
	off.Enabled = false
	if err := p.mem.UpdateUser(t.Context(), off); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	for name, tc := range map[string]struct {
		next account.Rules
		want account.RulesImpact
	}{
		"nothing_changes":  {next: in(rpID, usableIssuer)},
		"another_address":  {next: in(elsewhere, usableIssuer), want: account.RulesImpact{Passkeys: 4, LockedOut: 1}},
		"no_address":       {next: in("", usableIssuer), want: account.RulesImpact{Passkeys: 4, LockedOut: 2}},
		"another_provider": {next: in(rpID, foreignIssuer), want: account.RulesImpact{LockedOut: 1}},
		"neither":          {next: in("", ""), want: account.RulesImpact{Passkeys: 4, LockedOut: 3}},
		"not_reached_yet":  {next: unreached(usableIssuer)},
		"another_not_yet":  {next: unreached(foreignIssuer), want: account.RulesImpact{LockedOut: 1}},
	} {
		got, err := p.svc.RulesImpact(t.Context(), p.mem, tc.next)
		if err != nil || got != tc.want {
			t.Errorf("%s: RulesImpact = %+v, %v; want %+v", name, got, err, tc.want)
		}
	}
	// A provider that is down now is one the linked have: another in its place
	// takes their way in, and one more outage does not.
	down := in(rpID, "")
	down.OIDC = oidc.Method(nil)
	q := newPW(t, pwOptions{rules: func() account.Rules { return down }})
	linkUser(t, q.mem, passwordUser(t, q.mem, nil, "linked@home", goodPassword), usableIssuer)
	for name, tc := range map[string]struct {
		next account.Rules
		want account.RulesImpact
	}{
		"it_stays_down":    {next: down},
		"it_comes_back":    {next: in(rpID, usableIssuer)},
		"another_provider": {next: in(rpID, foreignIssuer), want: account.RulesImpact{LockedOut: 1}},
		"none":             {next: in(rpID, ""), want: account.RulesImpact{LockedOut: 1}},
		"another_not_yet":  {next: unreached(foreignIssuer), want: account.RulesImpact{LockedOut: 1}},
	} {
		if got, err := q.svc.RulesImpact(t.Context(), q.mem, tc.next); err != nil || got != tc.want {
			t.Errorf("while the provider is down, %s: RulesImpact = %+v, %v; want %+v", name, got, err, tc.want)
		}
	}
	bad := in(rpID, usableIssuer)
	bad.RecentAuth = time.Second
	if _, err := p.svc.RulesImpact(t.Context(), p.mem, bad); !errors.Is(err, account.ErrRulesInvalid) {
		t.Errorf("RulesImpact of invalid rules = %v, want ErrRulesInvalid", err)
	}
}
