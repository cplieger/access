package account_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// unconfirmed is an oidcFixture whose rig signs in subject-y, alice holding
// a password, and the pending cookie a sign-in for subject-y left, not
// confirmed.
func unconfirmed(t *testing.T, o pwOptions, idp accesstest.IdPOptions) (*oidcFixture, *http.Cookie) {
	t.Helper()
	subject := "subject-y"
	idp.Subject = &subject
	f := newOIDCFixture(t, newOIDCRig(t, idp), o)
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	return f, notLinked(t, f.svc, localClient, f.signInFlow(t))
}

// unconfirmedIn is unconfirmed with alice signed in as pr and the sign-in
// run in pr's browser, so the pending cookie belongs to pr's session.
func unconfirmedIn(t *testing.T, o pwOptions, idp accesstest.IdPOptions) (*oidcFixture, *access.User, access.Principal, *http.Cookie) {
	t.Helper()
	subject := "subject-y"
	idp.Subject = &subject
	f := newOIDCFixture(t, newOIDCRig(t, idp), o)
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	pr, _ := f.signedInVia(t, u, access.MethodPassword)
	return f, u, pr, notLinked(t, f.svc, presenting(localClient, pr), f.signInFlow(t))
}

// linkFrom is LinkPendingOIDC of cookie from pr's session on f, and the
// pending cookie it left: cleared, or nil when it set none.
func linkFrom(t *testing.T, f *oidcFixture, pr access.Principal, cookie *http.Cookie) (*http.Cookie, error) {
	t.Helper()
	rec := httptest.NewRecorder()
	_, _, err := f.svc.LinkPendingOIDC(t.Context(), pr, rec, pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie))
	return pendingCookieOf(f.svc, rec), err
}

// requireStale fails unless cookie still opens on f, in a browser holding
// p's session (zero: signed out), with a proof that is not fresh.
func requireStale(t *testing.T, f *oidcFixture, p access.Principal, cookie *http.Cookie) {
	t.Helper()
	if v := pendingView(t, f.svc, presenting(localClient, p), cookie); v.Fresh {
		t.Errorf("pending view %+v, want the proof still not fresh", v)
	}
}

// TestOIDCConfirm: OpenID Connect Core 1.0 §2 (auth_time) and §3.1.2.1
// (prompt=login, max_age=0). A permanent link takes a proof the provider
// made by signing the person in again within RecentAuth; a sign-in's answer,
// which a provider may give from a session it opened days ago, never is one.
func TestOIDCConfirm(t *testing.T) {
	t.Parallel()
	staff := account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
	ops := account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"ops"}}
	t.Run("sign_in_record_not_fresh", func(t *testing.T) {
		t.Parallel()
		f, u, pr, cookie := unconfirmedIn(t, pwOptions{}, accesstest.IdPOptions{})
		requireStale(t, f, pr, cookie)
		events := len(f.events.all())
		left, err := linkFrom(t, f, pr, cookie)
		if !errors.Is(err, account.ErrConfirmRequired) || left != nil {
			t.Fatalf("LinkPendingOIDC = %v with pending cookie %v, want ErrConfirmRequired and the cookie kept", err, left)
		}
		if got := storedUser(t, f.mem, u.ID).OIDC; !got.IsZero() {
			t.Errorf("stored link %+v, want none", got)
		}
		if n := len(f.events.all()) - events; n != 0 {
			t.Errorf("%d events after the refusal, want none", n)
		}
	})
	t.Run("admin_link_not_fresh", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{limiter: ipLimit(1)}, nil)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
		if err := f.adminLink(t, localClient, cookie, "alice", secret); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("LinkPendingOIDCByAdmin = %v, want ErrConfirmRequired", err)
		}
		if n := len(f.counted.verified()); n != 0 {
			t.Errorf("%d derivations, want none before a fresh proof", n)
		}
		if _, held, err := f.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !held {
			t.Fatalf("temporary password held %t, %v; want it kept", held, err)
		}
		requireUnlinked(t, f, alice)
		// The refusal counted no attempt: the IP's one attempt still links.
		if err := f.adminLink(t, localClient, f.confirmedAs(t, cookie, access.Principal{}), "alice", secret); err != nil {
			t.Fatalf("LinkPendingOIDCByAdmin after the confirm = %v, want linked", err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != f.rig.identity() {
			t.Errorf("stored link %+v, want %+v", got, f.rig.identity())
		}
	})
	t.Run("confirm_links", func(t *testing.T) {
		t.Parallel()
		f, u, pr, cookie := unconfirmedIn(t, pwOptions{}, accesstest.IdPOptions{})
		out, renewed, err := finishPending(t, f.svc, presenting(localClient, pr), f.rig.confirmFlowAs(t, f.svc, cookie, pr))
		if err != nil || out.Kind != account.OutcomeConfirmed || renewed == nil || renewed.MaxAge != 600 {
			t.Fatalf("the confirm's OIDCFinish = %+v, %v, pending cookie %v; want Confirmed and a renewed 10-minute cookie", out, err, renewed)
		}
		if out.SignedIn.User != nil || !out.Issued.Token.IsZero() || out.Redirect != "/" {
			t.Errorf("the confirm's outcome %+v signs in or redirects, want neither", out)
		}
		members := account.PendingMembers(t, f.svc, renewed)
		var forced bool
		if err := json.Unmarshal(members["forced"], &forced); err != nil || !forced || members["auth_time"] == nil {
			t.Errorf("renewed members %s, want forced true and the confirm's auth_time", members)
		}
		if v := pendingView(t, f.svc, presenting(localClient, pr), renewed); !v.Fresh || v.Issuer != oidcIssuer {
			t.Errorf("pending view %+v, want the identity fresh", v)
		}
		if left, err := linkFrom(t, f, pr, renewed); err != nil || left == nil || left.MaxAge >= 0 {
			t.Fatalf("LinkPendingOIDC of the confirmed identity = %v, pending cookie %v; want linked and the cookie cleared", err, left)
		}
		if got := storedUser(t, f.mem, u.ID).OIDC; got != f.rig.identity() {
			t.Errorf("stored link %+v, want %+v", got, f.rig.identity())
		}
	})
	t.Run("other_provider_account", func(t *testing.T) {
		t.Parallel()
		f, cookie := unconfirmed(t, pwOptions{}, accesstest.IdPOptions{})
		*f.rig = *rigFor(t, "subject-z")
		out, renewed, err := finishPending(t, f.svc, localClient, f.rig.confirmFlow(t, f.svc, cookie))
		if !errors.Is(err, account.ErrInvalidCredentials) || renewed != nil {
			t.Fatalf("a confirm proving subject-z = %+v, %v, pending cookie %v; want ErrInvalidCredentials and the cookie kept", out, err, renewed)
		}
		requireStale(t, f, access.Principal{}, cookie)
	})
	t.Run("pending_cookie_changed_since_the_start", func(t *testing.T) {
		t.Parallel()
		f, cookie := unconfirmed(t, pwOptions{}, accesstest.IdPOptions{})
		other := account.PendingCookie(t, f.svc, account.PendingState{Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: "subject-w"}})
		cb := f.rig.confirmCallback(t, f.svc, cookie)
		cb.r.AddCookie(other)
		if _, renewed, err := finishPending(t, f.svc, localClient, cb); !errors.Is(err, account.ErrNotFound) || renewed != nil {
			t.Fatalf("a confirm returning with another pending identity = %v, pending cookie %v; want ErrNotFound and the cookie kept", err, renewed)
		}
		requireStale(t, f, access.Principal{}, other)
	})
	// The confirm is bound to the identity it began for: a pending cookie
	// swapped for another identity, which the provider then proves, is
	// refused, not confirmed in its place.
	t.Run("pending_identity_swapped_and_proved", func(t *testing.T) {
		t.Parallel()
		f, cookie := unconfirmed(t, pwOptions{}, accesstest.IdPOptions{})
		*f.rig = *rigFor(t, "subject-w")
		swapped := account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity()})
		cb := f.rig.confirmCallback(t, f.svc, cookie)
		cb.r.AddCookie(swapped)
		if _, renewed, err := finishPending(t, f.svc, localClient, cb); !errors.Is(err, account.ErrNotFound) || renewed != nil {
			t.Fatalf("a confirm begun for subject-y proving the swapped-in subject-w = %v, pending cookie %v; want ErrNotFound and the cookie kept", err, renewed)
		}
		requireStale(t, f, access.Principal{}, swapped)
	})
	// The confirm seals the claims the rules name when it runs, so a
	// creation the callback's claims could not decide goes through after it.
	t.Run("confirm_carries_current_claims", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(account.Rules{Provisioning: account.Provisioning{Enabled: true}, SecondFactorOptional: true})
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: []string{"staff"}}), pwOptions{rules: live.get})
		mustOwner(t, f.mem, "root")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		live.edit(func(r *account.Rules) { r.OIDCAdmission = staff })
		if _, _, err := createPending(t, f.svc, localClient, cookie, "carol"); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("CreatePendingOIDC on claims the callback did not carry = %v, want ErrConfirmRequired", err)
		}
		in, _, err := createPending(t, f.svc, localClient, f.confirmed(t, cookie), "carol")
		if err != nil || in.User.Username != "carol" {
			t.Fatalf("CreatePendingOIDC after the confirm = %+v, %v; want carol created", in.User, err)
		}
	})
	t.Run("pending_cookie_gone_at_the_callback", func(t *testing.T) {
		t.Parallel()
		f, cookie := unconfirmed(t, pwOptions{}, accesstest.IdPOptions{})
		cb := f.rig.confirmCallback(t, f.svc, cookie)
		if _, renewed, err := finishPending(t, f.svc, localClient, cb); !errors.Is(err, account.ErrNotFound) || renewed != nil {
			t.Fatalf("a confirm returning with no pending cookie = %v, pending cookie %v; want ErrNotFound and none set", err, renewed)
		}
	})
	for name, idp := range map[string]accesstest.IdPOptions{
		"silent_answer":   {AuthTimeOffset: -2 * time.Minute},
		"no_auth_time":    {OmitAuthTime: true},
		"auth_time_ahead": {AuthTimeOffset: 6 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, cookie := unconfirmed(t, pwOptions{}, accesstest.IdPOptions{})
			subject := "subject-y"
			idp.Subject = &subject
			*f.rig = *newOIDCRig(t, idp)
			_, renewed, err := finishPending(t, f.svc, localClient, f.rig.confirmFlow(t, f.svc, cookie))
			want := access.ErrOIDCStaleAuthentication
			if name == "auth_time_ahead" {
				want = access.ErrOIDCTokenInvalid
			}
			if !errors.Is(err, want) || renewed != nil {
				t.Fatalf("the confirm's OIDCFinish = %v, pending cookie %v; want %v and the cookie kept", err, renewed, want)
			}
			requireStale(t, f, access.Principal{}, cookie)
		})
	}
	t.Run("freshness_window", func(t *testing.T) {
		t.Parallel()
		f, _, pr, _ := unconfirmedIn(t, pwOptions{rules: rulesWith(func(r *account.Rules) { r.RecentAuth = 10 * time.Minute })}, accesstest.IdPOptions{})
		id := f.rig.identity()
		for name, tc := range map[string]struct {
			st    account.PendingState
			fresh bool
		}{
			"within_recent_auth":     {st: account.PendingState{Forced: true, AuthTime: time.Now().Add(-9 * time.Minute)}, fresh: true},
			"past_recent_auth":       {st: account.PendingState{Forced: true, AuthTime: time.Now().Add(-11 * time.Minute)}},
			"no_auth_time":           {st: account.PendingState{Forced: true}},
			"recent_but_not_forced":  {st: account.PendingState{AuthTime: time.Now()}},
			"forced_now_from_export": {st: account.PendingState{Fresh: true}, fresh: true},
		} {
			tc.st.Identity, tc.st.Session = id, pr.SessionTokenHash()
			cookie := account.PendingCookie(t, f.svc, tc.st)
			if v := pendingView(t, f.svc, presenting(localClient, pr), cookie); v.Fresh != tc.fresh {
				t.Errorf("%s: pending view Fresh %t, want %t", name, v.Fresh, tc.fresh)
			}
			if tc.fresh {
				continue
			}
			if _, err := linkFrom(t, f, pr, cookie); !errors.Is(err, account.ErrConfirmRequired) {
				t.Errorf("%s: LinkPendingOIDC = %v, want ErrConfirmRequired", name, err)
			}
		}
	})
	// An auth_time ahead of the callback, inside the token's skew, counts as
	// the callback's time, so the window ends RecentAuth after the callback.
	t.Run("auth_time_ahead_counts_as_the_callback", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock(time.Now())
		o := pwOptions{
			rules: rulesWith(func(r *account.Rules) { r.RecentAuth = 2 * time.Minute }),
			edit:  func(c *account.Config) { c.Now = clock.now },
		}
		subject := "subject-y"
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, AuthTimeOffset: 4 * time.Minute}), o)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		// The session signs in at the link's instant, so only the proof's
		// window decides the link.
		start, later := clock.now(), clock.now().Add(2*time.Minute+time.Second)
		pr, _ := f.principalOf(t, &access.Session{
			ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword,
			CreatedAt: start, LastActivity: start, AuthTime: later,
		})
		cookie := notLinked(t, f.svc, presenting(localClient, pr), f.signInFlow(t))
		renewed := f.confirmedAs(t, cookie, pr)
		if v := pendingView(t, f.svc, presenting(localClient, pr), renewed); !v.Fresh {
			t.Fatalf("pending view at the callback %+v, want the proof fresh", v)
		}
		clock.set(later)
		requireStale(t, f, pr, renewed)
		rec := httptest.NewRecorder()
		if _, _, err := f.svc.LinkPendingOIDC(t.Context(), pr, rec, pendingRequest(t.Context(), renewed), account.AttemptOf(f.svc, renewed)); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("LinkPendingOIDC once RecentAuth passed since the callback = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, u)
	})
	t.Run("admission_changed_after_the_confirm", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(account.Rules{OIDCAdmission: staff, SecondFactorOptional: true})
		f, u, pr, cookie := unconfirmedIn(t, pwOptions{rules: live.get}, accesstest.IdPOptions{Groups: []string{"staff"}})
		renewed := f.confirmedAs(t, cookie, pr)
		live.edit(func(r *account.Rules) { r.OIDCAdmission = ops })
		if left, err := linkFrom(t, f, pr, renewed); !errors.Is(err, account.ErrNotAdmitted) || left == nil || left.MaxAge >= 0 {
			t.Fatalf("LinkPendingOIDC under a narrowed admission = %v, pending cookie %v; want ErrNotAdmitted and the cookie cleared", err, left)
		}
		requireUnlinked(t, f, u)
	})
	t.Run("confirm_not_admitted", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(account.Rules{OIDCAdmission: staff, SecondFactorOptional: true})
		f, cookie := unconfirmed(t, pwOptions{rules: live.get}, accesstest.IdPOptions{Groups: []string{"staff"}})
		live.edit(func(r *account.Rules) { r.OIDCAdmission = ops })
		_, cleared, err := finishPending(t, f.svc, localClient, f.rig.confirmFlow(t, f.svc, cookie))
		if !errors.Is(err, account.ErrNotAdmitted) || cleared == nil || cleared.MaxAge >= 0 {
			t.Fatalf("a confirm the admission refuses = %v, pending cookie %v; want ErrNotAdmitted and the cookie cleared", err, cleared)
		}
		refused := eventsOf(f.events, account.EventOIDCNotAdmitted)
		if len(refused) != 1 || refused[0].UserID != 0 {
			t.Errorf("not-admitted events %+v, want one naming no account", refused)
		}
	})
	// An invite's callback forced the provider sign-in, so in the browser
	// session it ran in its proof links with no confirm.
	t.Run("confirm_keeps_the_offer", func(t *testing.T) {
		t.Parallel()
		f, _, cookie := offerUnder(t, accesstest.IdPOptions{}, account.Rules{Provisioning: account.Provisioning{Enabled: true}, SecondFactorOptional: true})
		renewed := f.confirmed(t, cookie)
		if v := pendingView(t, f.svc, localClient, renewed); !v.CanCreate || v.SuggestedUsername != accesstest.DefaultIdPUsername+"_2" {
			t.Errorf("pending view %+v, want the offer and suggested name kept", v)
		}
		if _, _, err := createPending(t, f.svc, localClient, renewed, "carol"); err != nil {
			t.Fatalf("CreatePendingOIDC after the confirm = %v, want created", err)
		}
	})
}

// TestConfirmRenewsTheAttemptItBegan: a confirm renews the pending identity
// the page showed when it began, never one that replaced it meanwhile
// (OWASP Transaction Authorization Cheat Sheet, "what you see is what you
// sign"): a newer attempt for the same identity is not renewed by the older
// confirm's callback, which answers ErrNotFound and keeps the newer cookie,
// and the newer attempt's own confirm renews it under its own name.
func TestConfirmRenewsTheAttemptItBegan(t *testing.T) {
	t.Parallel()
	f, older := unconfirmed(t, pwOptions{}, accesstest.IdPOptions{})
	cb := f.rig.confirmCallback(t, f.svc, older)
	newer := notLinked(t, f.svc, localClient, f.signInFlow(t))
	if account.AttemptOf(f.svc, newer) == account.AttemptOf(f.svc, older) {
		t.Fatalf("the second sign-in kept attempt %q, want a new one", account.AttemptOf(f.svc, older))
	}
	cb.r.AddCookie(newer)
	if out, renewed, err := finishPending(t, f.svc, localClient, cb); !errors.Is(err, account.ErrNotFound) || renewed != nil {
		t.Fatalf("the older attempt's confirm callback = %+v, %v, pending cookie %v; want ErrNotFound and the newer cookie kept", out, err, renewed)
	}
	requireStale(t, f, access.Principal{}, newer)
	renewed := f.confirmed(t, newer)
	if got, want := account.AttemptOf(f.svc, renewed), account.AttemptOf(f.svc, newer); got != want {
		t.Errorf("the newer attempt's confirm renewed attempt %q, want %q", got, want)
	}
	if v := pendingView(t, f.svc, localClient, renewed); !v.Fresh {
		t.Errorf("pending view %+v, want the newer attempt fresh", v)
	}
}

// TestOIDCStartConfirmRefusals: the confirm's start is admitted as the
// sign-in start is, then needs a pending identity of the configured
// provider; each refusal sets no flow cookie.
func TestOIDCStartConfirmRefusals(t *testing.T) {
	t.Parallel()
	start := func(t *testing.T, s *account.Service, c account.Client, pending *http.Cookie) (*httptest.ResponseRecorder, error) {
		t.Helper()
		rec := httptest.NewRecorder()
		r := startRequest(t)
		if pending != nil {
			r.AddCookie(pending)
		}
		_, err := s.OIDCStartConfirm(c, rec, r, account.AttemptIn(s, r))
		return rec, err
	}
	noFlow := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge >= 0 {
				t.Errorf("a refused start set the cookie %s", c.Name)
			}
		}
	}
	t.Run("no_pending_identity", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{})
		rec, err := start(t, f.svc, localClient, nil)
		if !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("OIDCStartConfirm = %v, want ErrNotFound", err)
		}
		noFlow(t, rec)
	})
	t.Run("another_provider", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{})
		cookie := account.PendingCookie(t, f.svc, account.PendingState{Identity: access.OIDCIdentity{Issuer: "https://old.example.com", Subject: "subject-y"}})
		rec, err := start(t, f.svc, localClient, cookie)
		if !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("OIDCStartConfirm = %v, want ErrNotFound", err)
		}
		if c := pendingCookieOf(f.svc, rec); c == nil || c.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want another provider's cleared", c)
		}
	})
	t.Run("plain", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{})
		plain := localClient
		plain.Secure = false
		rec, err := start(t, f.svc, plain, pendingOf(t, f.svc, f.rig.identity()))
		if !errors.Is(err, access.ErrHTTPSRequired) {
			t.Fatalf("OIDCStartConfirm over plain HTTP = %v, want ErrHTTPSRequired", err)
		}
		noFlow(t, rec)
	})
	t.Run("single_sign_on_off", func(t *testing.T) {
		t.Parallel()
		f, limiter := admitFixture(t, nil)
		rec, err := start(t, f.svc, localClient, nil)
		if !errors.Is(err, account.ErrOIDCUnavailable) {
			t.Fatalf("OIDCStartConfirm with single sign-on off = %v, want ErrOIDCUnavailable", err)
		}
		noFlow(t, rec)
		requireUncharged(t, limiter, localClient)
	})
	t.Run("request_limit", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{limiter: func(c *ratelimit.Config) { c.Request = ratelimit.Rate{Limit: 1, Window: time.Hour} }})
		cookie := pendingOf(t, f.svc, f.rig.identity())
		if _, err := start(t, f.svc, localClient, cookie); err != nil {
			t.Fatalf("the first OIDCStartConfirm = %v, want begun", err)
		}
		rec, err := start(t, f.svc, localClient, cookie)
		if !errors.Is(err, ratelimit.ErrRefused) {
			t.Fatalf("the second OIDCStartConfirm = %v, want the request limit", err)
		}
		noFlow(t, rec)
	})
}
