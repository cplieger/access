package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// attemptsInSequence is the pending cookies two provider sign-ins in one
// browser leave in turn, made by next: the first, which a stale page still
// shows, and the second, which the browser now holds. It fails unless each
// names its own attempt.
func attemptsInSequence(t *testing.T, s *account.Service, next func() *http.Cookie) (first, second *http.Cookie) {
	t.Helper()
	first, second = next(), next()
	a, b := account.AttemptOf(s, first), account.AttemptOf(s, second)
	if a == "" || b == "" || a == b {
		t.Fatalf("attempts %q then %q, want two distinct ones", a, b)
	}
	return first, second
}

// TestPendingWriteNamesItsAttempt: OWASP Transaction Authorization Cheat
// Sheet ("what you see is what you sign") and the standard's rule 1.11 (the
// intended account). Each write on a pending identity names the attempt
// the page read; one naming an attempt the cookie no longer holds, or none,
// is ErrNotFound before any other check, keeping the newer attempt's cookie
// and writing nothing, and the current attempt's name is accepted.
func TestPendingWriteNamesItsAttempt(t *testing.T) {
	t.Parallel()
	// refusedKept fails unless err is ErrNotFound with the pending cookie
	// left as it was on rec.
	refusedKept := func(t *testing.T, s *account.Service, what string, rec *httptest.ResponseRecorder, err error) {
		t.Helper()
		if !errors.Is(err, account.ErrNotFound) {
			t.Errorf("%s = %v, want ErrNotFound", what, err)
		}
		if c := pendingCookieOf(s, rec); c != nil {
			t.Errorf("%s set the pending cookie %v, want the newer attempt's kept", what, c)
		}
	}
	t.Run("confirm_start", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-n"), pwOptions{})
		first, second := attemptsInSequence(t, f.svc, func() *http.Cookie { return notLinked(t, f.svc, localClient, f.signInFlow(t)) })
		for name, attempt := range map[string]account.PendingAttempt{"stale": account.AttemptOf(f.svc, first), "none": ""} {
			rec := httptest.NewRecorder()
			r := startRequest(t)
			r.AddCookie(second)
			_, err := f.svc.OIDCStartConfirm(startClient, rec, r, attempt)
			refusedKept(t, f.svc, "a confirm of the "+name+" attempt", rec, err)
			if got := rec.Result().Cookies(); len(got) != 0 {
				t.Errorf("a confirm of the %s attempt set %v, want no flow begun", name, got)
			}
		}
		r := startRequest(t)
		r.AddCookie(second)
		if url, err := f.svc.OIDCStartConfirm(startClient, httptest.NewRecorder(), r, account.AttemptOf(f.svc, second)); err != nil || url == "" {
			t.Errorf("a confirm of the current attempt = %q, %v; want the provider URL", url, err)
		}
	})
	t.Run("create", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-c"), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root@home")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPEmail, goodPassword)
		first, second := attemptsInSequence(t, f.svc, func() *http.Cookie { return notLinked(t, f.svc, localClient, f.signInFlow(t)) })
		for name, attempt := range map[string]account.PendingAttempt{"stale": account.AttemptOf(f.svc, first), "none": ""} {
			rec := httptest.NewRecorder()
			_, err := f.svc.CreatePendingOIDC(t.Context(), localClient, rec, pendingRequest(t.Context(), second), attempt, "carol@home")
			refusedKept(t, f.svc, "a creation from the "+name+" attempt", rec, err)
			if _, found, err := f.mem.UserByUsername(t.Context(), "carol@home"); err != nil || found {
				t.Fatalf("carol stored %t, %v after the %s attempt; want no account", found, err, name)
			}
		}
		in, err := f.svc.CreatePendingOIDC(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), second), account.AttemptOf(f.svc, second), "carol@home")
		if err != nil || in.User == nil || in.User.OIDC != f.rig.identity() {
			t.Errorf("a creation from the current attempt = %+v, %v; want carol linked", in.User, err)
		}
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-k"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		first, second := attemptsInSequence(t, f.svc, func() *http.Cookie {
			return f.confirmedAs(t, notLinked(t, f.svc, presenting(localClient, pr), f.signInFlow(t)), pr)
		})
		for name, attempt := range map[string]account.PendingAttempt{"stale": account.AttemptOf(f.svc, first), "none": ""} {
			rec := httptest.NewRecorder()
			_, _, err := f.svc.LinkPendingOIDC(t.Context(), localClient, pr, rec, pendingRequest(t.Context(), second), attempt)
			refusedKept(t, f.svc, "a link of the "+name+" attempt", rec, err)
			requireUnlinked(t, f, alice)
		}
		if _, _, err := f.svc.LinkPendingOIDC(t.Context(), localClient, pr, httptest.NewRecorder(), pendingRequest(t.Context(), second), account.AttemptOf(f.svc, second)); err != nil {
			t.Fatalf("a link of the current attempt = %v", err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != f.rig.identity() {
			t.Errorf("alice's link = %+v, want %+v", got, f.rig.identity())
		}
	})
	t.Run("admin_link", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password
		first, second := attemptsInSequence(t, f.svc, func() *http.Cookie { return f.confirmed(t, notLinked(t, f.svc, localClient, f.signInFlow(t))) })
		hashes := len(f.counted.verified())
		for name, attempt := range map[string]account.PendingAttempt{"stale": account.AttemptOf(f.svc, first), "none": ""} {
			rec := httptest.NewRecorder()
			_, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, rec, pendingRequest(t.Context(), second), attempt, "alice@home", secret)
			refusedKept(t, f.svc, "an admin link of the "+name+" attempt", rec, err)
		}
		if n := len(f.counted.verified()) - hashes; n != 0 {
			t.Errorf("the refusals computed %d hashes, want none", n)
		}
		requireUnlinked(t, f, alice)
		if _, held := tempRecord(t, f.mem, alice.ID); !held {
			t.Fatal("a refused admin link spent alice's temporary password")
		}
		in, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), second), account.AttemptOf(f.svc, second), "alice@home", secret)
		if err != nil || in.User == nil || in.User.ID != alice.ID {
			t.Errorf("an admin link of the current attempt = %+v, %v; want alice signed in", in.User, err)
		}
	})
}

// TestPendingWithoutAttemptReadsAsAbsent: a pending cookie that names no
// attempt, as an earlier release sealed it, reads as no pending identity
// (ErrNotFound), so no write can act on an identity no page could name.
func TestPendingWithoutAttemptReadsAsAbsent(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t, rigFor(t, "subject-e"), pwOptions{rules: provisioningOn()})
	mustOwner(t, f.mem, "root@home")
	pending := account.PendingCookieWithout(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true, Fresh: true}, "attempt")
	if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), pending)); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("the pending read = %v, want ErrNotFound", err)
	}
	if _, _, err := createPending(t, f.svc, localClient, pending, "carol@home"); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("a creation naming no attempt = %v, want ErrNotFound", err)
	}
	if _, found, err := f.mem.UserByUsername(t.Context(), "carol@home"); err != nil || found {
		t.Errorf("carol stored %t, %v; want no account", found, err)
	}
}

// TestPendingAttemptAcrossConfirm: a confirm renews the same attempt's
// proof, so the page that read it may still write with it (OWASP
// Transaction Authorization Cheat Sheet); the view answers the attempt as
// 128 random bits in unpadded base64url (RFC 4648 §5).
func TestPendingAttemptAcrossConfirm(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t, rigFor(t, "subject-r"), pwOptions{})
	pending := notLinked(t, f.svc, localClient, f.signInFlow(t))
	read := pendingView(t, f.svc, localClient, pending).Attempt
	if len(read) != 22 || read != account.AttemptOf(f.svc, pending) {
		t.Fatalf("the view's attempt %q, want the cookie's, 22 base64url characters", read)
	}
	renewed := f.confirmed(t, pending)
	if got := pendingView(t, f.svc, localClient, renewed); got.Attempt != read || !got.Fresh {
		t.Errorf("after the confirm the view is %+v, want attempt %q kept and the proof fresh", got, read)
	}
}
