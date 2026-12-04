package account_test

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// offerFixture is an oidcFixture with provisioning on, an owner stored so
// a creation may run, and an offer cookie for the rig's identity.
func offerFixture(t *testing.T) (*oidcFixture, *http.Cookie) {
	t.Helper()
	f := newOIDCFixture(t, rigFor(t, "subject-o"), pwOptions{rules: provisioningOn()})
	mustOwner(t, f.mem, "root")
	return f, account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true})
}

// requireAttemptEnded fails unless err is the refusal of a pending cookie whose
// attempt ended, with the cookie cleared on left.
func requireAttemptEnded(t *testing.T, what string, left *http.Cookie, err error) {
	t.Helper()
	if !errors.Is(err, account.ErrNotFound) {
		t.Errorf("%s = %v, want ErrNotFound", what, err)
	}
	if left == nil || left.MaxAge >= 0 {
		t.Errorf("%s left the pending cookie %v, want it cleared", what, left)
	}
}

// TestPendingAttemptBound: RFC 9700 §4.7 (a response bound to the user
// agent session that made the request) and OpenID Connect Core 1.0 §3.1.2.1.
// A pending identity has one live attempt, which a newer callback or confirm
// supersedes, a denial ends and a link or creation consumes; its cookie is
// bound to the provider's client, and a confirm's proof to the submit it was
// made for.
func TestPendingAttemptBound(t *testing.T) {
	t.Parallel()
	t.Run("shared_browser", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		bob := passwordUser(t, f.mem, f.hasher, "bob", bobPassword)
		prAlice, _ := f.signedInVia(t, alice, access.MethodPassword)
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forLink, prAlice)
		if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: prAlice.SessionID, UserID: alice.ID}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		prBob, _ := f.signedInVia(t, bob, access.MethodPassword)
		if left, err := linkFrom(t, f, prBob, renewed); !errors.Is(err, account.ErrConfirmRequired) || left != nil {
			t.Fatalf("bob's link of alice's confirmed identity = %v, pending cookie %v; want ErrConfirmRequired and the cookie kept", err, left)
		}
		requireUnlinked(t, f, bob)
		requireUnlinked(t, f, alice)
	})
	t.Run("another_session_of_the_user", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		first, _ := f.signedInVia(t, alice, access.MethodPassword)
		second, _ := f.signedInVia(t, alice, access.MethodPassword)
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forLink, first)
		if _, err := linkFrom(t, f, second, renewed); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("a link from another session = %v, want ErrConfirmRequired", err)
		}
		if _, err := linkFrom(t, f, first, renewed); err != nil {
			t.Fatalf("the link from the session that confirmed = %v, want linked", err)
		}
	})
	t.Run("link_with_an_admin_link_proof", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forAdminLink("alice"), access.Principal{})
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		if _, err := linkFrom(t, f, pr, renewed); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("a link with an admin link's proof = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, alice)
	})
	t.Run("admin_link_with_a_link_proof", func(t *testing.T) {
		t.Parallel()
		f, root, alice := adminLinkFixture(t, pwOptions{}, nil)
		secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
		pr, _ := f.signedInVia(t, root, access.MethodPassword)
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forLink, pr)
		hashes := len(f.counted.verified())
		if err := f.adminLink(t, localClient, renewed, "alice", secret); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("an admin link with a link's proof = %v, want ErrConfirmRequired", err)
		}
		if n := len(f.counted.verified()) - hashes; n != 0 {
			t.Errorf("the refusal computed %d hashes, want none before a proof confirmed for an admin link", n)
		}
		requireUnlinked(t, f, alice)
		if _, held := tempRecord(t, f.mem, alice.ID); !held {
			t.Error("the temporary password was spent by a refused admin link")
		}
	})
	t.Run("admin_link_issue_replaced", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forAdminLink("alice"), access.Principal{})
		secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
		if err := f.adminLink(t, localClient, renewed, "alice", secret); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("an admin link confirmed for the replaced issue = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, alice)
		if _, held := tempRecord(t, f.mem, alice.ID); !held {
			t.Error("the new temporary password was spent by a refused admin link")
		}
	})
	t.Run("replay_after_admin_link", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forAdminLink("alice"), access.Principal{})
		first := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		renewed = f.confirmedAs(t, renewed, forAdminLink("alice"), access.Principal{})
		if err := f.adminLink(t, localClient, renewed, "alice", first.Password.Reveal()); err != nil {
			t.Fatalf("LinkPendingOIDCByAdmin = %v, want linked", err)
		}
		if err := f.svc.AdminUnlinkOIDC(t.Context(), socket, alice.ID); err != nil {
			t.Fatalf("AdminUnlinkOIDC = %v", err)
		}
		again := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		rec := httptest.NewRecorder()
		_, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, rec, pendingRequest(t.Context(), renewed), "alice", again.Password)
		if !errors.Is(err, account.ErrNotFound) && !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("a replay of the consumed admin-link cookie = %v, want it refused", err)
		}
		requireUnlinked(t, f, alice)
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), renewed)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of the consumed admin-link cookie = %v, want ErrNotFound", err)
		}
	})
	t.Run("admin_link_to_another_name", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		bob := passwordUser(t, f.mem, f.hasher, "bob", bobPassword)
		issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		secret := issueFor(t, f, socket, bob, account.TemporaryPasswordOptions{}).Password.Reveal()
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forAdminLink("alice"), access.Principal{})
		if err := f.adminLink(t, localClient, renewed, "bob", secret); !errors.Is(err, account.ErrConfirmRequired) {
			t.Fatalf("an admin link to bob confirmed for alice = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, bob)
	})
	// A creation needs no confirm, so it takes a proof of any intent.
	for name, confirm := range map[string]func(t *testing.T, f *oidcFixture, cookie *http.Cookie) *http.Cookie{
		"create_unconfirmed": func(_ *testing.T, _ *oidcFixture, cookie *http.Cookie) *http.Cookie { return cookie },
		"create_after_create": func(t *testing.T, f *oidcFixture, cookie *http.Cookie) *http.Cookie {
			return f.confirmed(t, cookie)
		},
		"create_after_link": func(t *testing.T, f *oidcFixture, cookie *http.Cookie) *http.Cookie {
			pr, _ := f.signedInVia(t, passwordUser(t, f.mem, f.hasher, "alice", goodPassword), access.MethodPassword)
			return f.confirmedAs(t, cookie, forLink, pr)
		},
		"create_after_admin_link": func(t *testing.T, f *oidcFixture, cookie *http.Cookie) *http.Cookie {
			return f.confirmedAs(t, cookie, forAdminLink("someone"), access.Principal{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, cookie := offerFixture(t)
			if in, _, err := createPending(t, f.svc, localClient, confirm(t, f, cookie), "picked"); err != nil || in.User.Username != "picked" {
				t.Fatalf("CreatePendingOIDC = %+v, %v; want picked created", in.User, err)
			}
		})
	}
	t.Run("replay_after_unlink", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		renewed := f.confirmedAs(t, notLinked(t, f.svc, localClient, f.signInFlow(t)), forLink, pr)
		rec := httptest.NewRecorder()
		is, _, err := f.svc.LinkPendingOIDC(t.Context(), pr, rec, pendingRequest(t.Context(), renewed))
		if err != nil {
			t.Fatalf("LinkPendingOIDC = %v", err)
		}
		pr = f.principal(t, is.Token)
		if err := f.svc.UnlinkOIDC(t.Context(), pr); err != nil {
			t.Fatalf("UnlinkOIDC = %v", err)
		}
		left, err := linkFrom(t, f, pr, renewed)
		requireAttemptEnded(t, "a replay of the consumed cookie after the unlink", left, err)
		requireUnlinked(t, f, alice)
	})
	t.Run("replay_after_deletion", func(t *testing.T) {
		t.Parallel()
		f, cookie := offerFixture(t)
		in, _, err := createPending(t, f.svc, localClient, cookie, "picked")
		if err != nil {
			t.Fatalf("CreatePendingOIDC = %v", err)
		}
		if err := f.mem.DeleteUser(t.Context(), in.User.ID); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		_, left, err := createPending(t, f.svc, localClient, cookie, "again")
		requireAttemptEnded(t, "a replay of the consumed cookie after the deletion", left, err)
		requireNoAccount(t, f)
	})
	t.Run("replay_after_denial", func(t *testing.T) {
		t.Parallel()
		staff := account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
		live := newLiveRules(account.Rules{OIDCAdmission: staff, Provisioning: account.Provisioning{Enabled: true}})
		f := newOIDCFixture(t, rigFor(t, "subject-o"), pwOptions{rules: live.get})
		mustOwner(t, f.mem, "root")
		cookie := account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true, Claims: map[string][]string{"groups": {"staff"}}})
		live.edit(func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"ops"} })
		if _, _, err := createPending(t, f.svc, localClient, cookie, "picked"); !errors.Is(err, account.ErrNotAdmitted) {
			t.Fatalf("CreatePendingOIDC under a narrowed admission = %v, want ErrNotAdmitted", err)
		}
		live.edit(func(r *account.Rules) { r.OIDCAdmission = staff })
		_, left, err := createPending(t, f.svc, localClient, cookie, "picked")
		requireAttemptEnded(t, "a replay of the denied cookie once admitted again", left, err)
		requireNoAccount(t, f)
	})
	t.Run("replay_after_a_newer_confirm", func(t *testing.T) {
		t.Parallel()
		f, cookie := offerFixture(t)
		renewed := f.confirmed(t, cookie)
		_, left, err := createPending(t, f.svc, localClient, cookie, "picked")
		requireAttemptEnded(t, "the cookie a newer confirm superseded", left, err)
		if _, _, err := createPending(t, f.svc, localClient, renewed, "picked"); err != nil {
			t.Fatalf("CreatePendingOIDC from the confirm's cookie = %v, want created", err)
		}
	})
	t.Run("replay_after_a_newer_callback", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		older := notLinked(t, f.svc, localClient, f.signInFlow(t))
		newer := notLinked(t, f.svc, localClient, f.signInFlow(t))
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), older)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of the older cookie = %v, want ErrNotFound", err)
		}
		pendingView(t, f.svc, localClient, newer)
	})
	t.Run("racing_confirms", func(t *testing.T) {
		t.Parallel()
		f, cookie := offerFixture(t)
		first := f.rig.confirmFlow(t, f.svc, cookie)
		second := f.rig.confirmFlow(t, f.svc, cookie)
		out, won, err := finishPending(t, f.svc, localClient, first)
		if err != nil || out.Kind != account.OutcomeConfirmed || won == nil {
			t.Fatalf("the first confirm's callback = %+v, %v, pending cookie %v; want Confirmed", out, err, won)
		}
		if _, lost, err := finishPending(t, f.svc, localClient, second); !errors.Is(err, account.ErrNotFound) || lost != nil {
			t.Fatalf("the second confirm's callback = %v, pending cookie %v; want ErrNotFound and no cookie", err, lost)
		}
		pendingView(t, f.svc, localClient, won)
	})
	t.Run("client_switch", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root")
		cookie := account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true})
		subject := "subject-a"
		*f.rig = *newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, ClientID: "client-b"})
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC under another client = %v, want ErrNotFound", err)
		}
		_, left, err := createPending(t, f.svc, localClient, cookie, "picked")
		requireAttemptEnded(t, "CreatePendingOIDC under another client", left, err)
		requireNoAccount(t, f)
	})
	t.Run("no_binding_restarts", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		cookie := account.UnboundPendingCookie(t, f.svc, f.rig.identity())
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of a cookie with no binding = %v, want ErrNotFound", err)
		}
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		left, err := linkFrom(t, f, pr, cookie)
		requireAttemptEnded(t, "LinkPendingOIDC of a cookie with no binding", left, err)
	})
	// A sign-in that provisions the identity and a direct link of it each
	// end the attempt an older not-linked callback left.
	t.Run("provisioned_at_sign_in", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root")
		taken := passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		if err := f.mem.DeleteUser(t.Context(), taken.ID); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		if out, err := f.complete(t, localClient, f.signInFlow(t)); err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("the provisioning sign-in = %+v, %v; want signed in", out, err)
		}
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of the cookie left before the provisioning = %v, want ErrNotFound", err)
		}
	})
	t.Run("linked_directly", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		if out, err := f.complete(t, localClient, f.sessionFlow(t, startLink, pr)); err != nil || out.Kind != account.OutcomeLinked {
			t.Fatalf("the direct link = %+v, %v; want linked", out, err)
		}
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of the cookie left before the direct link = %v, want ErrNotFound", err)
		}
	})
	t.Run("accepted_invite_at_callback", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		mustOwner(t, f.mem, "owner")
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		if out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil))); err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("the invite's callback = %+v, %v; want signed in", out, err)
		}
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of the cookie left before the invite = %v, want ErrNotFound", err)
		}
	})
	t.Run("replay_after_invite_creation", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		mustOwner(t, f.mem, "owner")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil)))
		if _, _, err := createPending(t, f.svc, localClient, cookie, "carol"); err != nil {
			t.Fatalf("CreatePendingOIDC of the invite = %v", err)
		}
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of the consumed invite cookie = %v, want ErrNotFound", err)
		}
	})
	// A denial at a callback ends the identity's attempt, so a copy of the
	// cookie kept from before reads as ended once admitted again.
	for name, deny := range map[string]func(t *testing.T, f *oidcFixture, cookie *http.Cookie) error{
		"denied_at_sign_in": func(t *testing.T, f *oidcFixture, _ *http.Cookie) error {
			_, err := f.complete(t, localClient, f.signInFlow(t))
			return err
		},
		"denied_at_confirm": func(t *testing.T, f *oidcFixture, cookie *http.Cookie) error {
			_, _, err := finishPending(t, f.svc, localClient, f.rig.confirmFlow(t, f.svc, cookie))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			staff := account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
			live := newLiveRules(account.Rules{OIDCAdmission: staff})
			subject := "subject-a"
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, Groups: []string{"staff"}}), pwOptions{rules: live.get})
			cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
			live.edit(func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"ops"} })
			if err := deny(t, f, cookie); !errors.Is(err, account.ErrNotAdmitted) {
				t.Fatalf("the callback under a narrowed admission = %v, want ErrNotAdmitted", err)
			}
			live.edit(func(r *account.Rules) { r.OIDCAdmission = staff })
			if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
				t.Errorf("PendingOIDC of the cookie kept from before the denial = %v, want ErrNotFound", err)
			}
		})
	}
	// The confirm seals the cookie it began from, so a newer cookie of the
	// same identity at the callback is refused, not confirmed in its place.
	t.Run("same_identity_swap", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		started := notLinked(t, f.svc, localClient, f.signInFlow(t))
		cb := f.rig.confirmCallback(t, f.svc, started)
		swapped := notLinked(t, f.svc, localClient, f.signInFlow(t))
		cb.r.AddCookie(swapped)
		if _, renewed, err := finishPending(t, f.svc, localClient, cb); !errors.Is(err, account.ErrInvalidCredentials) || renewed != nil {
			t.Fatalf("a confirm returning with another cookie of its identity = %v, pending cookie %v; want ErrInvalidCredentials and the cookie kept", err, renewed)
		}
		requireStale(t, f, swapped)
	})
}

// TestConfirmStartNoNameOracle: OWASP Authentication Cheat Sheet,
// "Authentication and Error Messages". An admin link's confirm start
// answers a name with a temporary password, a name with none and an
// unknown name alike: the same answer, the same store reads, cookies of one
// length and no hash.
func TestConfirmStartNoNameOracle(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f, _, alice := adminLinkFixture(t, pwOptions{store: fs}, nil)
	issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
	passwordUser(t, f.mem, f.hasher, "bob", bobPassword)
	type seen struct {
		reads   []string
		cookies []string
	}
	start := func(name string) seen {
		t.Helper()
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		fs.resetRecord()
		hashes := len(f.counted.verified())
		rec := httptest.NewRecorder()
		r := startRequest(t)
		r.AddCookie(cookie)
		if _, err := f.svc.OIDCStartConfirm(t.Context(), startClient, access.Principal{}, rec, r, forAdminLink(name)); err != nil {
			t.Fatalf("OIDCStartConfirm for %s = %v, want begun", name, err)
		}
		if n := len(f.counted.verified()) - hashes; n != 0 {
			t.Errorf("the start for %s computed %d hashes, want none", name, n)
		}
		var s seen
		for _, c := range fs.recorded() {
			s.reads = append(s.reads, c.name)
		}
		for _, c := range rec.Result().Cookies() {
			s.cookies = append(s.cookies, fmt.Sprintf("%s=%d bytes", c.Name, len(c.Value)))
		}
		return s
	}
	issued := start("alice")
	for _, name := range []string{"bob", "nobody"} {
		got := start(name)
		if !slices.Equal(got.reads, issued.reads) {
			t.Errorf("the start for %s read %v, want the reads of a name with a temporary password %v", name, got.reads, issued.reads)
		}
		if !slices.Equal(got.cookies, issued.cookies) {
			t.Errorf("the start for %s set cookies %v, want %v", name, got.cookies, issued.cookies)
		}
	}
}

// TestSweepEndsLapsedAttempts: the sweep deletes the pending attempts
// whose lifetime ended, keeps the live ones and reports the count.
func TestSweepEndsLapsedAttempts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	lapsed := account.PendingAttempt{Key: access.NewHash("lapsed-key"), Attempt: access.NewHash("lapsed"), ExpiresAt: time.Now().Add(-time.Minute)}
	live := account.PendingAttempt{Key: access.NewHash("live-key"), Attempt: access.NewHash("live"), ExpiresAt: time.Now().Add(time.Hour)}
	for _, a := range []account.PendingAttempt{lapsed, live} {
		if err := f.mem.SetPendingAttempt(t.Context(), a); err != nil {
			t.Fatalf("SetPendingAttempt: %v", err)
		}
	}
	account.SweepOnce(t.Context(), f.svc)
	if _, found, err := f.mem.PendingAttemptByKey(t.Context(), lapsed.Key); err != nil || found {
		t.Errorf("the lapsed attempt = %t, %v; want deleted", found, err)
	}
	if _, found, err := f.mem.PendingAttemptByKey(t.Context(), live.Key); err != nil || !found {
		t.Errorf("the live attempt = %t, %v; want kept", found, err)
	}
	var reported []int64
	for _, rec := range f.logs.Records("account: sweep finished") {
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "attempts" {
				reported = append(reported, a.Value.Int64())
			}
			return true
		})
	}
	if !slices.Equal(reported, []int64{1}) {
		t.Errorf("sweep finished reported attempts %v, want [1]", reported)
	}
}
