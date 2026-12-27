package account_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// adminLinkFixture is a Service with OIDC, passkeys and the key scopes
// wired, under SSOOnly, holding an owner root and a non-owner alice, both
// with goodPassword.
func adminLinkFixture(t *testing.T, o pwOptions, policy account.Policy) (f *oidcFixture, root, alice *access.User) {
	t.Helper()
	o.options = keyOptions(o.options, policy)
	f = newOIDCFixture(t, rigFor(t, "subject-l"), o)
	root = passwordOwner(t, f.pwFixture, "root")
	alice = passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	storeMode(t, f.mem, account.SSOOnly)
	return f, root, storedUser(t, f.mem, alice.ID)
}

// requireUnlinked checks u holds no link.
func requireUnlinked(t *testing.T, f *oidcFixture, u *access.User) {
	t.Helper()
	if got := storedUser(t, f.mem, u.ID); !got.OIDC.IsZero() {
		t.Errorf("%s is linked to %+v, want no link", u.Username, got.OIDC)
	}
}

// holdUpdate blocks the nth Update of a request whose ctx carries key
// until release closes; entered closes when it is reached.
func holdUpdate(fs *faultStore, key any, nth int64) (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	var n atomic.Int64
	fs.mu.Lock()
	fs.beforeUpdate = func(ctx context.Context, _ int) {
		if ctx.Value(key) != nil && n.Add(1) == nth {
			close(entered)
			<-release
		}
	}
	fs.mu.Unlock()
	return entered, release
}

// TestAdminRelinkOIDCByMode: re-linking is one call, AdminUnlinkOIDC then
// IssueAdminCode in one Update, under the Policies of both. The issue
// sees the unlinked row: under SSOOnly a non-owner's code is a link code,
// under the looser modes and for an owner a sign-in code. The unlink ends
// every session, and the output lists them as cleared.
func TestAdminRelinkOIDCByMode(t *testing.T) {
	t.Parallel()
	old := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-old"}
	setup := func(t *testing.T, mode account.SSOMode, policy account.Policy) (*oidcFixture, *access.User, *access.User) {
		t.Helper()
		f, root, alice := adminLinkFixture(t, pwOptions{}, policy)
		storeMode(t, f.mem, mode)
		linkIdentity(t, f.mem, alice, old)
		return f, root, storedUser(t, f.mem, alice.ID)
	}
	const noFactor = "This account has no second factor: this code and the password give the account"
	for _, tc := range []struct {
		name  string
		mode  account.SSOMode
		owner bool
		link  bool
	}{
		{name: "sso_only", mode: account.SSOOnly, link: true},
		{name: "sso_only_owner", mode: account.SSOOnly, owner: true},
		{name: "sso_for_linked", mode: account.SSOForLinked},
		{name: "sso_alongside", mode: account.SSOAlongside},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, root, u := setup(t, tc.mode, nil)
			if tc.owner {
				linkIdentity(t, f.mem, storedUser(t, f.mem, root.ID), access.OIDCIdentity{Issuer: oidcIssuer, Subject: "root-old"})
				u = storedUser(t, f.mem, root.ID)
			}
			live := putSession(t, f.mem, liveSession(t, u))
			pending := pendingSignIn(t, f.svc, u)
			mark := len(f.events.all())
			issued, err := f.svc.AdminRelinkOIDC(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: account.LostNothing})
			if err != nil {
				t.Fatalf("AdminRelinkOIDC = %v", err)
			}
			warnings := []string{noFactor}
			if tc.link {
				warnings = nil
			}
			if issued.Link != tc.link || !codeForm.MatchString(issued.Code.Reveal()) || !slices.Equal(issued.Warnings, warnings) {
				t.Errorf("issued Link %t, Warnings %q; want Link %t, Warnings %q and a shown code", issued.Link, issued.Warnings, tc.link, warnings)
			}
			if !slices.Equal(issued.Cleared, []string{"every session"}) || !slices.Equal(issued.Kept, []string{"the password", "the browsers this person used stay known"}) {
				t.Errorf("Cleared %q, Kept %q; want the sessions cleared, the password and the browsers kept", issued.Cleared, issued.Kept)
			}
			if _, lost, link, ok := account.LiveAdminCode(f.svc, u.ID); !ok || link != tc.link || lost != account.LostNothing {
				t.Errorf("the table holds lost %q, link %t, live %t; want a nothing code, link %t", lost, link, ok, tc.link)
			}
			got := storedUser(t, f.mem, u.ID)
			if !got.OIDC.IsZero() || !got.PasswordHash.Equal(u.PasswordHash) {
				t.Errorf("%s = link %+v, password kept %t; want unlinked with the password", u.Username, got.OIDC, got.PasswordHash.Equal(u.PasswordHash))
			}
			if n := len(sessionsOf(t, f.mem, u.ID)); n != 0 {
				t.Errorf("%s holds %d sessions, want none", u.Username, n)
			}
			if pending() {
				t.Errorf("the relink left %s's pending sign-in", u.Username)
			}
			want := []account.EventKind{account.EventOIDCUnlinked, account.EventUserSessionsRevoked, account.EventAdminCodeIssued}
			if got := kinds(f.events.all()[mark:]); !slices.Equal(got, want) {
				t.Errorf("events = %v, want %v", got, want)
			}
			if ev := eventsOf(f.events, account.EventUserSessionsRevoked); len(ev) != 1 || !slices.Equal(ev[0].SessionIDs, []string{live.ID}) {
				t.Errorf("user_sessions_revoked = %+v, want the one live session", ev)
			}
			if !tc.link {
				return
			}
			pr, _ := f.signedInVia(t, root, access.MethodPassword)
			if err := f.svc.ApplySSO(t.Context(), account.As(pr), account.SSOAlongside); err != nil {
				t.Fatalf("ApplySSO(alongside) = %v", err)
			}
			if _, err := f.login(t.Context(), localClient, u.Username, goodPassword); err != nil {
				t.Errorf("the dormant password kept by a nothing link code, after the loosening = %v, want signed in", err)
			}
		})
	}
	// A link code is never refused for want of a password; a sign-in code is.
	t.Run("link_code_without_password", func(t *testing.T) {
		t.Parallel()
		f, _, _ := setup(t, account.SSOOnly, nil)
		bob := mustUser(t, f.mem, "bob", access.RoleUser)
		linkIdentity(t, f.mem, bob, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "bob-old"})
		issued, err := f.svc.AdminRelinkOIDC(t.Context(), socket, bob.ID, account.AdminCodeOptions{Lost: account.LostNothing})
		if err != nil || !issued.Link {
			t.Fatalf("AdminRelinkOIDC(nothing, no password, SSOOnly) = %+v, %v; want a link code", issued, err)
		}
		requireUnlinked(t, f, bob)
	})
	// On an account that is not linked it is ErrNotFound with nothing
	// written.
	t.Run("not_linked", func(t *testing.T) {
		t.Parallel()
		f, _, _ := setup(t, account.SSOOnly, nil)
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		live := putSession(t, f.mem, liveSession(t, bob))
		mark := len(f.events.all())
		if _, err := f.svc.AdminRelinkOIDC(t.Context(), socket, bob.ID, account.AdminCodeOptions{Lost: account.LostNothing}); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("AdminRelinkOIDC(unlinked) = %v, want ErrNotFound", err)
		}
		if _, _, _, ok := account.LiveAdminCode(f.svc, bob.ID); ok {
			t.Error("the refusal left a code")
		}
		if s := sessionsOf(t, f.mem, bob.ID); len(s) != 1 || s[0].ID != live.ID {
			t.Errorf("bob's sessions = %+v, want the live one kept", s)
		}
		if n := len(f.events.all()) - mark; n != 0 {
			t.Errorf("the refusal journalled %d events", n)
		}
	})
	// Under the Policies of both OpUnlinkOIDC and OpIssueAdminCode; a
	// refusal of either half writes nothing.
	t.Run("both_policies", func(t *testing.T) {
		t.Parallel()
		for _, op := range []account.Operation{"", account.OpUnlinkOIDC, account.OpIssueAdminCode} {
			t.Run(map[account.Operation]string{"": "asked", account.OpUnlinkOIDC: "unlink_refused", account.OpIssueAdminCode: "issue_refused"}[op], func(t *testing.T) {
				t.Parallel()
				gp := &gatePolicy{}
				f, _, alice := setup(t, account.SSOOnly, gp)
				live := putSession(t, f.mem, liveSession(t, alice))
				gp.arm(op)
				mark := len(f.events.all())
				_, err := f.svc.AdminRelinkOIDC(t.Context(), socket, alice.ID, account.AdminCodeOptions{Lost: account.LostNothing})
				asked := map[account.Operation]bool{}
				for _, d := range gp.taken() {
					if d.Target != nil && d.Target.ID == alice.ID {
						asked[d.Op] = true
					}
				}
				if op == "" {
					if err != nil || !asked[account.OpUnlinkOIDC] || !asked[account.OpIssueAdminCode] {
						t.Errorf("AdminRelinkOIDC = %v asking %v, want both operations asked about alice", err, asked)
					}
					return
				}
				if reasonOf(err) != gateReason {
					t.Fatalf("AdminRelinkOIDC with %s refused = %v, want the gate's refusal", op, err)
				}
				if u := storedUser(t, f.mem, alice.ID); u.OIDC != old || !u.PasswordHash.Equal(alice.PasswordHash) {
					t.Error("the refused relink changed alice")
				}
				if _, _, _, ok := account.LiveAdminCode(f.svc, alice.ID); ok {
					t.Error("the refused relink left a code")
				}
				if s := sessionsOf(t, f.mem, alice.ID); len(s) != 1 || s[0].ID != live.ID {
					t.Errorf("alice's sessions = %+v, want the live one kept", s)
				}
				if n := len(f.events.all()) - mark; n != 0 {
					t.Errorf("the refused relink journalled %d events", n)
				}
			})
		}
	})
	// The clearing table applies to the unlinked row: everything deletes
	// the passkeys and the API keys, and KeepKeys keeps the keys.
	t.Run("keep_keys", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			in   account.AdminCodeOptions
			keys bool
		}{
			{name: "everything", in: account.AdminCodeOptions{Lost: account.LostEverything}},
			{name: "everything_keep_keys", in: account.AdminCodeOptions{Lost: account.LostEverything, KeepKeys: true}, keys: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				f, _, alice := setup(t, account.SSOOnly, nil)
				f.keyPrincipalFor(t, f.authn, alice, time.Time{}, nil, "read")
				addPasskey(t, f.mem, alice, rpID)
				if _, err := f.svc.AdminRelinkOIDC(t.Context(), socket, alice.ID, tc.in); err != nil {
					t.Fatalf("AdminRelinkOIDC = %v", err)
				}
				keys, err := f.mem.ListAPIKeysByUserID(t.Context(), alice.ID)
				if err != nil {
					t.Fatalf("ListAPIKeysByUserID: %v", err)
				}
				passkeys, err := f.mem.PasskeysByUserID(t.Context(), alice.ID)
				if err != nil {
					t.Fatalf("PasskeysByUserID: %v", err)
				}
				if (len(keys) > 0) != tc.keys || len(passkeys) != 0 {
					t.Errorf("keys %d, passkeys %d; want keys %t and no passkey", len(keys), len(passkeys), tc.keys)
				}
			})
		}
	})
}
