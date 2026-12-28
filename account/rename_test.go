package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// RFC 8265 §3.3: a new username is stored in its UsernameCaseMapped form
// and is the only name that signs in; a passkey binds to the user handle,
// never the name (WebAuthn L3 §5.4.3), so it keeps signing in. ASVS 5.0
// V6.3.6: a name another account holds is refused with nothing written.
func TestRenameUser(t *testing.T) {
	t.Parallel()
	t.Run("signs_in_by_the_new_name", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		root := mustOwner(t, p.mem, "root@home")
		pr := p.sessionPrincipal(t, root, time.Now())
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		p.enrol(t, alice, dev)
		session, token := p.signedInVia(t, alice, access.MethodPassword)
		storeFailure(t, p.mem, p.svc, account.FailureCount{Method: access.MethodPassword, Count: 3}, "carol@home")
		start := time.Now()
		got, err := p.svc.UpdateUser(t.Context(), pr, alice.ID, account.UserChange{Username: new("Carol@home")})
		if err != nil {
			t.Fatalf("UpdateUser(rename) = %v", err)
		}
		if got.Username != "carol@home" || stored(t, p.fixture, alice.ID).Username != "carol@home" {
			t.Errorf("renamed to %q, stored %q; want the canonical carol", got.Username, stored(t, p.fixture, alice.ID).Username)
		}
		if got.UpdatedAt.Before(start) {
			t.Errorf("updated_at %v, want the rename's time, after %v", got.UpdatedAt, start)
		}
		if _, found := failureOf(t, p.mem, p.svc, "carol@home", access.MethodPassword, false); found {
			t.Error("the renamed user inherited the new name's failure record")
		}
		if _, err := p.login(t.Context(), localClient, "carol@home", goodPassword); err != nil {
			t.Errorf("password sign-in by the new name = %v", err)
		}
		if _, err := p.login(t.Context(), localClient, "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("password sign-in by the old name = %v, want ErrInvalidCredentials", err)
		}
		in, err := p.signIn(t.Context(), t, localClient, dev)
		if err != nil || in.User.ID != alice.ID || in.User.Username != "carol@home" {
			t.Errorf("passkey sign-in after the rename = %v, %+v; want alice's account as carol", err, in.User)
		}
		if pr2 := p.principal(t, token); pr2.SessionID != session.SessionID {
			t.Errorf("the session before the rename authenticates as %q, want %q", pr2.SessionID, session.SessionID)
		}
		evs := eventsOf(p.events, account.EventUserRenamed)
		if len(evs) != 1 || evs[0].UserID != alice.ID || evs[0].Actor.UserID != root.ID {
			t.Errorf("EventUserRenamed = %+v, want one for alice by root", evs)
		}
	})
	t.Run("reused_name_inherits_nothing", func(t *testing.T) {
		t.Parallel()
		// State keyed by a renameable name is a bug class: the
		// limiter, the failure records and the device cookie follow the
		// user's ID, so after alice becomes bob and a new alice is made,
		// bob keeps them and the new alice inherits none.
		f := newSF(t, account.Rules{}, pwOptions{})
		root := mustOwner(t, f.mem, "root@home")
		pr := f.sessionPrincipal(t, root, time.Now())
		old := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		browser := clientAt(1)
		in, err := f.step1(t.Context(), browser, "alice@home", goodPassword)
		if err != nil || in.SignedIn.DeviceCookie.IsZero() {
			t.Fatalf("alice's sign-in = %+v, %v; want a session and a device cookie", in.SignedIn, err)
		}
		browser.Device = in.SignedIn.DeviceCookie
		f.failN(t, clientAt(2), "alice@home", 3)
		if _, err := f.svc.UpdateUser(t.Context(), pr, old.ID, account.UserChange{Username: new("bob@home")}); err != nil {
			t.Fatalf("UpdateUser(rename) = %v", err)
		}
		passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		if rec, found := failureOf(t, f.mem, f.svc, "bob@home", access.MethodPassword, false); !found || rec.Count != 3 {
			t.Errorf("bob's failure record = %+v, %t; want the 3 failures made as alice", rec, found)
		}
		if rec, found := failureOf(t, f.mem, f.svc, "alice@home", access.MethodPassword, false); found {
			t.Errorf("the new alice's failure record = %+v, want none", rec)
		}
		f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin})
		if _, err := f.step1(t.Context(), browser, "alice@home", goodPassword); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
			t.Errorf("the new alice from the old browser = %v, want ErrEnrolNeedsKnownDevice: the cookie is bob's", err)
		}
		if out, err := f.step1(t.Context(), browser, "bob@home", goodPassword); err != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol {
			t.Errorf("bob from his browser = %+v, %v; want the enrolment a known device reaches", out.Pending, err)
		}
	})
	t.Run("rename_during_a_sign_in_counts_nothing", func(t *testing.T) {
		t.Parallel()
		// Step 1 keys its attempt on the user the name resolved to before
		// the limiter. A rename that gives the name to another user before
		// the count makes the count read another ID: the attempt is a
		// wrong password that adds nothing to any record and signs no one
		// in, after the reads, the write and the one compare a wrong
		// password costs.
		ctl := newFaultStore()
		c := newPW(t, pwOptions{store: ctl})
		passwordUser(t, c.mem, c.hasher, "alice@home", goodPassword)
		if _, err := c.login(t.Context(), localClient, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the control's wrong password = %v, want ErrInvalidCredentials", err)
		}
		want := countUpdateCalls(ctl)
		if n := len(want); n == 0 || want[n-1] != "PutAuthFailure" {
			t.Fatalf("the control's count Update = %v, want it to end on PutAuthFailure", want)
		}
		// A masked attempt across the rename answers account_limited, an
		// unmasked one the bare wrong password. Each writes its record with
		// only the Revision advanced, past a store that skips unchanged
		// writes, and keeps its slot; the unmasked one fails its reservation.
		for _, masked := range []bool{false, true} {
			var (
				p     *pwFixture
				once  sync.Once
				armed atomic.Bool
			)
			fs := newFaultStore()
			fs.skipUnchanged.Store(true)
			rebind := func(ctx context.Context) {
				if !armed.Load() {
					return
				}
				once.Do(func() {
					u, _, err := p.mem.UserByUsername(ctx, "alice@home")
					if err != nil {
						t.Errorf("UserByUsername: %v", err)
						return
					}
					u.Username = "bob@home"
					if err := p.mem.UpdateUser(ctx, u); err != nil {
						t.Errorf("UpdateUser: %v", err)
					}
					passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
				})
			}
			limit := 2
			if masked {
				limit = 1
			}
			p = newPW(t, pwOptions{store: fs, hooks: account.Hooks{Admitted: rebind}, limiter: func(c *ratelimit.Config) {
				c.Account = ratelimit.Rate{Limit: limit, Window: time.Hour}
			}})
			first := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			if _, err := p.login(t.Context(), clientAt(2), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("the failure that seeds alice's record = %v, want ErrInvalidCredentials", err)
			}
			seed, seeded := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false)
			if !seeded {
				t.Fatal("alice's failure record is missing after her wrong password")
			}
			armed.Store(true)
			used, compared := account.AllowanceUsed(p.svc), len(p.counted.verified())
			out, err := p.login(t.Context(), localClient, "alice@home", goodPassword)
			reason := ""
			if masked {
				reason = failreason.AccountLimited
			}
			if !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != reason {
				t.Errorf("masked %t: step 1 across the rename = %+v, %v; want ErrInvalidCredentials with reason %q", masked, out, err, reason)
			}
			if got := countUpdateCalls(fs); !slices.Equal(got, want) {
				t.Errorf("masked %t: the count Update across the rename = %v, want the control's %v", masked, got, want)
			}
			if got := p.counted.verified()[compared:]; len(got) != 1 || !got[0].IsZero() {
				t.Errorf("masked %t: hashes compared across the rename = %d, want one compare of the zero hash", masked, len(got))
			}
			if got := account.AllowanceUsed(p.svc); got != used+1 {
				t.Errorf("masked %t: untrusted slots taken = %d, want %d: the rebound attempt wrote a record", masked, got, used+1)
			}
			wantRec := seed
			wantRec.Revision++
			if rec, found := failureOf(t, p.mem, p.svc, "bob@home", access.MethodPassword, false); !found || rec != wantRec {
				t.Errorf("masked %t: bob's failure record = %+v (found %t), want %+v: the rebound attempt adds nothing and advances the Revision", masked, rec, found, wantRec)
			}
			if !masked {
				if _, err := p.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(clientAt(9).IP()), Account: ratelimit.UserKey(first.ID)}); err == nil {
					t.Error("the first alice's window after the rebound attempt admits another, want it refused: the attempt fails as a wrong password")
				}
			}
			if rec, found := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false); found {
				t.Errorf("masked %t: the new alice's failure record = %+v, want none", masked, rec)
			}
		}
	})
	t.Run("taken", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		mustUser(t, w.f.mem, "bob@home", access.RoleUser)
		before := w.f.events.all()
		_, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Username: new("BOB@HOME"), Role: new(access.RoleAdmin)})
		if !errors.Is(err, account.ErrUsernameTaken) {
			t.Errorf("UpdateUser(a taken name) = %v, want ErrUsernameTaken", err)
		}
		if u := stored(t, w.f, w.alice.ID); u.Username != "alice@home" || u.Role != access.RoleUser {
			t.Errorf("alice is %q, %s after the refused rename; want both unchanged", u.Username, u.Role)
		}
		if n := len(w.f.events.all()) - len(before); n != 0 {
			t.Errorf("%d events after the refused rename", n)
		}
	})
	t.Run("invalid_name_before_the_store", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		w.fs.resetRecord()
		_, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Username: new("a b")})
		var ue *account.UsernameError
		if !errors.As(err, &ue) || ue.Reason != account.ReasonDisallowedCharacter {
			t.Errorf("UpdateUser(a b) = %v, want a UsernameError disallowed_character", err)
		}
		if calls := w.fs.recorded(); len(calls) != 0 {
			t.Errorf("the refused name reached the store: %v", calls)
		}
	})
	// An account from before, or one a login service named, may keep a name
	// that is no address when a form sends it back with another change.
	t.Run("an_older_name_stays", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		old := mustUser(t, w.f.mem, "older", access.RoleUser)
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, old.ID, account.UserChange{Username: new("Older"), Role: new(access.RoleAdmin)}); err != nil {
			t.Fatalf("UpdateUser(the same name and a role) = %v", err)
		}
		_, err := w.f.svc.UpdateUser(t.Context(), w.pr, old.ID, account.UserChange{Username: new("newer"), Role: new(access.RoleUser)})
		if ue, ok := errors.AsType[*account.UsernameError](err); !ok || ue.Reason != account.ReasonNotAnAddress {
			t.Errorf("UpdateUser(another name that is no address) = %v, want not_an_address", err)
		}
		if u := stored(t, w.f, old.ID); u.Username != "older" || u.Role != access.RoleAdmin {
			t.Errorf("the account is %q, %s; want older, admin", u.Username, u.Role)
		}
	})
	t.Run("same_name_writes_nothing", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Username: new("ALICE@HOME")}); err != nil {
			t.Fatalf("UpdateUser(the same name) = %v", err)
		}
		if n := len(eventsOf(w.f.events, account.EventUserRenamed)); n != 0 {
			t.Errorf("%d EventUserRenamed for the name alice already holds", n)
		}
	})
	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		bob := mustUser(t, w.f.mem, "bob@home", access.RoleUser)
		alice := w.f.sessionPrincipal(t, w.alice, time.Now())
		var pe *account.PolicyError
		if _, err := w.f.svc.UpdateUser(t.Context(), alice, bob.ID, account.UserChange{Username: new("robert@home")}); !errors.As(err, &pe) || pe.Op != account.OpRename || pe.Reason != account.ReasonNotAdmin {
			t.Errorf("a RoleUser renaming bob = %v, want an OpRename not_admin PolicyError", err)
		}
		k := w.key(t, account.NewKey{Label: uniqueLabel(), Scopes: []string{scopeUsers}})
		if _, err := w.f.svc.UpdateUser(t.Context(), k.p, w.root.ID, account.UserChange{Username: new("boss@home")}); !errors.As(err, &pe) || pe.Reason != account.ReasonAdminTarget {
			t.Errorf("a key renaming the admin owner = %v, want admin_target", err)
		}
		if _, err := w.f.svc.UpdateUser(t.Context(), k.p, bob.ID, account.UserChange{Username: new("robert@home")}); err != nil {
			t.Errorf("a key renaming a RoleUser = %v", err)
		}
		if u := stored(t, w.f, w.root.ID); u.Username != "root@home" {
			t.Errorf("root is %q after the refused renames", u.Username)
		}
	})
	t.Run("single_owner", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		owner := mustOwner(t, f.mem, "owner@home")
		pr := f.sessionPrincipal(t, owner, time.Now())
		var pe *account.PolicyError
		if _, err := f.svc.UpdateUser(t.Context(), pr, owner.ID, account.UserChange{Username: new("boss@home")}); !errors.As(err, &pe) || pe.Reason != account.ReasonSingleOwner {
			t.Errorf("a rename under SingleOwnerPolicy = %v, want single_owner", err)
		}
	})
}

// The rename lands after the check's admission, before its count, and
// somebody else takes the old name.
func TestOwnPasswordCheckAcrossARename(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"step_up", "password_change", "removal"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			var hk armed
			f := newSF(t, secondFactorRule(false), pwOptions{hooks: account.Hooks{Admitted: hk.hook}})
			h := storeHolding(t, f, "alice@home", false, access.MethodPassword)
			c := clientAt(1)
			if op == "removal" {
				addPasskey(t, f.mem, h.u, f.rp.ID())
				c = localClient
			}
			pr := f.sessionPrincipal(t, h.u, time.Now())
			hk.arm(func(ctx context.Context) {
				ctx = context.WithoutCancel(ctx)
				u, _, err := f.mem.UserByID(ctx, h.u.ID)
				if err != nil {
					t.Errorf("UserByID: %v", err)
					return
				}
				u.Username = "alicia"
				if err := f.mem.UpdateUser(ctx, u); err != nil {
					t.Errorf("UpdateUser: %v", err)
				}
				other := &access.User{Username: "alice@home", Role: access.RoleUser, Enabled: true, PasswordHash: someHash, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now()}
				if err := f.mem.CreateUser(ctx, other); err != nil {
					t.Errorf("CreateUser: %v", err)
				}
			})
			var err error
			switch op {
			case "step_up":
				_, err = f.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(goodPassword))
			case "password_change":
				_, err = f.svc.SetPassword(t.Context(), c, pr, access.NewSecret(goodPassword), access.NewSecret(newPassword))
			default:
				_, err = f.svc.RemovePassword(t.Context(), c, pr, access.NewSecret(goodPassword))
			}
			hk.disarm()
			if err != nil {
				t.Errorf("%s with the right password across a rename = %v, want it done", op, err)
			}
			if u := storedUser(t, f.mem, h.u.ID); u.Username != "alicia" {
				t.Errorf("the checked user is named %q, want alicia", u.Username)
			}
			if other := storedByName(t, f.mem, "alice@home"); other.ID == h.u.ID || !other.PasswordHash.Equal(someHash) {
				t.Errorf("%s changed the user who took the name", op)
			}
		})
	}
}
