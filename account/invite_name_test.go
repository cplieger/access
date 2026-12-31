package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// ruleOff is ruleOn with the second-factor rule off.
var ruleOff = account.Rules{HTTPSOrigin: testHTTPSOrigin, SetupTokenRequired: tokenless}

// nameInWindow creates the user name the first time an invite acceptance
// asks the Policy, which runs after the acceptance's own name check and
// before its Update.
type nameInWindow struct {
	t    *testing.T
	mem  account.Store
	name string
	once *sync.Once
}

func (nameInWindow) SingleUser() bool { return false }

func (p nameInWindow) Authorize(ctx context.Context, d account.Decision) error {
	if d.Op == account.OpCreateUser && d.Via == account.ViaInvite {
		p.once.Do(func() { mustUser(p.t, p.mem, p.name, userRights) })
	}
	return account.RightsPolicy{}.Authorize(ctx, d)
}

// acceptAnswer is an invite acceptance's error text and the hashes it
// derived.
type acceptAnswer struct {
	err    string
	hashes int64
}

func acceptOnce(t *testing.T, f *sfFixture, token masked.Secret) acceptAnswer {
	t.Helper()
	before := f.counted.hashed.Load()
	_, err := f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: token, Password: masked.NewSecret(goodPassword)})
	if !errors.Is(err, access.ErrTokenInvalid) {
		t.Fatalf("AcceptInvitePassword = %v, want access.ErrTokenInvalid", err)
	}
	return acceptAnswer{err: err.Error(), hashes: f.counted.hashed.Load() - before}
}

// TestInviteAnswersNoNameOracle: ASVS 5.0 V6.3.8 and OWASP's Authentication
// sheet: an invite names its account when issued, and its acceptance
// answers a name taken since exactly as a spent invite, in its answer and
// its hash work, by password and by single sign-on.
func TestInviteAnswersNoNameOracle(t *testing.T) {
	t.Parallel()
	t.Run("issue_refuses_a_taken_name", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		before := len(w.f.events.all())
		for _, name := range []string{"alice@home", "Alice@Home"} {
			if _, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: name, Rights: plainRights}, 0, account.DeliverLink); !errors.Is(err, account.ErrUsernameTaken) {
				t.Errorf("CreateInvite(%q) = %v, want ErrUsernameTaken", name, err)
			}
		}
		var ue *account.UsernameError
		if _, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{}, 0, account.DeliverLink); !errors.As(err, &ue) || ue.Reason != account.ReasonEmpty {
			t.Errorf("CreateInvite with no name = %v, want the empty-name UsernameError", err)
		}
		if listed, err := w.f.svc.Tokens(t.Context(), w.pr); err != nil || len(listed) != 0 {
			t.Errorf("Tokens = %+v, %v; want none stored", listed, err)
		}
		if evs := w.f.events.all()[before:]; len(evs) != 0 {
			t.Errorf("the refusals journalled %+v", evs)
		}
	})
	t.Run("issue_names_the_account", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		inv, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "Newcomer@home", Rights: adminRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		listed, err := w.f.svc.Tokens(t.Context(), w.pr)
		if err != nil || len(listed) != 1 || listed[0].Token.Username != "newcomer@home" || !slices.Contains(listed[0].Token.Rights, access.RightUsers) {
			t.Fatalf("Tokens = %+v, %v; want the invite naming newcomer as an admin", listed, err)
		}
		in, err := w.f.accept(t, inv.Plaintext)
		if err != nil || in.User.Username != "newcomer@home" || !in.User.May(access.RightUsers) {
			t.Errorf("accepted = %+v, %v; want newcomer, an admin", in.User, err)
		}
	})
	t.Run("taken_since_issue_answers_as_spent", func(t *testing.T) {
		t.Parallel()
		for name, rules := range map[string]account.Rules{"rule_off": ruleOff, "rule_on": ruleOn} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f, p := inviteWorld(t, rules)
				spent, err := f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "carol@home", Rights: plainRights}, 0, account.DeliverLink)
				if err != nil {
					t.Fatalf("CreateInvite(carol) = %v", err)
				}
				if _, err := f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: spent.Plaintext, Password: masked.NewSecret(goodPassword)}); err != nil {
					t.Fatalf("AcceptInvitePassword(carol) = %v", err)
				}
				if rules.RequireSecondFactor {
					spendInvite(t, f, spent)
				}
				taken, err := f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "bob@home", Rights: plainRights}, 0, account.DeliverLink)
				if err != nil {
					t.Fatalf("CreateInvite(bob) = %v", err)
				}
				mustUser(t, f.mem, "bob@home", userRights)
				users := userCount(t, f.fixture)
				if a, b := acceptOnce(t, f, spent.Plaintext), acceptOnce(t, f, taken.Plaintext); a != b || a.hashes != 0 {
					t.Errorf("a spent invite answers %+v, one whose name was taken %+v; want the same, before any hash", a, b)
				}
				if n := userCount(t, f.fixture); n != users {
					t.Errorf("users = %d, want %d", n, users)
				}
			})
		}
	})
	// An invite an earlier release stored names no account, so it cannot
	// create one and answers as a spent invite before any hash.
	t.Run("unnamed_invite_answers_as_spent", func(t *testing.T) {
		t.Parallel()
		f, _ := inviteWorld(t, ruleOff)
		plaintext, rec := access.NewOneTimeToken(access.PurposeInvite, time.Hour, time.Now())
		rec.Rights = userRights
		if err := f.mem.CreateOneTimeToken(t.Context(), rec); err != nil {
			t.Fatalf("CreateOneTimeToken: %v", err)
		}
		if a := acceptOnce(t, f, plaintext); a.hashes != 0 {
			t.Errorf("the unnamed invite derived %d hashes, want none", a.hashes)
		}
		if n := userCount(t, f.fixture); n != 1 {
			t.Errorf("users = %d, want root alone", n)
		}
	})
	t.Run("taken_before_the_commit", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, ruleOff, pwOptions{})
		cfg := otherProcess(t, f.cfg)
		cfg.Policy = nameInWindow{t: t, mem: f.mem, name: "bob@home", once: &sync.Once{}}
		svc, err := account.New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("account.New: %v", err)
		}
		t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
		root := mustOwner(t, f.mem, "root@home")
		inv, err := svc.CreateInvite(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.NewUser{Username: "bob@home", Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		before := len(f.events.all())
		if _, err := svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: inv.Plaintext, Password: masked.NewSecret(goodPassword)}); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("an acceptance whose name was taken before its commit = %v, want access.ErrTokenInvalid", err)
		}
		if n := userCount(t, f.fixture); n != 2 {
			t.Errorf("users = %d, want root and the planted bob", n)
		}
		if evs := eventsOf(f.events, account.EventUserCreated); len(evs) != 0 || len(f.events.all()) != before {
			t.Errorf("the refused acceptance journalled %+v", f.events.all()[before:])
		}
	})
	t.Run("draft_finish_after_the_name_is_taken", func(t *testing.T) {
		t.Parallel()
		f, p := inviteWorld(t, ruleOn)
		inv := f.invite(t, p, userRights)
		ticket := inviteDraft(t, f, inv)
		mustUser(t, f.mem, "newcomer@home", userRights)
		if _, _, err := pendingEnrolTOTP(t, f, localClient, ticket); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the finish after the name was taken = %v, want access.ErrTokenInvalid", err)
		}
	})
	t.Run("single_sign_on", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		mustOwner(t, f.mem, "owner@home")
		begun := storeInvite(t, f.mem, userRights, nil)
		cb := f.rig.inviteFlow(t, f.svc, begun)
		mustUser(t, f.mem, invitedName, userRights)
		if _, err := f.complete(t, localClient, cb); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the callback after the name was taken = %v, want access.ErrTokenInvalid", err)
		}
		_, rec, err := inviteBegin(t, f.svc, localClient, storeInvite(t, f.mem, userRights, nil))
		if !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("a begin of an invite whose name is taken = %v, want access.ErrTokenInvalid", err)
		}
		noCookie(t, rec)
		if n := userCount(t, f.fixture); n != 2 {
			t.Errorf("users = %d, want the owner and the planted %s", n, invitedName)
		}
	})
}

// spendInvite finishes inv's pending acceptance under the second-factor
// rule, so inv is spent.
func spendInvite(t *testing.T, f *sfFixture, inv account.IssuedToken) {
	t.Helper()
	if _, _, err := pendingEnrolTOTP(t, f, localClient, inviteDraft(t, f, inv)); err != nil {
		t.Fatalf("PendingTOTPFinish = %v", err)
	}
}
