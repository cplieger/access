package account_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// relisted is f's app started again over the same records with list as its
// rights.
func relisted(t *testing.T, f *fixture, list []account.Right) *fixture {
	t.Helper()
	cfg := otherProcess(t, f.cfg)
	cfg.Rights = list
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("account.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	return &fixture{mem: f.mem, authn: cfg.Authenticator, svc: svc, cfg: cfg, events: f.events, logs: f.logs}
}

// A right the app took out of its list counts for nobody, on a person and on a
// key, though it stays stored; back in the list, it counts again.
func TestRetiredRightCountsForNobody(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	mustOwner(t, f.mem, "root@home") // else a start makes the admin one
	admin := mustUser(t, f.mem, "admin@home", adminRights)
	key, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), admin.ID, account.NewKey{Label: "ci", Rights: adminRights})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	without := relisted(t, f, slices.DeleteFunc(slices.Clone(appRights), func(r account.Right) bool { return r.Name == access.RightUsers }))
	again := relisted(t, f, appRights)
	for name, tc := range map[string]struct {
		app    *fixture
		counts bool
	}{"retired": {without, false}, "listed_again": {again, true}} {
		byKey, err := tc.app.bearer(t, key.Plaintext)
		if err != nil {
			t.Fatalf("%s: the key = %v", name, err)
		}
		for with, p := range map[string]access.Principal{"session": tc.app.sessionPrincipal(t, admin, time.Now()), "key": byKey} {
			if got := p.May(access.RightUsers); got != tc.counts {
				t.Errorf("%s: a %s's May(users) = %t, want %t", name, with, got, tc.counts)
			}
			_, err := tc.app.svc.CreateUser(t.Context(), account.As(p), account.NewUser{Username: name + "-" + with + "@home", Rights: plainRights})
			var pe *account.PolicyError
			missing := errors.Is(err, account.ErrRightRequired) || errors.As(err, &pe) && pe.Reason == account.ReasonRightRequired
			if tc.counts && err != nil || !tc.counts && !missing {
				t.Errorf("%s: CreateUser by a %s = %v, want refused for the right %t", name, with, err, !tc.counts)
			}
		}
		if got := slices.Contains(tc.app.svc.CountingRights(&key.Key, admin), access.RightUsers); got != tc.counts {
			t.Errorf("%s: CountingRights holds users %t, want %t", name, got, tc.counts)
		}
	}
	// A principal the Authenticator granted before the restart is read again
	// inside the write.
	stale := again.sessionPrincipal(t, admin, time.Now())
	if _, err := without.svc.CreateUser(t.Context(), account.As(stale), account.NewUser{Username: "late@home", Rights: plainRights}); reason(err) != account.ReasonRightRequired {
		t.Errorf("CreateUser by a principal of the older list = %v, want right_required", err)
	}
}

// Whatever the Policy allows, only an owner's session makes an owner.
func TestOnlyAnOwnerMakesAnOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{edit: func(c *account.Config) { c.Policy = allowAll{} }})
	root := mustOwner(t, f.mem, "root@home")
	admin, bob := mustUser(t, f.mem, "admin@home", adminRights), mustUser(t, f.mem, "bob@home", plainRights)
	for name, target := range map[string]int64{"herself": admin.ID, "another": bob.ID} {
		_, err := f.svc.SetOwner(t.Context(), account.As(f.sessionPrincipal(t, admin, time.Now())), target, true)
		if reason(err) != account.ReasonNotOwner {
			t.Errorf("an admin makes %s an owner = %v, want not_owner", name, err)
		}
	}
	if _, err := f.svc.SetOwner(t.Context(), account.As(f.sessionPrincipal(t, admin, time.Now())), root.ID, false); reason(err) != account.ReasonNotOwner {
		t.Errorf("an admin takes the owner flag = %v, want not_owner", err)
	}
}

// An owner has users without holding it, so the flag gives it to a person
// without it and takes it back: their sessions end as they do with the right.
// An admin's stay.
func TestOwnerFlagEndsSessionsWhereItMovesUsers(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rights []string
		ends   bool
	}{"plain_user": {plainRights, true}, "admin": {adminRights, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{})
			mustOwner(t, f.mem, "root@home")
			u := mustUser(t, f.mem, "bob@home", tc.rights)
			u.PasswordHash = someHash // the owner's way in without a login service
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			for _, owner := range []bool{true, false} {
				p := f.sessionPrincipal(t, u, time.Now())
				if _, err := f.svc.SetOwner(t.Context(), account.OutOfBand("cli"), u.ID, owner); err != nil {
					t.Fatalf("SetOwner(%t) = %v", owner, err)
				}
				_, err := f.authn.Recheck(t.Context(), p)
				if ended := err != nil; ended != tc.ends {
					t.Errorf("after SetOwner(%t) the session ended %t (%v), want %t", owner, ended, err, tc.ends)
				}
			}
		})
	}
}

// Whoever manages people gives a person only what they have themselves, on
// every way to give it, and a refusal writes nothing.
func TestAnAdminGivesOnlyTheirOwnRights(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	mustOwner(t, f.mem, "root@home")
	admin := mustUser(t, f.mem, "admin@home", []string{"read", access.RightUsers})
	bob := mustUser(t, f.mem, "bob@home", []string{"read"})
	more := []string{"read", "write"}
	for name, give := range map[string]func(p access.Principal) error{
		"update": func(p access.Principal) error {
			_, err := f.svc.UpdateUser(t.Context(), p, bob.ID, account.UserChange{Rights: &more})
			return err
		},
		"create": func(p access.Principal) error {
			_, err := f.svc.CreateUser(t.Context(), account.As(p), account.NewUser{Username: "carol@home", Rights: more})
			return err
		},
		"invite": func(p access.Principal) error {
			_, err := f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "dave@home", Rights: more}, 0, account.DeliverLink)
			return err
		},
	} {
		before := len(f.events.all())
		err := give(f.sessionPrincipal(t, admin, time.Now()))
		if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Reason != account.ReasonRightNotHeld || pe.Right != "write" {
			t.Errorf("%s: giving write without it = %v, want right_not_held naming it", name, err)
		}
		if n := len(f.events.all()); n != before {
			t.Errorf("%s: the refusal wrote %d entries", name, n-before)
		}
	}
	users, err := f.mem.ListUsers(t.Context())
	if err != nil || len(users) != 3 {
		t.Errorf("%d users after the refusals (%v), want 3", len(users), err)
	}
}

// A right the app does not have is refused without its name, which may be
// anything somebody typed into the form.
func TestUnknownRightIsNotRepeated(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	mustOwner(t, f.mem, "root@home")
	r := account.Rules{Registration: account.RegistrationOpen, RegistrationRights: []string{"hunter2"}}
	err := f.svc.CheckRules(t.Context(), f.mem, f.next(r))
	if re, ok := errors.AsType[*account.RulesError](err); !ok || re.Field != "RegistrationRights" || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("CheckRules = %v, want a RulesError on RegistrationRights without the name", err)
	}
}

// Rules that give new people only a right the app dropped let nobody sign up,
// and the sign-in page says so; New warns of it.
func TestSignUpReadsOffWithoutARightLeft(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{rules: func() account.Rules {
		return account.Rules{Registration: account.RegistrationOpen, RegistrationRights: []string{"write"}}
	}})
	mustOwner(t, f.mem, "root@home")
	without := relisted(t, f, slices.DeleteFunc(slices.Clone(appRights), func(r account.Right) bool { return r.Name == "write" }))
	for name, tc := range map[string]struct {
		app  *fixture
		want account.RegistrationMode
	}{"listed": {f, account.RegistrationOpen}, "dropped": {without, account.RegistrationOff}, "no_list_left": {relisted(t, f, nil), account.RegistrationOff}} {
		st, err := tc.app.svc.State(t.Context(), account.Client{Secure: true})
		if err != nil || st.Registration != tc.want {
			t.Errorf("%s: State answers registration %v, %v; want %v", name, st.Registration, err, tc.want)
		}
	}
}
