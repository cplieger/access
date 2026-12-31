package account_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// acceptByPasskey begins the acceptance of token with dev, runs between, and
// answers the finish.
func acceptByPasskey(t *testing.T, f *sfFixture, token masked.Secret, dev *accesstest.PasskeyDevice, between func()) (account.SignedIn, error) {
	t.Helper()
	pc, err := f.svc.AcceptInvitePasskeyBegin(t.Context(), localClient, token)
	if err != nil {
		t.Fatalf("AcceptInvitePasskeyBegin = %v", err)
	}
	body := dev.Register(pc.Options)
	if between != nil {
		between()
	}
	return f.svc.AcceptInvitePasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body))
}

// An invited person may choose a passkey alone: it counts as both factors, so
// the account has no password and no recovery code, whatever the second-factor
// rule says, and it holds the invite's name and rights, made by its issuer.
func TestAcceptInviteByPasskey(t *testing.T) {
	t.Parallel()
	for name, rule := range map[string]account.Rules{"rule_off": {}, "rule_on": ruleOn} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, p := inviteWorld(t, rule)
			inv := f.invite(t, p, userRights)
			dev := accesstest.NewPasskeyDevice(t)
			in, err := acceptByPasskey(t, f, inv.Plaintext, dev, func() {
				if usernameTakenIn(t, f.mem, "newcomer@home") || !tokenLive(t, f.mem, hashOf(inv)) {
					t.Error("the begin created the account or spent the invite; only the finish does")
				}
			})
			if err != nil || in.User == nil || in.Token.IsZero() || in.Session.AuthMethod != access.MethodPasskey || !in.Session.MultiFactor {
				t.Fatalf("AcceptInvitePasskeyFinish = %+v, %v; want a session by passkey that counts as two factors", in, err)
			}
			u := storedUser(t, f.mem, in.User.ID)
			if u.Username != "newcomer@home" || u.Owner || !u.Enabled || !u.PasswordHash.IsZero() || u.May(access.RightUsers) {
				t.Errorf("the account = %+v, want the invite's name and rights and no password", u)
			}
			if n := len(u.MadeBy); n == 0 || u.MadeBy[n-1] != (access.Maker{UserID: p.User.ID, Name: p.User.Username}) {
				t.Errorf("made by %v, want the invite's issuer last", u.MadeBy)
			}
			if _, held, err := f.mem.RecoveryCodeByUserID(t.Context(), u.ID); err != nil || held {
				t.Errorf("a recovery code is stored: %t, %v; want none", held, err)
			}
			if tokenLive(t, f.mem, hashOf(inv)) {
				t.Error("the invite is still open")
			}
			pc, err := f.svc.PasskeyLoginBegin(t.Context(), clientAt(2))
			if err != nil {
				t.Fatalf("PasskeyLoginBegin = %v", err)
			}
			again, err := f.svc.PasskeyLoginFinish(t.Context(), clientAt(2), pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
			if err != nil || again.User.ID != u.ID {
				t.Errorf("the next sign-in with the passkey = %+v, %v; want the new account", again.User, err)
			}
		})
	}
}

// What changed between the begin and the finish counts: the finish asks again
// inside its own write. A refusal that is not the invite's own leaves it usable.
func TestAcceptInviteByPasskeyAsksAgain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		between func(t *testing.T, f *sfFixture, inv account.IssuedToken)
		want    error
		usable  bool
	}{
		"withdrawn": {want: access.ErrTokenInvalid, between: func(t *testing.T, f *sfFixture, inv account.IssuedToken) {
			if _, _, err := f.mem.ConsumeOneTimeToken(t.Context(), hashOf(inv), time.Now()); err != nil {
				t.Fatalf("ConsumeOneTimeToken: %v", err)
			}
		}},
		"name_taken": {want: access.ErrTokenInvalid, usable: true, between: func(t *testing.T, f *sfFixture, _ account.IssuedToken) {
			mustUser(t, f.mem, "newcomer@home", userRights)
		}},
		"giver_disabled": {want: access.ErrTokenInvalid, between: func(t *testing.T, f *sfFixture, _ account.IssuedToken) {
			users, err := f.mem.ListUsers(t.Context())
			if err != nil || len(users) != 1 {
				t.Fatalf("ListUsers = %d, %v", len(users), err)
			}
			giver := users[0]
			giver.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), &giver); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		"sso_only": {want: account.ErrSSOOnly, usable: true, between: func(t *testing.T, f *sfFixture, _ account.IssuedToken) {
			storeMode(t, f.mem, account.SSOOnly)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, p := inviteWorld(t, ruleOn)
			inv := f.invite(t, p, userRights)
			in, err := acceptByPasskey(t, f, inv.Plaintext, accesstest.NewPasskeyDevice(t), func() { tc.between(t, f, inv) })
			if !errors.Is(err, tc.want) || in.User != nil || !in.Token.IsZero() {
				t.Errorf("AcceptInvitePasskeyFinish = %+v, %v; want %v and nobody signed in", in, err, tc.want)
			}
			if got := tokenLive(t, f.mem, hashOf(inv)); got != tc.usable {
				t.Errorf("the invite is open: %t, want %t", got, tc.usable)
			}
			if n := len(eventsOf(f.events, account.EventUserCreated)) + len(eventsOf(f.events, account.EventSignedIn)); n != 0 {
				t.Errorf("%d events of a new account or a sign-in, want none", n)
			}
		})
	}
}

// An invite has one ceremony at a time, so two open pages cannot make two
// accounts, and somebody else's invite keeps its own.
func TestAcceptInviteByPasskeyKeepsOneCeremony(t *testing.T) {
	t.Parallel()
	f, p := inviteWorld(t, ruleOn)
	inv := f.invite(t, p, userRights)
	other, err := f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "other@home", Rights: userRights}, 0, account.DeliverLink)
	if err != nil {
		t.Fatalf("CreateInvite = %v", err)
	}
	dev, otherDev := accesstest.NewPasskeyDevice(t), accesstest.NewPasskeyDevice(t)
	first, err := f.svc.AcceptInvitePasskeyBegin(t.Context(), localClient, inv.Plaintext)
	if err != nil {
		t.Fatalf("the first begin = %v", err)
	}
	others, err := f.svc.AcceptInvitePasskeyBegin(t.Context(), localClient, other.Plaintext)
	if err != nil {
		t.Fatalf("the other invite's begin = %v", err)
	}
	if _, err := acceptByPasskey(t, f, inv.Plaintext, dev, func() {
		_, err := f.svc.AcceptInvitePasskeyFinish(t.Context(), localClient, first.ID, bytes.NewReader(dev.Register(first.Options)))
		if !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("the finish of the earlier begin = %v, want access.ErrCeremonyInvalid", err)
		}
	}); err != nil {
		t.Errorf("the finish of the newest begin = %v, want a session", err)
	}
	if _, err := f.svc.AcceptInvitePasskeyFinish(t.Context(), localClient, others.ID, bytes.NewReader(otherDev.Register(others.Options))); err != nil {
		t.Errorf("the other invite's finish = %v, want a session", err)
	}
}

// A ceremony is good for the call that began it: a registration's finish takes
// none of an invite's, and an invite's none of a registration's.
func TestAcceptInviteByPasskeyIsNoRegistration(t *testing.T) {
	t.Parallel()
	f, p := inviteWorld(t, ruleOn)
	inv := f.invite(t, p, userRights)
	pc, err := f.svc.AcceptInvitePasskeyBegin(t.Context(), localClient, inv.Plaintext)
	if err != nil {
		t.Fatalf("AcceptInvitePasskeyBegin = %v", err)
	}
	dev := accesstest.NewPasskeyDevice(t)
	if _, err := f.svc.RegisterPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Register(pc.Options))); !errors.Is(err, access.ErrCeremonyInvalid) {
		t.Errorf("RegisterPasskeyFinish with an invite's ceremony = %v, want access.ErrCeremonyInvalid", err)
	}
	if usernameTakenIn(t, f.mem, "newcomer@home") {
		t.Error("the refused finish created the account")
	}
	reg := newRegSF(t, regRules(account.RegistrationOpen, true), pwOptions{})
	pc, err = reg.svc.RegisterPasskeyBegin(t.Context(), localClient, account.RegistrationPasskey{Username: "other@home"})
	if err != nil {
		t.Fatalf("RegisterPasskeyBegin = %v", err)
	}
	if _, err := reg.svc.AcceptInvitePasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Register(pc.Options))); !errors.Is(err, access.ErrCeremonyInvalid) {
		t.Errorf("AcceptInvitePasskeyFinish with a registration's ceremony = %v, want access.ErrCeremonyInvalid", err)
	}
}

// An app's own rule about passkeys holds for an account that is made with one:
// asked at the begin, and again in the write that creates it.
func TestANewAccountsPasskeyAsksTheAppsRule(t *testing.T) {
	t.Parallel()
	for name, begin := range map[string]func(t *testing.T, f *sfFixture, p access.Principal) (begin func() (account.PendingCeremony, error), finish func(id string, body []byte) error){
		"invite": func(t *testing.T, f *sfFixture, p access.Principal) (func() (account.PendingCeremony, error), func(string, []byte) error) {
			inv := f.invite(t, p, userRights)
			t.Cleanup(func() {
				if !tokenLive(t, f.mem, hashOf(inv)) {
					t.Error("the refusal spent the invite")
				}
			})
			return func() (account.PendingCeremony, error) {
					return f.svc.AcceptInvitePasskeyBegin(context.Background(), localClient, inv.Plaintext)
				}, func(id string, body []byte) error {
					_, err := f.svc.AcceptInvitePasskeyFinish(context.Background(), localClient, id, bytes.NewReader(body))
					return err
				}
		},
		"sign_up": func(_ *testing.T, f *sfFixture, _ access.Principal) (func() (account.PendingCeremony, error), func(string, []byte) error) {
			return func() (account.PendingCeremony, error) {
					return f.svc.RegisterPasskeyBegin(context.Background(), localClient, account.RegistrationPasskey{Username: "newcomer@home"})
				}, func(id string, body []byte) error {
					_, err := f.svc.RegisterPasskeyFinish(context.Background(), localClient, id, bytes.NewReader(body))
					return err
				}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var refuse atomic.Bool
			rules := regRules(account.RegistrationOpen, true)
			rules.MethodUsable = func(_ context.Context, _ account.Tx, u *access.User, m access.Method) bool {
				return m != access.MethodPasskey || u.Username != "newcomer@home" || !refuse.Load()
			}
			f, p := inviteWorld(t, rules)
			start, finish := begin(t, f, p)
			pc, err := start()
			if err != nil {
				t.Fatalf("the begin = %v", err)
			}
			refuse.Store(true)
			if err := finish(pc.ID, accesstest.NewPasskeyDevice(t).Register(pc.Options)); !errors.Is(err, account.ErrPasskeysUnavailable) {
				t.Errorf("the finish = %v, want ErrPasskeysUnavailable", err)
			}
			if _, err := start(); !errors.Is(err, account.ErrPasskeysUnavailable) {
				t.Errorf("the next begin = %v, want ErrPasskeysUnavailable", err)
			}
			if usernameTakenIn(t, f.mem, "newcomer@home") {
				t.Error("the refusal created the account")
			}
		})
	}
}
