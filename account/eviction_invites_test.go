package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestEvictionEndsIssuedInvites pins that whatever ends an account's keys
// as possibly another holder's ends the invites it issued in the same
// write, and that removing its owner flag withdraws what it issued under
// that authority, while the changes that keep its keys keep its invites
// (OWASP ASVS 5.0 section 7.4.2: disabling or removing an account ends
// what it was granted; rule 3.12's offboarding).
func TestEvictionEndsIssuedInvites(t *testing.T) {
	t.Parallel()
	socket := account.OutOfBand("socket")
	code := func(o account.AdminCodeOptions) func(t *testing.T, w *adminWorld, ann *access.User, _ access.Principal) error {
		return func(t *testing.T, w *adminWorld, ann *access.User, _ access.Principal) error {
			_, err := w.f.svc.IssueAdminCode(t.Context(), socket, ann.ID, o)
			return err
		}
	}
	password := func(t *testing.T, w *adminWorld, _ *access.User, p access.Principal) error {
		_, err := w.f.svc.SetPassword(t.Context(), clientAt(1), p, access.Secret{}, access.NewSecret(goodPassword))
		return err
	}
	for _, c := range []struct {
		name     string
		keyRule  bool
		owner    bool
		change   func(t *testing.T, w *adminWorld, ann *access.User, p access.Principal) error
		withdraw bool
	}{
		{name: "everything", change: code(account.AdminCodeOptions{Lost: account.LostEverything}), withdraw: true},
		{name: "everything_keep_keys", change: code(account.AdminCodeOptions{Lost: account.LostEverything, KeepKeys: true})},
		{name: "second_factor", change: code(account.AdminCodeOptions{Lost: account.LostSecondFactor})},
		{name: "password_key_rule", keyRule: true, change: password, withdraw: true},
		{name: "password", change: password},
		{name: "owner_removed", owner: true, change: func(t *testing.T, w *adminWorld, ann *access.User, _ access.Principal) error {
			_, err := w.f.svc.SetOwner(t.Context(), account.As(w.pr), ann.ID, false)
			return err
		}, withdraw: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := options{}
			if c.keyRule {
				o.rules = func() account.Rules {
					r := keyRules()
					r.RevokeKeysOnCredentialChange = true
					return r
				}
			}
			w := newAdminWorld(t, o, nil)
			ann := mustUser(t, w.f.mem, "ann", access.RoleAdmin)
			if c.owner {
				ann = mustOwner(t, w.f.mem, "anna")
			}
			annP := w.f.sessionPrincipal(t, ann, time.Now())
			own, err := w.f.svc.CreateInvite(t.Context(), annP, account.NewUser{Username: "annagain", Role: access.RoleAdmin}, 0)
			if err != nil {
				t.Fatalf("CreateInvite from ann's session = %v", err)
			}
			kept, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "colleague"}, 0)
			if err != nil {
				t.Fatalf("CreateInvite from root's session = %v", err)
			}
			if err := c.change(t, w, ann, annP); err != nil {
				t.Fatalf("%s = %v", c.name, err)
			}
			live, err := w.f.mem.LiveOneTimeTokens(t.Context(), []access.TokenPurpose{access.PurposeInvite}, time.Now())
			if err != nil {
				t.Fatalf("LiveOneTimeTokens: %v", err)
			}
			held := map[string]bool{}
			for i := range live {
				held[live[i].ID] = true
			}
			if held[own.ID] == c.withdraw {
				t.Errorf("after %s ann's invite stored = %t, want %t", c.name, held[own.ID], !c.withdraw)
			}
			if !held[kept.ID] {
				t.Errorf("after %s root's invite is gone, want it kept", c.name)
			}
		})
	}
}
