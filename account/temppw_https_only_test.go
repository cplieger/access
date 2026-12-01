package account_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// plainEntry is what a correct temporary password sent over plain HTTP
// answers.
type plainEntry int

const (
	// redeems: a plain NextSetCredential ticket listing password.
	redeems plainEntry = iota
	// exposed: burned, answering ErrTemporaryPasswordExposed.
	exposed
	// burnedAsWrong: burned, answering as a wrong secret, for an account
	// the SSO mode keeps dormant.
	burnedAsWrong
)

// OWASP Authentication Cheat Sheet, "Authentication and Error Messages": a
// plain sign-in screen's hint that a temporary password works only over
// HTTPS is one answer per install, and the issue's https_only says the same.
// A correct entry over plain HTTP is decided by the same rules plus its
// account's own state: RequireSecondFactor and DisablePasswordLogin leave
// every account's next step, an owner's included, nothing to finish with
// over plain HTTP, while SSOOnly keeps every account dormant but an owner's,
// whose entry redeems there as on the default path.
func TestTemporaryPasswordHTTPSOnlyOneRule(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rules       account.Rules
		mode        account.SSOMode
		hint        bool
		owner, user plainEntry
	}{
		"rule_on":            {rules: account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, hint: true, owner: exposed, user: exposed},
		"password_login_off": {rules: account.Rules{DisablePasswordLogin: true}, hint: true, owner: exposed, user: exposed},
		"sso_only":           {mode: account.SSOOnly, hint: true, owner: redeems, user: burnedAsWrong},
		"none":               {owner: redeems, user: redeems},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, tc.rules, access.PosturePerRequest, nil)
			root := mustOwner(t, f.mem, "root")
			alice := mustUser(t, f.mem, "alice", access.RoleUser)
			setMode(t, f.mem, tc.mode)
			st, err := f.svc.State(t.Context(), plain(localClient))
			if err != nil {
				t.Fatalf("plain State: %v", err)
			}
			if st.TemporaryPasswordHTTPSOnly != tc.hint {
				t.Errorf("the plain hint = %t, want %t", st.TemporaryPasswordHTTPSOnly, tc.hint)
			}
			for _, step := range []struct {
				u    *access.User
				want plainEntry
			}{{root, tc.owner}, {alice, tc.user}} {
				u := step.u
				issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
				if err != nil {
					t.Fatalf("SetTemporaryPassword(%s): %v", u.Username, err)
				}
				if got := f.svc.TemporaryPasswordHTTPSOnly(issued); got != tc.hint {
					t.Errorf("%s: the issue's https_only = %t, want the install's %t", u.Username, got, tc.hint)
				}
				out, err := f.step1(t.Context(), plain(localClient), u.Username, issued.Password.Reveal())
				switch step.want {
				case redeems:
					if err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential || !slices.Equal(out.Pending.Methods, []access.Method{access.MethodPassword}) {
						t.Errorf("%s: a correct plain entry = %+v, %v; want a plain set_credential ticket listing password", u.Username, out.Pending, err)
					} else if got, _ := account.TicketOf(f.svc, out.Pending.Ticket); got.Secure {
						t.Errorf("%s: a plain entry minted a secure ticket", u.Username)
					}
				case exposed:
					if !errors.Is(err, account.ErrTemporaryPasswordExposed) {
						t.Errorf("%s: a correct plain entry = %v, want ErrTemporaryPasswordExposed", u.Username, err)
					}
				case burnedAsWrong:
					if !errors.Is(err, account.ErrInvalidCredentials) || errors.Is(err, access.ErrHTTPSRequired) {
						t.Errorf("%s: a correct plain entry = %v, want ErrInvalidCredentials alone", u.Username, err)
					}
				}
				if _, kept := tempRecord(t, f.mem, u.ID); kept {
					t.Errorf("%s: the record survived its correct plain entry", u.Username)
				}
				used := slices.ContainsFunc(usedEvents(f), func(e account.Event) bool { return e.UserID == u.ID && e.Plain })
				if !used {
					t.Errorf("%s: no temporary_password_used with plain set", u.Username)
				}
			}
			if tc.mode != account.SSOOnly {
				return
			}
			issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), root.ID, account.TemporaryPasswordOptions{})
			if err != nil {
				t.Fatalf("SetTemporaryPassword(root): %v", err)
			}
			out, err := f.step1(t.Context(), localClient, "root", issued.Password.Reveal())
			if err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential {
				t.Errorf("the owner's entry over HTTPS under SSOOnly = %+v, %v; want a set_credential ticket", out.Pending, err)
			}
		})
	}
}
