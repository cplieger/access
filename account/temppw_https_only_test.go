package account_test

import (
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// OWASP Authentication Cheat Sheet, "Authentication and Error Messages": a
// plain sign-in screen's hint that a temporary password works only over
// HTTPS is one answer per install, the issue's https_only says the same,
// and a correct entry over plain HTTP is spent there exactly when they say
// so. Under SSOOnly the owner, whose local methods stay live, is decided by
// its own state, and the hint does not single it out.
func TestTemporaryPasswordHTTPSOnlyOneRule(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rules account.Rules
		mode  account.SSOMode
		want  bool
		// dormant is the plain answer for alice, a regular user the
		// mode keeps dormant: a wrong secret rather than the exposure.
		dormant bool
	}{
		"rule_on":            {rules: account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, want: true},
		"password_login_off": {rules: account.Rules{DisablePasswordLogin: true}, want: true},
		"sso_only":           {mode: account.SSOOnly, want: true, dormant: true},
		"none":               {},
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
			if st.TemporaryPasswordHTTPSOnly != tc.want {
				t.Errorf("the plain hint = %t, want %t", st.TemporaryPasswordHTTPSOnly, tc.want)
			}
			for _, u := range []*access.User{root, alice} {
				issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
				if err != nil {
					t.Fatalf("SetTemporaryPassword(%s): %v", u.Username, err)
				}
				if got := f.svc.TemporaryPasswordHTTPSOnly(issued); got != tc.want {
					t.Errorf("%s: the issue's https_only = %t, want %t", u.Username, got, tc.want)
				}
				out, err := f.step1(t.Context(), plain(localClient), u.Username, issued.Password.Reveal())
				_, kept := tempRecord(t, f.mem, u.ID)
				spent := err != nil && !kept
				if spent != tc.want {
					t.Errorf("%s: a correct plain entry = %+v, %v (record kept %t); spent there %t, want %t", u.Username, out.Pending, err, kept, spent, tc.want)
				}
				var wantErr error
				switch {
				case !tc.want:
				case tc.dormant && u == alice:
					wantErr = account.ErrInvalidCredentials
				default:
					wantErr = account.ErrTemporaryPasswordExposed
				}
				if wantErr != nil && !errors.Is(err, wantErr) {
					t.Errorf("%s: the plain entry = %v, want %v", u.Username, err, wantErr)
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
