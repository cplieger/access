package accesshttp

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// pastSession stores a password session of name signed in and stepped up
// two hours ago, active now, and returns its cookie.
func (e *env) pastSession(t *testing.T, name string) *http.Cookie {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: hex.EncodeToString(randomBytes(16)), UserID: e.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now.Add(-2 * time.Hour), LastActivity: now, AuthTime: now.Add(-2 * time.Hour), StepUpTime: now.Add(-2 * time.Hour),
	}
	if err := e.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return e.cookie(token)
}

// TestFullSignInRowsAskForAFullSignIn pins the standard's rules 4.2 and 4.3 on
// key creation, key rotation and the sign-on mode: a session there needs a
// recent full sign-in (NIST SP 800-63B-4 sec. 2.2.3: a one-factor
// reauthentication is not one). A session whose sign-in and step-up are both
// past the window, and one whose only recent proof is a code's step-up, are
// each refused at admission with reason full_sign_in, so the client asks for a
// full sign-in, never a code. A key holding the right still creates a key.
func TestFullSignInRowsAskForAFullSignIn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, route, body string
		opts              envOptions
	}{
		{name: "create_unscoped", route: "authKeyCreate", body: `{"label":"new","rights":["read"]}`},
		{name: "create_scoped", route: "authKeyCreate", body: `{"label":"new","rights":["read"]}`, opts: envOptions{}},
		{name: "rights", route: "authKeyRights", body: `{"rights":["read"]}`},
		{name: "resume", route: "authKeyResume"},
		{name: "rotate", route: "authKeyRotate"},
		{name: "sso_apply", route: "authAdminSSOApply", body: `{"mode":"alongside"}`},
	} {
		for proof, cookieOf := range map[string]func(*testing.T, *env) *http.Cookie{
			"sign_in_and_step_up_past": func(t *testing.T, e *env) *http.Cookie { return e.pastSession(t, "root@home") },
			"code_step_up_only":        func(t *testing.T, e *env) *http.Cookie { return e.codeSteppedUp(t, "root@home") },
		} {
			t.Run(tc.name+"_"+proof, func(t *testing.T) {
				t.Parallel()
				e := newEnv(t, tc.opts)
				e.rootSession(t)
				key := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
				keys := func() string {
					t.Helper()
					ks, err := e.mem.ListAPIKeys(t.Context())
					if err != nil {
						t.Fatalf("ListAPIKeys: %v", err)
					}
					return fmt.Sprintf("%+v", ks)
				}
				before := keys()
				rt := e.route(t, tc.route)
				errs := len(e.errs.all())
				w := do(rt, requestFor(rt, strconv.FormatInt(key.Key.ID, 10), tc.body, cookieOf(t, e)))
				got := e.errs.all()[errs:]
				if w.Code != http.StatusForbidden || len(got) != 1 || got[0].Code != access.CodeRecentAuthRequired || got[0].Reason != ReasonFullSignIn {
					t.Errorf("status %d, refusals %+v; want one 403 auth_recent_auth_required with reason full_sign_in", w.Code, got)
				}
				if after := keys(); after != before {
					t.Errorf("the keys changed:\n%s\nwant\n%s", after, before)
				}
			})
		}
	}
	t.Run("scoped_key_creates", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.rootSession(t)
		parent := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read", access.RightAPIKeys}})
		rt := e.route(t, "authKeyCreate")
		if w := do(rt, withBearer(requestFor(rt, "", `{"label":"child","rights":["read"]}`), parent.Plaintext)); w.Code != http.StatusCreated {
			t.Errorf("authKeyCreate by a key holding the right: status %d %s, want 201", w.Code, w.Body)
		}
	})
	t.Run("descriptor_marks_exactly_these", func(t *testing.T) {
		t.Parallel()
		want := map[string]bool{"authKeyCreate": true, "authKeyRights": true, "authKeyResume": true, "authKeyRotate": true, "authAdminSSOApply": true, "authAdminTemporaryPassword": true, "authAdminFactorsRemove": true}
		for _, rt := range newEnv(t, envOptions{}).h.Routes() {
			if rt.FullSignIn != want[rt.Name] {
				t.Errorf("%s FullSignIn = %t, want %t", rt.Name, rt.FullSignIn, want[rt.Name])
			}
		}
	})
}
