package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestBreakGlassMounted checks the standard's rule 1.4 through the mounted
// handler: an owner holding a passkey cannot remove the password that is
// its one sign-in on the break-glass address, which answers 409
// auth_last_method with reason owner_needs_break_glass and keeps the
// password, while an account that is no owner removes it.
func TestBreakGlassMounted(t *testing.T) {
	const remove = "authPasswordRemove"
	for _, tc := range []struct {
		name   string
		user   string
		role   access.Role
		status int
	}{
		{name: "owner_refused", user: "root@home", role: access.RoleAdmin, status: http.StatusConflict},
		{name: "non_owner_removes", user: "alice@home", role: access.RoleUser, status: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, passkeys)
			e.createUser(t, tc.user, tc.role)
			e.enrol(t, tc.user)
			before := len(e.errs.all())
			w := do(e.route(t, remove), e.post(t, remove, passwordRemoveBody(t, testPassword), e.sessionCookie(t, tc.user)))
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			if tc.status != http.StatusConflict {
				return
			}
			if errs := e.errs.all()[before:]; len(errs) != 1 || errs[0].Code != access.CodeLastMethod || errs[0].Reason != account.ReasonOwnerNeedsBreakGlass {
				t.Errorf("errors %+v, want auth_last_method with reason owner_needs_break_glass", errs)
			}
			if e.user(t, tc.user).PasswordHash.IsZero() {
				t.Error("the refused removal removed the owner's password")
			}
		})
	}
}

// TestEnablingAnOwnerMounted checks the standard's rule 1.4 "at every
// ownership change" through the mounted handler: enabling a disabled owner
// that lacks the break-glass path, here an enabled password, answers 403
// auth_forbidden with reason owner_needs_break_glass and leaves it
// disabled.
func TestEnablingAnOwnerMounted(t *testing.T) {
	const update = "authAdminUserUpdate"
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	ann := e.user(t, "alice@home")
	ann.Role, ann.Owner, ann.Enabled, ann.PasswordHash = access.RoleAdmin, true, false, access.Hash{}
	if err := e.mem.UpdateUser(t.Context(), ann); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	before := len(e.errs.all())
	w := do(e.route(t, update), e.at(t, update, e.userID(t, "alice@home"), `{"enabled":true}`, root))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403: %s", w.Code, w.Body.String())
	}
	if errs := e.errs.all()[before:]; len(errs) != 1 || errs[0].Code != access.CodeForbidden || errs[0].Reason != account.ReasonOwnerNeedsBreakGlass {
		t.Errorf("errors %+v, want auth_forbidden with reason owner_needs_break_glass", errs)
	}
	if e.user(t, "alice@home").Enabled {
		t.Error("the refused enable stored the owner enabled")
	}
}
