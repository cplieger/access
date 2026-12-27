package conformance

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/account"
)

// TestRemoveFactorEndsOtherSessions removes an authenticator app and a
// passkey through the Go call and the mounted handler under both policies,
// with and without ending the other sessions (OWASP ASVS 5.0 V7.4.3: a
// change of an authentication factor offers to end every other session):
// the factor goes, the caller's session stays, and every other session of
// the user ends exactly when asked.
func TestRemoveFactorEndsOtherSessions(t *testing.T) {
	t.Parallel()
	type removal struct {
		// arrange gives root the factor and answers the HTTP body and the
		// Go call for end, with the check that the factor is gone.
		arrange func(t testing.TB, w *world, c cred, end bool) (body string, call func() error, gone func() bool)
		name    string
	}
	removals := []removal{
		{name: "totp", arrange: func(t testing.TB, w *world, c cred, end bool) (string, func() error, func() bool) {
			code := codeNow(w.giveTOTP(t, "root"))
			p := w.principal(t, c)
			return jsonOf(t, accesshttp.FactorRemovalRequest{Code: code, EndOtherSessions: end}),
				func() error {
					return w.svc.RemoveTOTP(t.Context(), client(), p, account.Removal{Proof: account.ProofCode(access.NewSecret(code)), EndOtherSessions: end})
				},
				func() bool {
					_, found, err := w.mem.TOTPByUserID(t.Context(), w.user(t, "root").ID)
					return err == nil && !found
				}
		}},
		{name: "passkey", arrange: func(t testing.TB, w *world, c cred, end bool) (string, func() error, func() bool) {
			w.enrolPasskey(t, "root")
			p := w.principal(t, c)
			return jsonOf(t, accesshttp.FactorRemovalRequest{EndOtherSessions: end}),
				func() error {
					pks, _ := w.mem.PasskeysByUserID(t.Context(), w.user(t, "root").ID)
					return w.svc.RemovePasskey(t.Context(), client(), p, pks[0].ID, account.Removal{EndOtherSessions: end})
				},
				func() bool {
					pks, err := w.mem.PasskeysByUserID(t.Context(), w.user(t, "root").ID)
					return err == nil && len(pks) == 0
				}
		}},
	}
	for _, pol := range policies {
		for _, rm := range removals {
			for _, via := range []string{"go", "http"} {
				for _, end := range []bool{false, true} {
					t.Run(pol.name+"_"+rm.name+"_"+via+"_end_"+strconv.FormatBool(end), func(t *testing.T) {
						t.Parallel()
						w := newWorld(t, pol, options{owner: true})
						caller := sessionCred(w.session(t, "root", 0))
						other := sessionCred(w.session(t, "root", 0))
						body, call, gone := rm.arrange(t, w, caller, end)
						if via == "go" {
							if err := call(); err != nil {
								t.Fatalf("the removal: %v", err)
							}
						} else {
							route, id := "authTOTPRemove", ""
							if rm.name == "passkey" {
								pks, _ := w.mem.PasskeysByUserID(t.Context(), w.user(t, "root").ID)
								route, id = "authPasskeyRemove", strconv.FormatInt(pks[0].ID, 10)
							}
							if a := w.call(t, route, id, body, caller); a.status != http.StatusNoContent {
								t.Fatalf("%s answered %d %s, want 204", route, a.status, a.body)
							}
						}
						if !gone() {
							t.Error("the factor is still stored")
						}
						if !w.authenticates(t, caller) {
							t.Error("the caller's session ended")
						}
						if got := w.authenticates(t, other); got == end {
							t.Errorf("the other session authenticates %t with end_other_sessions %t", got, end)
						}
						ended := 0
						for _, k := range w.logKinds(t) {
							if k == account.EventUserSessionsRevoked {
								ended++
							}
						}
						if want := map[bool]int{false: 0, true: 1}[end]; ended != want {
							t.Errorf("%d user_sessions_revoked entries, want %d", ended, want)
						}
					})
				}
			}
		}
	}
}
