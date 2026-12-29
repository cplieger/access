package accesshttp

import (
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/errcode"
)

// ASVS 5.0 7.4.3 and the standard's rule 2.8: a factor removal's
// end_other_sessions ends every other session of the user in the same
// request, and leaves the session that sent it.
func TestFactorRemovalEndsOthersMounted(t *testing.T) {
	cases := []struct {
		route string
		opts  envOptions
		// remove arranges alice's factor and answers the removal request
		// sent on cookie with end_other_sessions set to end.
		remove func(t *testing.T, e *env, cookie *http.Cookie, end bool) *http.Request
	}{
		{route: "authTOTPRemove", opts: totpOn, remove: func(t *testing.T, e *env, cookie *http.Cookie, end bool) *http.Request {
			secret := e.giveTOTP(t, "alice@home", e.sealer)
			return e.post(t, "authTOTPRemove", jsonBody(t, FactorRemovalRequest{Code: codeNow(secret), EndOtherSessions: end}), cookie)
		}},
		{route: "authPasskeyRemove", opts: passkeys, remove: func(t *testing.T, e *env, cookie *http.Cookie, end bool) *http.Request {
			e.enrol(t, "alice@home")
			body := jsonBody(t, FactorRemovalRequest{EndOtherSessions: end})
			return e.at(t, "authPasskeyRemove", strconv.FormatInt(e.passkeyID(t, "alice@home"), 10), body, cookie)
		}},
	}
	for _, tc := range cases {
		for _, end := range []bool{false, true} {
			t.Run(tc.route+"_"+strconv.FormatBool(end), func(t *testing.T) {
				e := newEnv(t, tc.opts)
				cookie := e.recentSession(t, "alice@home")
				e.storedSession(t, "alice@home", 0, 0)
				r := tc.remove(t, e, cookie, end)
				before := e.sessionIDs(t, "alice@home")
				e.requireStatus(t, do(e.route(t, tc.route), r), http.StatusNoContent)
				want := []string{e.sessionIDOf(t, cookie)}
				if !end {
					want = before
				}
				if got := e.sessionIDs(t, "alice@home"); !slices.Equal(got, want) {
					t.Errorf("alice's sessions = %v, want %v", got, want)
				}
			})
		}
	}
}

// RFC 8259 §3: end_other_sessions is a JSON boolean; another type refuses
// the body as invalid_body with a malformed field (errcode.FieldMalformed)
// at end_other_sessions, before anything is removed or ended.
func TestFactorRemovalEndOthersTyped(t *testing.T) {
	e := newEnv(t, passkeys)
	cookie := e.recentSession(t, "alice@home")
	e.enrol(t, "alice@home")
	id := e.passkeyID(t, "alice@home")
	before := e.sessionIDs(t, "alice@home")
	w := do(e.route(t, "authPasskeyRemove"), e.at(t, "authPasskeyRemove", strconv.FormatInt(id, 10), `{"end_other_sessions":"yes"}`, cookie))
	got := e.requireRefused(t, w, access.CodeInvalidBody)
	if want := (errcode.FieldErrors{{Path: "end_other_sessions", Code: errcode.FieldMalformed}}); !slices.Equal(got.Fields, want) {
		t.Errorf("fields = %v, want %v", got.Fields, want)
	}
	if got := e.sessionIDs(t, "alice@home"); !slices.Equal(got, before) {
		t.Errorf("alice's sessions = %v, want %v kept", got, before)
	}
	if e.passkeyID(t, "alice@home") != id {
		t.Errorf("passkey %d not kept", id)
	}
}

// sessionIDs are name's stored session IDs, sorted.
func (e *env) sessionIDs(t *testing.T, name string) []string {
	t.Helper()
	ss, err := e.mem.SessionsByUserID(t.Context(), e.user(t, name).ID)
	if err != nil {
		t.Fatalf("SessionsByUserID: %v", err)
	}
	ids := make([]string, len(ss))
	for i := range ss {
		ids[i] = ss[i].ID
	}
	slices.Sort(ids)
	return ids
}
