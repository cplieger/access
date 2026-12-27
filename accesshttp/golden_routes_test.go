package accesshttp

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// answerPins is, for each response fixture of a union but a signed_in one
// (TestEveryArmFixtureIsPinned), the route answer it must have the shape
// of: the browser client's tests read these fixtures as the answers the
// routes send.
func answerPins() map[string]func(t *testing.T) *httptest.ResponseRecorder {
	return map[string]func(t *testing.T) *httptest.ResponseRecorder{
		"SignInOutcome.pending": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, with(passkeys, totpOn))
			body := jsonBody(t, CodeRequest{Ticket: e.recoveryTicket(t, "alice"), Code: knownRecoveryCode})
			return do(e.route(t, "authLoginRecoveryCode"), e.post(t, "authLoginRecoveryCode", body))
		},
		"EnrolmentOutcome.waiting": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, with(requireRule, totpOn, registration(account.RegistrationApproval)))
			var out RegistrationOutcome
			w := do(e.route(t, "authRegisterPassword"), e.post(t, "authRegisterPassword", registerBody(t, "carol", testPassword)))
			strictDecode(t, w.Body.Bytes(), &out)
			if out.Pending == nil {
				t.Fatalf("RegistrationOutcome = %+v, want pending", out)
			}
			return do(e.route(t, "authPendingTOTPFinish"), e.pendingTOTPFinish(t, out.Pending.Ticket))
		},
		"RegistrationOutcome.pending": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, with(requireRule, totpOn, registration(account.RegistrationApproval)))
			return do(e.route(t, "authRegisterPassword"), e.post(t, "authRegisterPassword", registerBody(t, "carol", testPassword)))
		},
		"RegistrationOutcome.waiting": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, registration(account.RegistrationApproval))
			return do(e.route(t, "authRegisterPassword"), e.post(t, "authRegisterPassword", registerBody(t, "carol", testPassword)))
		},
		"AdminCodeOutcome": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, passkeys)
			e.createUser(t, "alice", access.RoleUser)
			return do(e.route(t, "authLoginAdminCode"), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostEverything).Code.Reveal()))
		},
		"AdminCodeOutcome.signIn": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, envOptions{})
			e.createUser(t, "alice", access.RoleUser)
			return do(e.route(t, "authLoginAdminCode"), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal()))
		},
		"AdminCodeOutcome.sso": func(t *testing.T) *httptest.ResponseRecorder {
			e := newEnv(t, envOptions{})
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			e.createUser(t, "root", access.RoleAdmin)
			e.createUser(t, "alice", access.RoleUser)
			if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			return do(e.route(t, "authLoginAdminCode"), e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal()))
		},
	}
}

// TestEveryArmFixtureIsPinned requires answerPins to name every response
// fixture of a union but those setting signed_in, which set every optional
// field for the zero walk, as no one answer does.
func TestEveryArmFixtureIsPinned(t *testing.T) {
	t.Parallel()
	unions := map[reflect.Type]bool{}
	var want []string
	for _, f := range fixtures() {
		typ := reflect.TypeOf(f.value)
		if _, seen := unions[typ]; !seen && !f.request {
			unions[typ] = isUnion(t, typ)
		}
		if f.request || !unions[typ] {
			continue
		}
		body, err := json.Marshal(f.value)
		if err != nil {
			t.Fatal(err)
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(body, &keys); err != nil {
			t.Fatal(err)
		}
		if _, signedIn := keys["signed_in"]; !signedIn {
			want = append(want, f.name)
		}
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(answerPins())); !slices.Equal(got, want) {
		t.Errorf("answerPins names %v, want %v", got, want)
	}
}

// TestFixturesAreRouteAnswers requires each pinned fixture to have the
// shape of its route's real answer (requireAnswerShape).
func TestFixturesAreRouteAnswers(t *testing.T) {
	t.Parallel()
	for name, answer := range answerPins() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := answer(t)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d body %s, want 200", w.Code, w.Body)
			}
			requireAnswerShape(t, name, w.Body.Bytes())
		})
	}
}
