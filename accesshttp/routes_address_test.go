package accesshttp

import (
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// digits asks for digits to username in the session of cookie and answers them.
func (e *env) digits(t *testing.T, box mailbox, username string, cookie *http.Cookie) string {
	t.Helper()
	e.requireStatus(t, do(e.route(t, "authAddressBegin"), e.post(t, "authAddressBegin", jsonBody(t, AddressRequest{Username: username}), cookie)), http.StatusOK)
	return box.next(t, account.LetterAddressCode)
}

func addAddressScenarios(out map[scenarioKey]scenario) {
	const begin, finishRoute = "authAddressBegin", "authAddressFinish"
	ask := func(username string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			return e.post(t, begin, jsonBody(t, AddressRequest{Username: username}), e.aliceSession(t))
		}
	}
	box := make(mailbox, 8)
	out[scenarioKey{begin, access.CodeRateLimited}] = scenario{opts: mailing(box), arrange: func(t *testing.T, e *env) *http.Request {
		cookie := e.aliceSession(t)
		e.digits(t, box, "alice@work.example", cookie)
		return e.post(t, begin, jsonBody(t, AddressRequest{Username: "alice@work.example"}), cookie)
	}}
	out[scenarioKey{begin, access.CodeMailBusy}] = scenario{opts: mailing(nil), arrange: ask("alice@work.example")}
	out[scenarioKey{begin, access.CodeAccountsUnavailable}] = closing(envOptions{}, ask("alice@work.example"))
	out[scenarioKey{begin, access.CodeUsernameInvalid}] = scenario{arrange: ask("alice")}
	out[scenarioKey{begin, access.CodeUsernameTaken}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.createUser(t, "bob@home", userRights)
		return ask("bob@home")(t, e)
	}}
	out[scenarioKey{begin, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: ask("gone@home")}
	out[scenarioKey{begin, access.CodeSSOOnly}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := ask("alice@work.example")(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}

	// typed is the finish with the right digits, after between has run. Each has its own
	// mailbox: the cases run side by side, and one would take another's digits.
	typed := func(username string, opts envOptions, between func(t *testing.T, e *env)) scenario {
		box := make(mailbox, 8)
		return scenario{opts: with(mailing(box), opts), arrange: func(t *testing.T, e *env) *http.Request {
			cookie := e.aliceSession(t)
			code := e.digits(t, box, username, cookie)
			if between != nil {
				between(t, e)
			}
			return e.post(t, finishRoute, jsonBody(t, AddressCodeRequest{Code: code}), cookie)
		}}
	}
	code := func(typed string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			return e.post(t, finishRoute, jsonBody(t, AddressCodeRequest{Code: typed}), e.aliceSession(t))
		}
	}
	out[scenarioKey{finishRoute, access.CodeCodeInvalid}] = scenario{arrange: code("123456")}
	out[scenarioKey{finishRoute, access.CodeInvalidBody}] = scenario{arrange: code("12345")}
	out[scenarioKey{finishRoute, access.CodeAccountsUnavailable}] = closing(envOptions{}, code("123456"))
	out[scenarioKey{finishRoute, access.CodeSessionExpired}] = typed("alice@work.example", vanishes, nil)
	out[scenarioKey{finishRoute, access.CodeUsernameTaken}] = typed("bob@home", envOptions{}, func(t *testing.T, e *env) { e.createUser(t, "bob@home", userRights) })
	out[scenarioKey{finishRoute, access.CodeSSOOnly}] = typed("alice@work.example", envOptions{}, func(t *testing.T, e *env) { e.keepDormant(t, "alice@home") })
}

// TestAddressOverHTTP: the page asks for digits, reads after a reload what it waits for,
// and the digits make the address the person's name.
func TestAddressOverHTTP(t *testing.T) {
	t.Parallel()
	box := make(mailbox, 1)
	e := newEnv(t, mailing(box))
	cookie := e.aliceSession(t)
	code := e.digits(t, box, "alice@work.example", cookie)
	me := decoded[MeResponse](t, e, do(e.route(t, "authMe"), request(e.route(t, "authMe"), "", cookie)), http.StatusOK)
	w := me.AddressWaiting
	if w == nil || w.Username != "alice@work.example" || w.TriesLeft != 5 || w.Failed || w.EndsAt.Sub(w.AgainAt) != 9*time.Minute || me.User.Username != "alice@home" {
		t.Fatalf("authMe waits for %+v as %s, want alice@work.example with 5 tries, again nine minutes before the end", w, me.User.Username)
	}
	me = decoded[MeResponse](t, e, do(e.route(t, "authAddressFinish"), e.post(t, "authAddressFinish", jsonBody(t, AddressCodeRequest{Code: code}), cookie)), http.StatusOK)
	if me.User.Username != "alice@work.example" || !me.User.AddressConfirmed || me.AddressWaiting != nil {
		t.Errorf("after the digits alice is %+v, waiting for %+v; want the new address, confirmed", me.User, me.AddressWaiting)
	}
	if evs := e.audits.all(); len(evs) != 0 && !evs[len(evs)-1].Success {
		t.Errorf("the audit has a refusal: %+v", evs)
	}
}
