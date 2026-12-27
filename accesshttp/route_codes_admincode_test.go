package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admincode"
)

// adminCode issues name an admin code answering lost out of band, as an
// app's admin socket does.
func (e *env) adminCode(t testing.TB, name string, lost account.Lost) account.IssuedAdminCode {
	t.Helper()
	issued, err := e.svc.IssueAdminCode(t.Context(), account.OutOfBand("cli"), e.user(t, name).ID, account.AdminCodeOptions{Lost: lost})
	if err != nil {
		t.Fatalf("IssueAdminCode(%s, %s): %v", name, lost, err)
	}
	return issued
}

// redeem is authLoginAdminCode's request for code from a page at origin.
func (e *env) redeem(t testing.TB, origin, code string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	rt := e.route(t, "authLoginAdminCode")
	return requestAt(origin, rt.Path, rt, jsonBody(t, AdminCodeRequest{Code: code}), cookies...)
}

// strangerCode is a well-formed admin code no issue drew.
func strangerCode() string {
	shown, _ := admincode.New()
	return shown.Reveal()
}

// adminCodeMisses is the misses the route's IP window admits before it
// answers rate_limited.
const adminCodeMisses = 10

func adminCodeScenarios() map[scenarioKey]scenario {
	const route = "authLoginAdminCode"
	return map[scenarioKey]scenario{
		{route, access.CodeTokenInvalid}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.redeem(t, testOrigin, strangerCode())
		}},
		{route, access.CodeRateLimited}: {arrange: func(t *testing.T, e *env) *http.Request {
			for range adminCodeMisses {
				do(e.route(t, route), e.redeem(t, testOrigin, strangerCode()))
			}
			return e.redeem(t, testOrigin, strangerCode())
		}},
		{route, access.CodeAccountsUnavailable}: {arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice", access.RoleUser)
			r := e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal())
			e.shutdown(t)
			return r
		}},
	}
}
