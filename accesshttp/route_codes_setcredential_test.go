package accesshttp

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// setPasskeyFinish begins the set_credential passkey registration of
// ticket through the Service and answers its finish request with dev's
// registration (a fresh device when nil), edited, after between runs.
func (e *env) setPasskeyFinish(t testing.TB, ticket string, dev *accesstest.PasskeyDevice, edit func([]byte) []byte, between func()) *http.Request {
	t.Helper()
	pc, err := e.svc.SetCredentialPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, access.NewSecret(ticket))
	if err != nil {
		t.Fatalf("SetCredentialPasskeyBegin: %v", err)
	}
	if dev == nil {
		dev = accesstest.NewPasskeyDevice(t)
	}
	body := dev.Register(pc.Options)
	if edit != nil {
		body = edit(body)
	}
	if between != nil {
		between()
	}
	return finish(e.route(t, "authLoginSetPasskeyFinish"), pc.ID, body)
}

// ruleAtUpdate turns the second-factor rule on before the first Update
// after armed is set runs, as another verification under the rule would
// while a step runs.
type ruleAtUpdate struct {
	account.Store
	armed *atomic.Bool
}

func (s ruleAtUpdate) Update(ctx context.Context, fn func(tx account.Tx) error) error {
	if s.armed.CompareAndSwap(true, false) {
		if err := s.SetSessionPolicy(ctx, account.SessionPolicy{RequireSecondFactor: true}); err != nil {
			return err
		}
	}
	return s.Store.Update(ctx, fn)
}

func setCredentialScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	addSetPasswordScenarios(out)
	addSetPasskeyScenarios(out)
	return out
}

func addSetPasswordScenarios(out map[scenarioKey]scenario) {
	const route = "authLoginSetPassword"
	own := func(password string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice", access.RoleUser)
			ticket, _ := e.codeTicket(t, "alice")
			return e.setPassword(t, testOrigin, ticket, password)
		}
	}
	// Under the rule the replacement's NextEnrol set is the
	// passkey alone, which the app then refuses.
	refused := &atomic.Bool{}
	out[scenarioKey{route, access.CodeForbidden}] = scenario{opts: with(requireRule, flag(refused, refusePasskeys)), arrange: func(t *testing.T, e *env) *http.Request {
		r := own(chosenPassword)(t, e)
		refused.Store(true)
		return r
	}}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: trustLimits, arrange: func(t *testing.T, e *env) *http.Request {
		r := own(chosenPassword)(t, e)
		e.spendAccount(t, "alice")
		return r
	}}
	out[scenarioKey{route, access.CodeBusy}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := own(chosenPassword)(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = closing(envOptions{}, own(chosenPassword))
	out[scenarioKey{route, access.CodeTokenInvalid}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.setPassword(t, testOrigin, "not-a-ticket", chosenPassword)
	}}
	out[scenarioKey{route, access.CodePasswordLoginDisabled}] = scenario{opts: with(passkeys, envOptions{rules: func(r *account.Rules) { r.DisablePasswordLogin = true }}), arrange: own(chosenPassword)}
	out[scenarioKey{route, access.CodePasswordRejected}] = scenario{arrange: own("short")}
	out[scenarioKey{route, access.CodeBreachCheckUnavailable}] = scenario{opts: breachDown, arrange: own(chosenPassword)}
	// The rule applied while the step ran refuses its one-factor session.
	armed := &atomic.Bool{}
	out[scenarioKey{route, access.CodeSecondFactorRequired}] = scenario{opts: envOptions{store: func(m *accesstest.MemStore) account.Store { return ruleAtUpdate{Store: m, armed: armed} }}, arrange: func(t *testing.T, e *env) *http.Request {
		r := own(chosenPassword)(t, e)
		armed.Store(true)
		return r
	}}
}

func addSetPasskeyScenarios(out map[scenarioKey]scenario) {
	const begin, finishRoute = "authLoginSetPasskeyBegin", "authLoginSetPasskeyFinish"
	beginOf := func(t *testing.T, e *env, ticket string) *http.Request {
		return e.post(t, begin, jsonBody(t, TicketRequest{Ticket: ticket}))
	}
	ownTicket := func(t *testing.T, e *env) string {
		e.createUser(t, "alice", access.RoleUser)
		ticket, _ := e.codeTicket(t, "alice")
		return ticket
	}
	beginOwn := func(t *testing.T, e *env) *http.Request { return beginOf(t, e, ownTicket(t, e)) }
	out[scenarioKey{begin, access.CodeRateLimited}] = scenario{opts: with(passkeys, limited), arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOwn(t, e)
		e.spendRequest(t)
		return r
	}}
	out[scenarioKey{begin, access.CodeAccountsUnavailable}] = closing(passkeys, beginOwn)
	out[scenarioKey{begin, access.CodeTokenInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return beginOf(t, e, "not-a-ticket")
	}}
	out[scenarioKey{begin, access.CodePasskeysUnavailable}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOwn(t, e)
		e.rp.Store(nil)
		return r
	}}
	out[scenarioKey{begin, access.CodeOriginRefused}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return atPage(beginOwn(t, e), evilOrigin)
	}}

	finishOwn := func(newDev func(t *testing.T, e *env) *accesstest.PasskeyDevice, edit func([]byte) []byte, between func(t *testing.T, e *env)) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			ticket := ownTicket(t, e)
			var dev *accesstest.PasskeyDevice
			if newDev != nil {
				dev = newDev(t, e)
			}
			return e.setPasskeyFinish(t, ticket, dev, edit, func() {
				if between != nil {
					between(t, e)
				}
			})
		}
	}
	out[scenarioKey{finishRoute, access.CodeRateLimited}] = scenario{opts: with(passkeys, trustLimits), arrange: finishOwn(nil, nil, func(t *testing.T, e *env) { e.spendAccount(t, "alice") })}
	out[scenarioKey{finishRoute, access.CodeAccountsUnavailable}] = scenario{opts: passkeys, arrange: finishOwn(nil, nil, func(t *testing.T, e *env) { e.shutdown(t) })}
	out[scenarioKey{finishRoute, access.CodeTokenInvalid}] = scenario{opts: passkeys, arrange: finishOwn(nil, nil, func(t *testing.T, e *env) {
		e.setUser(t, "alice", func(u *access.User) { u.Enabled = false })
	})}
	out[scenarioKey{finishRoute, access.CodeDuplicateCredential}] = scenario{opts: passkeys, arrange: finishOwn(func(t *testing.T, e *env) *accesstest.PasskeyDevice {
		e.createUser(t, "root", access.RoleAdmin)
		return e.enrol(t, "root")
	}, nil, nil)}
	out[scenarioKey{finishRoute, access.CodePasskeysUnavailable}] = scenario{opts: passkeys, arrange: finishOwn(nil, nil, func(_ *testing.T, e *env) { e.rp.Store(nil) })}
	out[scenarioKey{finishRoute, access.CodeCeremonyInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := finishOwn(nil, nil, nil)(t, e)
		r.Header.Set(CeremonyHeader, "not-a-ceremony")
		return r
	}}
	out[scenarioKey{finishRoute, access.CodeNotDiscoverable}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return finishOwn(nil, func(b []byte) []byte { return notDiscoverable(t, b) }, nil)(t, e)
	}}
	out[scenarioKey{finishRoute, access.CodeRegistrationFailed}] = scenario{opts: passkeys, arrange: finishOwn(nil, func([]byte) []byte { return []byte(`{}`) }, nil)}
}
