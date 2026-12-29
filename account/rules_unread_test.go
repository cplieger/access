package account_test

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// Settings that cannot be read are an outage of the app's store, never rules
// that are unset: every operation is refused as access.ErrAuthBackend before it
// asks the account store anything, and the log names the error's type alone.
func TestRulesThatCannotBeRead(t *testing.T) {
	t.Parallel()
	const secretText = "disk I/O error at /data/app.db"
	unread := func(c *account.Config, down *atomic.Bool) {
		was := c.Rules
		c.Rules = func() (account.Rules, error) {
			if down.Load() {
				return account.Rules{}, errors.New(secretText)
			}
			return was()
		}
	}
	for _, op := range operations() {
		if op.name == "SSO" { // the stored mode alone, which no rule changes
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			var down atomic.Bool
			w := newOpWorld(t, worldOptions{empty: op.empty, edit: func(c *account.Config) { unread(c, &down) }})
			call := op.prep(t, w, w.actorFor(t, op.class))
			down.Store(true)
			w.fs.resetRecord()
			mark := len(w.events.all())
			if err := call.run(t.Context()); !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, account.ErrRulesInvalid) {
				t.Errorf("%s = %v, want ErrAuthBackend", op.name, err)
			}
			if calls := w.fs.recorded(); len(calls) != 0 {
				t.Errorf("%s made %d store calls, first %s", op.name, len(calls), calls[0].name)
			}
			if n := len(w.events.all()) - mark; n != 0 {
				t.Errorf("%s emitted %d events", op.name, n)
			}
			for _, r := range w.logs.Records("") {
				if strings.Contains(recordText(r), secretText) {
					t.Errorf("the log holds the error's text: %s", recordText(r))
				}
			}
		})
	}
	// Nobody is signed out by it, and nothing they do counts as recent.
	t.Run("sessions_stay", func(t *testing.T) {
		t.Parallel()
		var down atomic.Bool
		p := newPW(t, pwOptions{edit: func(c *account.Config) { unread(c, &down) }})
		pr, token := p.signedInVia(t, passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword), access.MethodPassword)
		down.Store(true)
		if _, err := p.authenticate(t.Context(), token); err != nil {
			t.Errorf("a session's request = %v, want it admitted", err)
		}
		if err := p.svc.RequireRecentAuth(pr); !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("RequireRecentAuth = %v, want ErrAuthBackend", err)
		}
		down.Store(false)
		if err := p.svc.RequireRecentAuth(pr); err != nil {
			t.Errorf("RequireRecentAuth once they can be read = %v", err)
		}
	})
	t.Run("new", func(t *testing.T) {
		t.Parallel()
		var down atomic.Bool
		p := newPW(t, pwOptions{})
		cfg := otherProcess(t, p.cfg)
		down.Store(true)
		unread(&cfg, &down)
		if _, err := account.New(t.Context(), cfg); !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("New = %v, want ErrAuthBackend", err)
		}
	})
}

// A save that takes the provider away while the stored mode sends people
// through it would lock them out, and one that brings a provider beside a
// Strict session cookie would never see its callback.
func TestCheckRulesOnTheProvider(t *testing.T) {
	t.Parallel()
	onOIDC := func(err error) bool {
		re, ok := errors.AsType[*account.RulesError](err)
		return ok && re.Field == "OIDC"
	}
	for _, mode := range []account.SSOMode{account.SSOAlongside, account.SSOForLinked, account.SSOOnly} {
		f, _ := modeFixture(t, pwOptions{})
		storeMode(t, f.mem, mode)
		kept := f.next(account.Rules{})
		gone := kept
		gone.OIDC = account.OIDCMethod{}
		if err := f.svc.CheckRules(t.Context(), f.mem, kept); err != nil {
			t.Errorf("%s: a save that keeps the provider = %v", mode, err)
		}
		if err := f.svc.CheckRules(t.Context(), f.mem, gone); onOIDC(err) != (mode != account.SSOAlongside) {
			t.Errorf("%s: a save without the provider = %v", mode, err)
		}
	}
}

// The provider and the claim that proves its second factor may come in one
// save, and a provider alone is refused while the second-factor rule is on.
func TestCheckRulesBringsAProvider(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	rule := secondFactorRule(true)
	f := newSF(t, rule, pwOptions{})
	storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
	with := func(claim account.OIDCAdmission) account.Rules {
		r := f.next(rule)
		r.OIDC, r.OIDCMultiFactor = oidc.Method(rig.provider), claim
		return r
	}
	if err := f.svc.CheckRules(t.Context(), f.mem, with(account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}})); err != nil {
		t.Errorf("a provider with its claim = %v", err)
	}
	re, ok := errors.AsType[*account.RulesError](f.svc.CheckRules(t.Context(), f.mem, with(account.OIDCAdmission{})))
	if !ok || re.Field != "OIDCMultiFactor" {
		t.Errorf("a provider without its claim = %v, want a RulesError on OIDCMultiFactor", re)
	}
}
