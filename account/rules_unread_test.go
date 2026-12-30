package account_test

import (
	"context"
	"errors"
	"net/http"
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
		c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
			if down.Load() {
				return account.Rules{}, errors.New(secretText)
			}
			return was(ctx, tx)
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
		switch err := f.svc.CheckRules(t.Context(), f.mem, gone); {
		case mode == account.SSOAlongside && err != nil:
			t.Errorf("%s: a save without the provider = %v", mode, err)
		case mode != account.SSOAlongside && !onOIDC(err):
			t.Errorf("%s: a save without the provider = %v, want a RulesError on OIDC", mode, err)
		}
	}
	p := newPW(t, pwOptions{edit: func(c *account.Config) {
		authn, err := access.New(account.AuthStore(c.Store), access.Config{Cookie: access.CookieConfig{SameSite: http.SameSiteStrictMode}})
		if err != nil {
			t.Fatalf("access.New: %v", err)
		}
		c.Authenticator = authn
	}})
	passwordOwner(t, p, "root@home")
	if err := p.svc.CheckRules(t.Context(), p.mem, account.Rules{OIDC: oidc.Method(nil)}); !onOIDC(err) {
		t.Errorf("a provider beside a Strict session cookie = %v, want a RulesError on OIDC", err)
	}
}

// inWrites makes c.Rules answer what it answered with edit applied inside a
// write alone: a save of the settings that has landed and that the app has not
// published yet.
func inWrites(c *account.Config, edit func(*account.Rules) error) {
	was := c.Rules
	c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
		r, err := was(ctx, tx)
		if tx != nil {
			err = errors.Join(err, edit(&r))
		}
		return r, err
	}
}

// A mode that sends people through the provider and a save that takes the
// provider away never both land.
func TestSSOModeUnderTheRulesOfItsWrite(t *testing.T) {
	t.Parallel()
	for _, to := range []account.SSOMode{account.SSOForLinked, account.SSOOnly} {
		var gone atomic.Bool
		f, _ := modeFixture(t, pwOptions{edit: func(c *account.Config) {
			inWrites(c, func(r *account.Rules) error {
				if gone.Load() {
					r.OIDC = account.OIDCMethod{}
				}
				return nil
			})
		}})
		gone.Store(true)
		if err := f.svc.ApplySSO(t.Context(), socket, to); !errors.Is(err, account.ErrOIDCUnavailable) {
			t.Errorf("%s after the provider went = %v, want ErrOIDCUnavailable", to, err)
		}
		if mode, set := modeOf(t, f.mem); set && mode != account.SSOAlongside {
			t.Errorf("the stored mode is %v", mode)
		}
	}
}

// A sign-in through a provider that a save has taken away meanwhile makes no
// session.
func TestSignInUnderTheRulesOfItsWrite(t *testing.T) {
	t.Parallel()
	var gone atomic.Bool
	f, _ := modeFixture(t, pwOptions{edit: func(c *account.Config) {
		inWrites(c, func(r *account.Rules) error {
			if gone.Load() {
				r.OIDC = account.OIDCMethod{}
			}
			return nil
		})
	}})
	u := linkedUser(t, f.pwFixture, "linked@home", "subject-y")
	cb := f.signInFlow(t)
	gone.Store(true)
	if _, err := f.complete(t, clientAt(1), cb); !errors.Is(err, account.ErrOIDCUnavailable) {
		t.Errorf("a sign-in after the provider went = %v, want ErrOIDCUnavailable", err)
	}
	if all, err := f.mem.SessionsByUserID(t.Context(), u.ID); err != nil || len(all) != 0 {
		t.Errorf("sessions = %d, %v; want none", len(all), err)
	}
	gone.Store(false)
	if out, err := f.complete(t, clientAt(1), f.signInFlow(t)); err != nil || out.Kind != account.OutcomeSignedIn {
		t.Errorf("a sign-in with the provider there = %+v, %v", out.Kind, err)
	}
}

// The session policy that a write applies is the one of its own rules: a rule
// that has been turned off since ends nobody's session.
func TestSessionPolicyUnderTheRulesOfItsWrite(t *testing.T) {
	t.Parallel()
	var off atomic.Bool
	f := newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) {
		inWrites(c, func(r *account.Rules) error {
			if off.Load() {
				r.RequireSecondFactor = false
			}
			return nil
		})
	}})
	storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
	passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	in, err := f.login(t.Context(), clientAt(1), "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("PasswordLogin: %v", err)
	}
	token := in.Token
	off.Store(true)
	f.set(secondFactorRule(true))
	if _, err := f.authenticate(t.Context(), token); err != nil {
		t.Errorf("a password session under a rule that is off again = %v", err)
	}
	if p, _, err := f.mem.SessionPolicy(t.Context()); err != nil || p.RequireSecondFactor {
		t.Errorf("the stored policy = %+v, %v", p, err)
	}
	off.Store(false)
	if _, err := f.authenticate(t.Context(), token); err == nil {
		t.Error("a password session goes on under the second-factor rule")
	}
}

// Whichever read of the rules fails, a sign-in leaves no session behind.
func TestSignInWhenAReadOfTheRulesFails(t *testing.T) {
	t.Parallel()
	var left atomic.Int64
	fail := func(c *account.Config) {
		was := c.Rules
		c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
			if left.Add(-1) == 0 {
				return account.Rules{}, errors.New("disk I/O error")
			}
			return was(ctx, tx)
		}
	}
	p := newPW(t, pwOptions{edit: fail})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	for n := int64(1); ; n++ {
		left.Store(n)
		in, err := p.login(t.Context(), clientAt(1), "alice@home", goodPassword)
		if left.Load() > 0 {
			if err != nil || in.Token.IsZero() {
				t.Fatalf("a sign-in whose reads all answer = %v", err)
			}
			if n < 3 {
				t.Fatalf("a sign-in reads the rules %d times", n-1)
			}
			return
		}
		if !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("read %d fails: %v, want ErrAuthBackend", n, err)
		}
		if all, listErr := p.mem.SessionsByUserID(t.Context(), u.ID); listErr != nil || len(all) != 0 {
			t.Errorf("read %d fails: %d sessions, %v", n, len(all), listErr)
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
