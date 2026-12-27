package account_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// lookupWindow is, for each password path, the limiter window its breach
// lookup is charged to: the caller's IP request window where nothing proves
// an account, the account's lookup window where a session, a sign-in ticket
// or an invite does, whatever address the request comes from.
var lookupWindow = map[string]string{
	"SetupWithPassword":     "request",
	"RegisterPassword":      "request",
	"AcceptInvitePassword":  "lookup",
	"SetPassword":           "lookup",
	"SetCredentialPassword": "lookup",
}

// draftedPaths are the paths whose draft, under Rules.RequireSecondFactor,
// looks the password up on its own way.
var draftedPaths = map[string]bool{"SetupWithPassword": true, "RegisterPassword": true, "AcceptInvitePassword": true}

// acceptedPassword is a password every path's rules accept for alice.
const acceptedPassword = "violet-harbor-9" // gitleaks:allow (test fixture password)

// chargeFixture is a password path's world with the request and lookup
// windows at limit each, rule as Rules.RequireSecondFactor and mode as
// the breach check, against a fake that reports breachedPassword.
func chargeFixture(t *testing.T, mode account.BreachMode, rule bool, limit int) (*sfFixture, *hibp) {
	t.Helper()
	h := &hibp{breached: breachedPassword}
	r := account.Rules{Breach: mode, Registration: account.RegistrationOpen, RegistrationRights: signUpRights, SetupTokenRequired: tokenless, RequireSecondFactor: rule, HTTPSOrigin: testHTTPSOrigin}
	window := ratelimit.Rate{Limit: limit, Window: time.Hour}
	f := newSF(t, r, pwOptions{
		limiter: func(c *ratelimit.Config) { c.Request, c.Lookup = window, window },
		edit:    func(c *account.Config) { c.Breach = &http.Client{Transport: h} },
	})
	return f, h
}

// spendWindow charges path's lookup window once from outside the Service,
// as another request of the same caller would.
func spendWindow(t *testing.T, f *sfFixture, path string) error {
	t.Helper()
	switch {
	case lookupWindow[path] == "request":
		return f.limiter.Request(ratelimit.IPKey(localClient.IP()))
	case path == "AcceptInvitePassword":
		return f.limiter.Lookup(ratelimit.NameKey("alice@home"))
	}
	u, found, err := f.mem.UserByUsername(t.Context(), "alice@home")
	if err != nil || !found {
		t.Fatalf("UserByUsername(alice) = %t, %v", found, err)
	}
	return f.limiter.Lookup(ratelimit.UserKey(u.ID))
}

// requireRefusedOn fails unless err is the limiter's refusal on dimension.
func requireRefusedOn(t *testing.T, err error, dimension string) {
	t.Helper()
	if re, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || re.Dimension != dimension {
		t.Errorf("the set = %v, want the limiter's %s refusal", err, dimension)
	}
}

// TestBreachLookupCharges pins the rule for every path that sets a chosen
// password: each outbound breach lookup is charged once, before the call,
// to the window of the caller that triggered it, so a refused charge makes
// no call; BreachOff charges nothing. RegisterPassword's begin charges every
// call on the request window (TestRegistrationRequestLimit), which counts
// its lookup too.
func TestBreachLookupCharges(t *testing.T) {
	t.Parallel()
	for _, path := range passwordPaths {
		for _, rule := range []bool{false, true} {
			if rule && !draftedPaths[path.name] {
				continue
			}
			dimension := lookupWindow[path.name]
			t.Run(fmt.Sprintf("%s_rule_%t", path.name, rule), func(t *testing.T) {
				t.Parallel()
				t.Run("a_refused_charge_makes_no_call", func(t *testing.T) {
					t.Parallel()
					f, h := chargeFixture(t, account.BreachFailClosed, rule, 1)
					set := path.arrange(t, f)
					if err := spendWindow(t, f, path.name); err != nil {
						t.Fatalf("spending the window = %v", err)
					}
					hashed, before := f.counted.hashed.Load(), aliceHash(t, f)
					requireRefusedOn(t, set(acceptedPassword), dimension)
					if n := h.requests.Load(); n != 0 {
						t.Errorf("breach lookups = %d, want none past a refused charge", n)
					}
					if n := f.counted.hashed.Load() - hashed; n != 0 || !aliceHash(t, f).Equal(before) {
						t.Errorf("the refused set derived %d hashes or stored one, want neither", n)
					}
				})
				t.Run("each_lookup_charged_once", func(t *testing.T) {
					t.Parallel()
					f, h := chargeFixture(t, account.BreachFailClosed, rule, 2)
					set := path.arrange(t, f)
					for i := range 2 {
						err := set(breachedPassword)
						if pe, ok := errors.AsType[*access.PasswordError](err); !ok || pe.Reason != access.PasswordBreached {
							t.Fatalf("breached set %d = %v, want PasswordBreached", i+1, err)
						}
					}
					requireRefusedOn(t, set(breachedPassword), dimension)
					if n := h.requests.Load(); n != 2 {
						t.Errorf("breach lookups = %d, want 2: one per charge, none past the window", n)
					}
				})
				if path.name == "RegisterPassword" {
					return
				}
				t.Run("breach_off_charges_nothing", func(t *testing.T) {
					t.Parallel()
					f, h := chargeFixture(t, account.BreachOff, rule, 1)
					set := path.arrange(t, f)
					if err := set(acceptedPassword); err != nil {
						t.Fatalf("the set under BreachOff = %v, want accepted", err)
					}
					if err := spendWindow(t, f, path.name); err != nil || h.requests.Load() != 0 {
						t.Errorf("after a set under BreachOff the window refuses (%v) or %d lookups ran, want it unspent and none", err, h.requests.Load())
					}
				})
			})
		}
	}
}

// TestProvenLookupFollowsTheAccount: a signed-in, ticket or invite path
// charges the proven account's window whatever address each request comes
// from, so a caller rotating IP keys gets no more lookups.
func TestProvenLookupFollowsTheAccount(t *testing.T) {
	t.Parallel()
	t.Run("AcceptInvitePassword", func(t *testing.T) {
		t.Parallel()
		f, h := chargeFixture(t, account.BreachFailClosed, false, 1)
		root := mustOwner(t, f.mem, "root@home")
		inv, err := f.svc.CreateInvite(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.NewUser{Username: "alice@home", Rights: userRights}, 0)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		accept := func(c account.Client) error {
			_, err := f.svc.AcceptInvitePassword(t.Context(), c, account.AcceptInvite{Token: inv.Plaintext, Password: access.NewSecret(breachedPassword)})
			return err
		}
		requirePasswordError(t, accept(clientAt(1)), access.PasswordBreached)
		requireRefusedOn(t, accept(clientAt(2)), "lookup")
		if n := h.requests.Load(); n != 1 {
			t.Errorf("breach lookups = %d, want 1 from two IP keys", n)
		}
	})
	t.Run("SetCredentialPassword", func(t *testing.T) {
		t.Parallel()
		f, h := chargeFixture(t, account.BreachFailClosed, false, 1)
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		_, err := f.svc.SetCredentialPassword(t.Context(), clientAt(1), ticket, access.NewSecret(breachedPassword))
		requirePasswordError(t, err, access.PasswordBreached)
		_, err = f.svc.SetCredentialPassword(t.Context(), clientAt(2), ticket, access.NewSecret(breachedPassword))
		requireRefusedOn(t, err, "lookup")
		if n := h.requests.Load(); n != 1 {
			t.Errorf("breach lookups = %d, want 1 from two IP keys", n)
		}
	})
	t.Run("SetPassword", func(t *testing.T) {
		t.Parallel()
		f, h := chargeFixture(t, account.BreachFailClosed, false, 1)
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr := f.sessionPrincipal(t, alice, time.Now())
		for i, c := range []account.Client{clientAt(1), clientAt(2)} {
			_, err := f.svc.SetPassword(t.Context(), c, pr, access.NewSecret(goodPassword), access.NewSecret(breachedPassword))
			if i == 0 {
				requirePasswordError(t, err, access.PasswordBreached)
				continue
			}
			requireRefusedOn(t, err, "lookup")
		}
		if n := h.requests.Load(); n != 1 {
			t.Errorf("breach lookups = %d, want 1 from two IP keys", n)
		}
	})
}

// TestSetPasswordLooksUpAfterTheProof: a change looks the new password up
// only once current verified, so a session without current, a stolen one,
// can neither reach the breach service nor spend the account's lookup
// window and so block its holder's own change; a first password, which
// needs no current, is charged after the password rules.
func TestSetPasswordLooksUpAfterTheProof(t *testing.T) {
	t.Parallel()
	t.Run("a_wrong_current_password_spends_nothing", func(t *testing.T) {
		t.Parallel()
		f, h := chargeFixture(t, account.BreachFailClosed, false, 1)
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr := f.sessionPrincipal(t, alice, time.Now())
		for range 3 {
			if _, err := f.svc.SetPassword(t.Context(), localClient, pr, access.NewSecret(wrongPassword), access.NewSecret(breachedPassword)); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("SetPassword with a wrong current password = %v, want ErrInvalidCredentials", err)
			}
		}
		if n := h.requests.Load(); n != 0 {
			t.Errorf("breach lookups = %d, want none before current verifies", n)
		}
		_, err := f.svc.SetPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword), access.NewSecret(breachedPassword))
		requirePasswordError(t, err, access.PasswordBreached)
	})
	t.Run("a_refusal_after_the_proof_clears_the_record_alone", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			check  func(t *testing.T, err error)
			name   string
			pw     string
			filled bool
		}{
			{name: "breached", pw: breachedPassword, check: func(t *testing.T, err error) { requirePasswordError(t, err, access.PasswordBreached) }},
			{name: "lookup_window_full", pw: acceptedPassword, filled: true, check: func(t *testing.T, err error) { requireRefusedOn(t, err, "lookup") }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				f, _ := chargeFixture(t, account.BreachFailClosed, false, 1)
				alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
				pr := f.sessionPrincipal(t, alice, time.Now())
				storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodPassword, Count: 3}, "alice@home")
				if tc.filled {
					if err := spendWindow(t, f, "SetPassword"); err != nil {
						t.Fatalf("spending the window = %v", err)
					}
				}
				before := aliceHash(t, f)
				_, err := f.svc.SetPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword), access.NewSecret(tc.pw))
				tc.check(t, err)
				if rec, found := failureOf(t, f.mem, f.svc, "alice@home", access.MethodPassword, false); found {
					t.Errorf("the password's record after its current password verified = %+v, want it cleared", rec)
				}
				if !aliceHash(t, f).Equal(before) {
					t.Error("the refused change replaced the password's hash")
				}
			})
		}
	})
	t.Run("a_first_password_is_charged_after_the_rules", func(t *testing.T) {
		t.Parallel()
		f, h := chargeFixture(t, account.BreachFailClosed, false, 1)
		fresh := passwordUser(t, f.mem, nil, "fresh", "")
		pr := f.sessionPrincipal(t, fresh, time.Now())
		if _, err := f.svc.SetPassword(t.Context(), localClient, pr, access.Secret{}, access.NewSecret("short")); err == nil {
			t.Fatal("a short first password was accepted")
		}
		_, err := f.svc.SetPassword(t.Context(), localClient, pr, access.Secret{}, access.NewSecret(breachedPassword))
		requirePasswordError(t, err, access.PasswordBreached)
		_, err = f.svc.SetPassword(t.Context(), localClient, pr, access.Secret{}, access.NewSecret(breachedPassword))
		requireRefusedOn(t, err, "lookup")
		if n := h.requests.Load(); n != 1 {
			t.Errorf("breach lookups = %d, want 1", n)
		}
	})
}

// refuseSetup refuses only setup's OpCreateUser.
type refuseSetup struct{}

func (refuseSetup) SingleUser() bool { return false }

func (refuseSetup) Authorize(ctx context.Context, d account.Decision) error {
	if d.Op == account.OpCreateUser && d.Via == account.ViaSetup {
		return &account.PolicyError{Op: d.Op, Reason: "no_setup"}
	}
	return account.RightsPolicy{}.Authorize(ctx, d)
}

// TestSetupAsksPolicyBeforeLookup: a setup the Policy refuses answers that
// refusal before any breach lookup, direct or as a draft.
func TestSetupAsksPolicyBeforeLookup(t *testing.T) {
	t.Parallel()
	for _, rule := range []bool{false, true} {
		t.Run(fmt.Sprintf("rule_%t", rule), func(t *testing.T) {
			t.Parallel()
			h := &hibp{breached: breachedPassword}
			r := account.Rules{Breach: account.BreachFailClosed, SetupTokenRequired: tokenless, RequireSecondFactor: rule, HTTPSOrigin: testHTTPSOrigin}
			f := newSF(t, r, pwOptions{edit: func(c *account.Config) {
				c.Breach, c.Policy = &http.Client{Transport: h}, refuseSetup{}
			}})
			if _, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner@home")); !errors.Is(err, account.ErrPolicyRefused) {
				t.Errorf("a setup the Policy refuses = %v, want ErrPolicyRefused", err)
			}
			if n := h.requests.Load(); n != 0 {
				t.Errorf("breach lookups = %d, want none before the Policy's answer", n)
			}
		})
	}
}

// TestEndedRequestChargesNoLookup: a request whose context ended before its
// breach lookup answers that end and spends no slot of the window, whose
// slots are never refunded.
func TestEndedRequestChargesNoLookup(t *testing.T) {
	t.Parallel()
	f, h := chargeFixture(t, account.BreachFailClosed, false, 1)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	in := account.SetupPassword{Username: "alice@home", Password: access.NewSecret(breachedPassword)}
	if _, err := f.svc.SetupWithPassword(ended, localClient, in); !errors.Is(err, context.Canceled) {
		t.Fatalf("a setup on an ended context = %v, want context.Canceled", err)
	}
	_, err := f.svc.SetupWithPassword(t.Context(), localClient, in)
	requirePasswordError(t, err, access.PasswordBreached)
	if n := h.requests.Load(); n != 1 {
		t.Errorf("breach lookups = %d, want 1: none for the ended request", n)
	}
}
