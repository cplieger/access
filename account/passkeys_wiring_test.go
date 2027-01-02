package account_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/urlform"
)

// passkeysOff wires passkeys to a relying party that is off now.
func passkeysOff(c *account.Config) {
	setPasskeys(c, func() *webauthn.RelyingParty { return nil })
}

// countingRows counts every PasskeysByUserID read, through the store and
// inside its Updates and Views.
type countingRows struct {
	account.Store
	n *atomic.Int64
}

func (c countingRows) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	c.n.Add(1)
	return accesstest.Direct(c.Store).PasskeysByUserID(ctx, userID)
}

func (c countingRows) Update(ctx context.Context, fn func(tx account.Tx) error) error {
	return c.Store.Update(ctx, func(tx account.Tx) error { return fn(countingRowsTx{Tx: tx, n: c.n}) })
}

func (c countingRows) View(ctx context.Context, fn func(tx account.Tx) error) error {
	return c.Store.View(ctx, func(tx account.Tx) error { return fn(countingRowsTx{Tx: tx, n: c.n}) })
}

type countingRowsTx struct {
	account.Tx
	n *atomic.Int64
}

func (c countingRowsTx) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	c.n.Add(1)
	return c.Tx.PasskeysByUserID(ctx, userID)
}

// TestPasskeyRowsReadOnlyWhenWired: with Rules.Passkeys zero no passkey
// row is a method, so a password sign-in, the user's own view, the admin
// list and the sign-in state read none, and count none; wired, the same
// calls read them.
func TestPasskeyRowsReadOnlyWhenWired(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		wire  func(*account.Config)
		name  string
		reads bool
	}{
		{name: "unwired"},
		{name: "wired", reads: true, wire: func(c *account.Config) {
			rp := newRP(t)
			setPasskeys(c, func() *webauthn.RelyingParty { return rp })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var n atomic.Int64
			p := newPW(t, pwOptions{edit: func(c *account.Config) {
				if tc.wire != nil {
					tc.wire(c)
				}
				c.Store = countingRows{Store: c.Store, n: &n}
			}})
			alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			addPasskey(t, p.mem, alice, rpID)
			admin := mustUser(t, p.mem, "root@home", adminRights)
			adminPr, _ := p.signedInVia(t, admin, access.MethodPassword)
			n.Store(0)
			in, err := p.login(t.Context(), localClient, "alice@home", goodPassword)
			if err != nil {
				t.Fatalf("password sign-in = %v", err)
			}
			pr, err := p.authenticate(t.Context(), in.Token)
			if err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			me, err := p.svc.Me(t.Context(), localClient, pr)
			if err != nil {
				t.Fatalf("Me = %v", err)
			}
			listed, err := p.svc.Users(t.Context(), adminPr)
			if err != nil {
				t.Fatalf("Users = %v", err)
			}
			if _, err := p.svc.State(t.Context(), localClient); err != nil {
				t.Fatalf("State = %v", err)
			}
			if got := n.Load(); (got > 0) != tc.reads {
				t.Errorf("PasskeysByUserID calls = %d, want reads %t", got, tc.reads)
			}
			want := 0
			if tc.reads {
				want = 1
			}
			if me.Methods.PasskeyCount != want {
				t.Errorf("Me.Methods.PasskeyCount = %d, want %d", me.Methods.PasskeyCount, want)
			}
			for i := range listed {
				if listed[i].User.ID == alice.ID && listed[i].PasskeyCount != want {
					t.Errorf("listed PasskeyCount = %d, want %d", listed[i].PasskeyCount, want)
				}
			}
		})
	}
}

// TestPasskeyResolvedOncePerOperation: every operation reads Rules.Passkeys
// once, so none mixes two relying parties, whatever guards and views it runs;
// a pending sign-in's passkey finish reads it before its take and never
// again.
func TestPasskeyResolvedOncePerOperation(t *testing.T) {
	t.Parallel()
	var (
		calls  atomic.Int64
		strict atomic.Bool
	)
	rp := newRP(t)
	p := newPK(t, pwOptions{
		rules: func() account.Rules {
			return account.Rules{RequireSecondFactor: strict.Load(), HTTPSOrigin: testHTTPSOrigin}
		},
		edit: func(c *account.Config) {
			setPasskeys(c, func() *webauthn.RelyingParty { calls.Add(1); return rp })
		},
	})
	alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	dev := accesstest.NewPasskeyDevice(t)
	p.enrol(t, alice, dev)
	bob := passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
	bobClient := localClient // a known device, which a first enrolment needs
	bobClient.Device = knownCookie(t, p.mem, bob)
	carol := passwordUser(t, p.mem, p.hasher, "carol@home", goodPassword)
	temp, err := p.svc.SetTemporaryPassword(t.Context(), socket, carol.ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	strict.Store(true)
	pr, _ := p.signedInVia(t, alice, access.MethodPassword)
	var sfTicket, enrolTicket, setTicket masked.Secret
	ticketOf := func(to *masked.Secret, out account.LoginResult, err error) error {
		if err == nil && out.Pending == nil {
			return errors.New("no pending sign-in")
		}
		if err == nil {
			*to = out.Pending.Ticket
		}
		return err
	}
	var sf, enrol, set account.PendingCeremony
	// mints are the steps that may make a session, which read the rules once
	// more for the policy in force then.
	mints := []string{
		"password_sign_in", "second_factor_finish", "enrolling_sign_in", "pending_passkey_finish", "temporary_password_sign_in",
		"set_credential_passkey_finish", "passkey_sign_in_finish", "step_up_finish",
	}
	once := func(t *testing.T, op string, run func() error) {
		t.Helper()
		calls.Store(0)
		if err := run(); err != nil {
			t.Fatalf("%s = %v", op, err)
		}
		want := int64(1)
		if slices.Contains(mints, op) {
			want = 2
		}
		if got := calls.Load(); got != want {
			t.Errorf("%s read the rules %d times, want %d", op, got, want)
		}
	}
	var login, stepUp, proof, add account.PendingCeremony
	for _, step := range []struct {
		run  func() error
		name string
	}{
		{name: "password_sign_in", run: func() error {
			out, err := p.step1(t.Context(), localClient, "alice@home", goodPassword)
			return ticketOf(&sfTicket, out, err)
		}},
		{name: "second_factor_begin", run: func() (err error) {
			sf, err = p.svc.SecondFactorPasskeyBegin(t.Context(), localClient, sfTicket)
			return err
		}},
		{name: "second_factor_finish", run: func() error {
			_, err := p.svc.SecondFactorPasskeyFinish(t.Context(), localClient, sf.ID, bytes.NewReader(dev.Assert(sf.Options)))
			return err
		}},
		{name: "enrolling_sign_in", run: func() error {
			out, err := p.step1(t.Context(), bobClient, "bob@home", goodPassword)
			return ticketOf(&enrolTicket, out, err)
		}},
		{name: "pending_passkey_begin", run: func() (err error) {
			enrol, err = p.svc.PendingPasskeyBegin(t.Context(), bobClient, enrolTicket)
			return err
		}},
		{name: "pending_passkey_finish", run: func() error {
			_, err := p.svc.PendingPasskeyFinish(t.Context(), bobClient, enrol.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(enrol.Options)))
			return err
		}},
		{name: "temporary_password_sign_in", run: func() error {
			out, err := p.step1(t.Context(), localClient, "carol@home", temp.Password.Reveal())
			return ticketOf(&setTicket, out, err)
		}},
		{name: "set_credential_passkey_begin", run: func() (err error) {
			set, err = p.svc.SetCredentialPasskeyBegin(t.Context(), localClient, setTicket, false)
			return err
		}},
		{name: "set_credential_passkey_finish", run: func() error {
			_, err := p.svc.SetCredentialPasskeyFinish(t.Context(), localClient, set.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(set.Options)))
			return err
		}},
		{name: "me", run: func() error { _, err := p.svc.Me(t.Context(), localClient, pr); return err }},
		{name: "state", run: func() error { _, err := p.svc.State(t.Context(), localClient); return err }},
		{name: "signals", run: func() error { _, err := p.svc.WebAuthnSignals(t.Context(), pr); return err }},
		{name: "passkey_sign_in_begin", run: func() (err error) {
			login, err = p.svc.PasskeyLoginBegin(t.Context(), localClient)
			return err
		}},
		{name: "passkey_sign_in_finish", run: func() error {
			_, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, login.ID, bytes.NewReader(dev.Assert(login.Options)))
			return err
		}},
		{name: "step_up_begin", run: func() (err error) {
			stepUp, err = p.svc.StepUpPasskeyBegin(t.Context(), localClient, pr)
			return err
		}},
		{name: "step_up_finish", run: func() error {
			issued, err := p.svc.StepUpPasskeyFinish(t.Context(), localClient, pr, stepUp.ID, bytes.NewReader(dev.Assert(stepUp.Options)))
			if err == nil {
				pr = p.principal(t, issued.Token)
			}
			return err
		}},
		{name: "proof_begin", run: func() (err error) {
			proof, err = p.svc.StepUpPasskeyBegin(t.Context(), localClient, pr)
			return err
		}},
		{name: "register_begin_with_proof", run: func() (err error) {
			add, err = p.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.ProofPasskey(proof.ID, dev.Assert(proof.Options)))
			return err
		}},
		{name: "register_finish", run: func() error {
			_, err := p.svc.PasskeyRegisterFinish(t.Context(), pr, add.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(add.Options)))
			return err
		}},
	} {
		once(t, step.name, step.run)
	}
}

// TestPasskeyBinding_WebAuthn7: a ceremony is bound by the spec's values,
// not by the relying party's pointer. A finish runs on the relying party
// Rules.Passkeys resolves to then: one rebuilt from the same RPConfig
// finishes it; one with another RP ID fails the rpIdHash step, and one that
// no longer expects the ceremony's origin fails the C.origin step
// (WebAuthn L3 §7.1 and §7.2).
func TestPasskeyBinding_WebAuthn7(t *testing.T) {
	t.Parallel()
	const host = "app.example.com"
	build := func(t *testing.T, cfg webauthn.RPConfig) *webauthn.RelyingParty {
		t.Helper()
		rp, err := webauthn.New(cfg)
		if err != nil {
			t.Fatalf("webauthn.New(%+v): %v", cfg, err)
		}
		return rp
	}
	origin, err := urlform.ParseOrigin("https://" + host)
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	base := webauthn.RPConfig{ID: host, DisplayName: "Example", Origins: []string{"https://" + host}}
	for _, tc := range []struct {
		cfg  webauthn.RPConfig
		name string
		ok   bool
		// ceremony is a refusal of the ceremony itself, begun under
		// another relying-party ID (WebAuthn L3 §7.1 step 13, §7.2 step
		// 15), where the others refuse the response.
		ceremony bool
	}{
		{name: "rebuilt_from_the_same_config", cfg: base, ok: true},
		{name: "another_rp_id", cfg: webauthn.RPConfig{ID: "example.com", DisplayName: "Example", Origins: []string{"https://" + host}}, ceremony: true},
		{name: "origin_no_longer_expected", cfg: webauthn.RPConfig{ID: host, DisplayName: "Example", Origins: []string{"https://other." + host}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var current atomic.Pointer[webauthn.RelyingParty]
			current.Store(build(t, base))
			p := newPW(t, pwOptions{edit: func(c *account.Config) { setPasskeys(c, current.Load) }})
			alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			pr, _ := p.signedInVia(t, alice, access.MethodPassword)
			check := func(t *testing.T, ceremony string, err error) {
				t.Helper()
				var oe *access.OriginError
				switch {
				case tc.ok && err != nil:
					t.Errorf("%s finish under %s = %v, want nil", ceremony, tc.name, err)
				case !tc.ok && err == nil:
					t.Errorf("%s finish under %s = nil, want a refusal", ceremony, tc.name)
				case tc.ceremony && !errors.Is(err, access.ErrCeremonyInvalid):
					t.Errorf("%s finish under %s = %v, want access.ErrCeremonyInvalid", ceremony, tc.name, err)
				case !tc.ceremony && (errors.As(err, &oe) || errors.Is(err, access.ErrCeremonyInvalid)):
					t.Errorf("%s finish under %s = %v, want the response's verification failure", ceremony, tc.name, err)
				}
			}
			dev := accesstest.NewPasskeyDevice(t)
			add, err := p.svc.PasskeyRegisterBegin(t.Context(), onPage(localClient, origin), pr, account.SecondFactorProof{})
			if err != nil {
				t.Fatalf("PasskeyRegisterBegin: %v", err)
			}
			body := dev.Register(add.Options)
			current.Store(build(t, tc.cfg))
			_, err = p.svc.PasskeyRegisterFinish(t.Context(), pr, add.ID, bytes.NewReader(body))
			check(t, "registration", err)

			current.Store(build(t, base))
			if !tc.ok {
				enrolled := accesstest.NewPasskeyDevice(t)
				reg, err := p.svc.PasskeyRegisterBegin(t.Context(), onPage(localClient, origin), pr, account.SecondFactorProof{})
				if err != nil {
					t.Fatalf("PasskeyRegisterBegin: %v", err)
				}
				if _, err := p.svc.PasskeyRegisterFinish(t.Context(), pr, reg.ID, bytes.NewReader(enrolled.Register(reg.Options))); err != nil {
					t.Fatalf("PasskeyRegisterFinish under the begin's relying party: %v", err)
				}
				dev = enrolled
			}
			login, err := p.svc.PasskeyLoginBegin(t.Context(), onPage(localClient, origin))
			if err != nil {
				t.Fatalf("PasskeyLoginBegin: %v", err)
			}
			assertion := dev.Assert(login.Options)
			current.Store(build(t, tc.cfg))
			_, err = p.svc.PasskeyLoginFinish(t.Context(), onPage(localClient, origin), login.ID, bytes.NewReader(assertion))
			check(t, "assertion", err)
		})
	}
}

// TestPasskeySignalsAfterTheLastPasskey: once the user's last passkey is
// removed, the payload accepts no credential, an empty list and never null
// (WebAuthn L3 §5.1.10.3, allAcceptedCredentialIds).
func TestPasskeySignalsAfterTheLastPasskey(t *testing.T) {
	t.Parallel()
	p := newPK(t, pwOptions{})
	alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	pk := p.enrol(t, alice, accesstest.NewPasskeyDevice(t))
	pr, _ := p.signedInVia(t, alice, access.MethodPassword)
	if err := p.svc.RemovePasskey(t.Context(), localClient, pr, pk.ID, account.Removal{}); err != nil {
		t.Fatalf("RemovePasskey = %v", err)
	}
	raw, err := p.svc.WebAuthnSignals(t.Context(), pr)
	if err != nil {
		t.Fatalf("WebAuthnSignals = %v", err)
	}
	if !bytes.Contains(raw, []byte(`"allAcceptedCredentialIds":[]`)) {
		t.Errorf("WebAuthnSignals = %s, want allAcceptedCredentialIds []", raw)
	}
}

// TestPasskeyCeremonyReadsConfigNow_WebAuthn13_4_3: the ceremony's timeout
// (WebAuthn L3 §13.4.3) runs on Config.Now, as account's own pending cache
// does, so the two never disagree: a ceremony finishes within its five
// minutes of Config.Now however far the wall clock moved.
func TestPasskeyCeremonyReadsConfigNow_WebAuthn13_4_3(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		frozen := time.Now()
		p := newPK(t, pwOptions{edit: func(c *account.Config) { c.Now = func() time.Time { return frozen } }})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		p.enrol(t, alice, dev)
		login, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin: %v", err)
		}
		time.Sleep(access.PasskeyCeremonyTimeout + time.Minute)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, login.ID, bytes.NewReader(dev.Assert(login.Options))); err != nil {
			t.Errorf("finish at the begin's Config.Now, the wall clock %s on = %v, want a sign-in", access.PasskeyCeremonyTimeout+time.Minute, err)
		}
	})
}
