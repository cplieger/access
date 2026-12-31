package account_test

import (
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

// TestStepUpOfferIsAdmission pins Methods.StepUp to each step-up start's
// own admission: in every case a method is listed from a client exactly
// when its start, asked from that client, admits the user, so an offer
// never names a start that refuses.
func TestStepUpOfferIsAdmission(t *testing.T) {
	t.Parallel()
	type world struct {
		f      *sfFixture
		u      *access.User
		c      account.Client
		secret []byte
	}
	starts := []struct {
		run    func(t *testing.T, w *world, pr access.Principal) error
		method access.Method
	}{
		{method: access.MethodPassword, run: func(t *testing.T, w *world, pr access.Principal) error {
			_, err := w.f.stepUp(t.Context(), w.c, pr, goodPassword)
			return err
		}},
		{method: access.MethodPasskey, run: func(t *testing.T, w *world, pr access.Principal) error {
			_, err := w.f.svc.StepUpPasskeyBegin(t.Context(), w.c, pr)
			return err
		}},
		{method: access.MethodTOTP, run: func(t *testing.T, w *world, pr access.Principal) error {
			code := "000000"
			if w.secret != nil {
				code = codeNow(w.secret)
			}
			_, err := w.f.svc.StepUpCode(t.Context(), w.c, pr, code)
			return err
		}},
	}
	passkeyAt := func(t *testing.T, w *world, rp string) {
		t.Helper()
		if err := w.f.mem.CreatePasskey(t.Context(), &access.PasskeyCredential{UserID: w.u.ID, CredentialID: []byte("key-" + rp), RPID: rp, Name: rp}); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}
	}
	lockTOTP := func(t *testing.T, w *world) {
		t.Helper()
		storeFailure(t, w.f.mem, w.f.svc, account.FailureCount{Method: access.MethodTOTP, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Hour)}, "alice@home")
	}
	for _, tc := range []struct {
		arrange func(t *testing.T, w *world)
		rules   account.Rules
		name    string
		want    []access.Method
	}{
		{name: "password", want: []access.Method{access.MethodPassword}},
		{name: "password_locked_in_this_trust_context", want: []access.Method{}, arrange: func(t *testing.T, w *world) {
			seedLock(t, w.f.mem, w.f.svc, "alice@home", false)
		}},
		{name: "password_locked_in_the_other_trust_context", want: []access.Method{access.MethodPassword}, arrange: func(t *testing.T, w *world) {
			w.c.Device = w.f.deviceCookie(t, localClient, "alice@home", goodPassword)
			seedLock(t, w.f.mem, w.f.svc, "alice@home", false)
		}},
		{name: "passkey_at_the_relying_party", want: []access.Method{access.MethodPassword, access.MethodPasskey}, arrange: func(t *testing.T, w *world) {
			passkeyAt(t, w, rpID)
		}},
		{name: "passkey_under_another_relying_party_id", want: []access.Method{access.MethodPassword}, arrange: func(t *testing.T, w *world) {
			passkeyAt(t, w, "other.example")
		}},
		{name: "passkey_from_a_page_the_relying_party_refuses", want: []access.Method{access.MethodPassword}, arrange: func(t *testing.T, w *world) {
			passkeyAt(t, w, rpID)
			w.c.Origin = rejectedOrigin(t)
		}},
		{name: "code_held", want: []access.Method{access.MethodTOTP}, arrange: func(t *testing.T, w *world) {
			w.secret = sealTOTP(t, w.f.mem, w.f.sealer, w.u)
		}},
		{name: "code_locked_in_this_trust_context", want: []access.Method{}, arrange: func(t *testing.T, w *world) {
			w.secret = sealTOTP(t, w.f.mem, w.f.sealer, w.u)
			lockTOTP(t, w)
		}},
		{name: "code_no_key_opens", want: []access.Method{}, arrange: func(t *testing.T, w *world) {
			w.secret = sealTOTP(t, w.f.mem, sealed.NewEphemeral(), w.u)
		}},
		{name: "local_methods_dormant", want: []access.Method{}, arrange: func(t *testing.T, w *world) {
			passkeyAt(t, w, rpID)
			w.secret = sealTOTP(t, w.f.mem, w.f.sealer, w.u)
			storeMode(t, w.f.mem, account.SSOOnly)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.rules, pwOptions{})
			w := &world{f: f, u: passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), c: localClient}
			if tc.arrange != nil {
				tc.arrange(t, w)
			}
			pr, _ := f.signedInVia(t, w.u, access.MethodPasskey)
			me, err := f.svc.Me(t.Context(), w.c, pr)
			if err != nil {
				t.Fatalf("Me = %v", err)
			}
			if !slices.Equal(me.Methods.StepUp, tc.want) {
				t.Errorf("StepUp = %v, want %v", me.Methods.StepUp, tc.want)
			}
			for _, s := range starts {
				fresh, _ := f.signedInVia(t, w.u, access.MethodPasskey)
				err := s.run(t, w, fresh)
				if listed := slices.Contains(me.Methods.StepUp, s.method); listed != (err == nil) {
					t.Errorf("%s: listed %t, its start = %v", s.method, listed, err)
				}
			}
			code := "000000"
			if w.secret != nil {
				code = codeAt(w.secret, w.f.nextStep())
			}
			fresh, _ := f.signedInVia(t, w.u, access.MethodPasskey)
			if _, err := f.svc.StepUpPassword(t.Context(), w.c, fresh, masked.NewSecret(goodPassword), code); me.Methods.StepUpWithCode != (err == nil) {
				t.Errorf("the password with a code: offered %t, the call = %v", me.Methods.StepUpWithCode, err)
			}
		})
	}
}

// TestStepUpOfferIsAdmissionOIDC is TestStepUpOfferIsAdmission for single
// sign-on: listed exactly when OIDCStartStepUp begins the flow, so not for
// a user unlinked, linked at another issuer, or with single sign-on off.
func TestStepUpOfferIsAdmissionOIDC(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	for _, tc := range []struct {
		provider *oidc.Provider
		link     access.OIDCIdentity
		name     string
		want     bool
	}{
		{name: "linked_at_the_issuer", provider: rig.provider, link: rig.identity(), want: true},
		{name: "unlinked", provider: rig.provider},
		{name: "linked_at_another_issuer", provider: rig.provider, link: access.OIDCIdentity{Issuer: "https://old-idp.example", Subject: "alice@home"}},
		{name: "single_sign_on_off", link: rig.identity()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, _ := admitFixture(t, tc.provider)
			u := mustUser(t, f.mem, "alice@home", userRights)
			if !tc.link.IsZero() {
				linkIdentity(t, f.mem, u, tc.link)
			}
			p := f.sessionPrincipal(t, u, time.Now())
			me, err := f.svc.Me(t.Context(), startClient, p)
			if err != nil {
				t.Fatalf("Me = %v", err)
			}
			listed := slices.Contains(me.Methods.StepUp, access.MethodOIDC)
			_, startErr := f.svc.OIDCStartStepUp(startClient, p, httptest.NewRecorder(), startRequest(t), "/settings")
			if listed != tc.want || listed != (startErr == nil) {
				t.Errorf("listed %t, start = %v; want listed %t and the start agreeing", listed, startErr, tc.want)
			}
		})
	}
}
