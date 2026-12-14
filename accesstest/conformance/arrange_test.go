package conformance

import (
	"bytes"
	"encoding/base32"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/totp"
)

// theOrigin is origin parsed, as a ceremony's begin takes it.
func theOrigin(t testing.TB) access.Origin {
	t.Helper()
	o, err := access.ParseOrigin(origin)
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	return o
}

// giveTOTP stores a TOTP record for name, sealed as account seals one,
// and returns its secret.
func (w *world) giveTOTP(t testing.TB, name string) []byte {
	t.Helper()
	u := w.user(t, name)
	secret := totp.NewSecret()
	sealed, err := w.sealer.SealAtRest("totp:"+strconv.FormatInt(u.ID, 10), secret)
	if err != nil {
		t.Fatalf("SealAtRest: %v", err)
	}
	if err := w.mem.SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: sealed, CreatedAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	return secret
}

// codeNow is secret's code for the current step.
func codeNow(secret []byte) string { return totp.Code(secret, totp.Step(time.Now())) }

// secretOf decodes an enrolment's base32 text (RFC 4648 sec. 6, unpadded).
func secretOf(t testing.TB, text access.Secret) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text.Reveal())
	if err != nil {
		t.Fatalf("decode the TOTP text: %v", err)
	}
	return b
}

// enrolTOTP enrols an authenticator app for name through the Service and
// returns its recovery code.
func (w *world) enrolTOTP(t testing.TB, name string) access.Secret {
	t.Helper()
	p := w.principal(t, sessionCred(w.session(t, name, 0)))
	en, err := w.svc.BeginTOTP(t.Context(), p)
	if err != nil {
		t.Fatalf("BeginTOTP: %v", err)
	}
	out, err := w.svc.FinishTOTP(t.Context(), client(), p, account.TOTPFinish{Ticket: en.Ticket, Code: codeNow(secretOf(t, en.Text))})
	if err != nil {
		t.Fatalf("FinishTOTP: %v", err)
	}
	return out.RecoveryCode
}

// enrolPasskey registers a new device's passkey for name through the
// Service and returns the device.
func (w *world) enrolPasskey(t testing.TB, name string) *accesstest.PasskeyDevice {
	t.Helper()
	dev := accesstest.NewPasskeyDevice(t)
	p := w.principal(t, sessionCred(w.session(t, name, 0)))
	pc, err := w.svc.PasskeyRegisterBegin(t.Context(), client(), p, theOrigin(t), account.SecondFactorProof{})
	if err != nil {
		t.Fatalf("PasskeyRegisterBegin: %v", err)
	}
	if _, err := w.svc.PasskeyRegisterFinish(t.Context(), p, pc.ID, bytes.NewReader(dev.Register(pc.Options))); err != nil {
		t.Fatalf("PasskeyRegisterFinish: %v", err)
	}
	return dev
}

// pending is name's pending sign-in after a correct secret, which its
// second factor, the second-factor rule or a temporary password makes pend.
func (w *world) pending(t testing.TB, name string, secret access.Secret) access.Secret {
	t.Helper()
	out, err := w.svc.PasswordLogin(t.Context(), client(), account.Credentials{Username: name, Password: secret})
	if err != nil || out.Pending == nil {
		t.Fatalf("PasswordLogin(%s) = %+v, %v; want a pending sign-in", name, out, err)
	}
	return out.Pending.Ticket
}

// temporaryPassword issues name a temporary password out of band.
func (w *world) temporaryPassword(t testing.TB, name string) access.Secret {
	t.Helper()
	out, err := w.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("conformance"), w.user(t, name).ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	return out.Password
}

// post is a same-origin request for name's route carrying c.
func (w *world) post(t testing.TB, name, id, body string, c cred) *http.Request {
	t.Helper()
	r := w.request(t, name, id, body)
	w.present(r, c)
	return r
}

// finish is a ceremony finish of name: the credential's JSON as the body
// and the ceremony in its header.
func (w *world) finish(t testing.TB, name, ceremony string, credential []byte, c cred) *http.Request {
	t.Helper()
	r := w.post(t, name, "", string(credential), c)
	r.Header.Set("X-Auth-Ceremony", ceremony)
	return r
}

// logKinds is every security-log entry's kind, in append order.
func (w *world) logKinds(t testing.TB) []account.EventKind {
	t.Helper()
	entries, err := w.mem.ListLog(t.Context(), account.LogRange{Limit: 10000})
	if err != nil {
		t.Fatalf("ListLog: %v", err)
	}
	out := make([]account.EventKind, len(entries))
	for i := range entries {
		out[i] = entries[i].Event.Kind
	}
	return out
}

// sortedKinds is ks sorted, so two lists compare as sets with counts.
func sortedKinds(ks []account.EventKind) []account.EventKind {
	out := slices.Clone(ks)
	slices.Sort(out)
	return out
}

// turnOn applies edit to the Rules from now on.
func (w *world) turnOn(edit func(*account.Rules)) { w.later.Store(&edit) }

// knownDevice is the device cookie a full password sign-in of name sets.
func (w *world) knownDevice(t testing.TB, name string) access.Secret {
	t.Helper()
	out, err := w.svc.PasswordLogin(t.Context(), client(), account.Credentials{Username: name, Password: access.NewSecret(password)})
	if err != nil || out.Pending != nil {
		t.Fatalf("PasswordLogin(%s) = %+v, %v; want a full sign-in", name, out.Pending, err)
	}
	return out.SignedIn.DeviceCookie
}

// enrolling is name's pending sign-in that must enrol a second factor
// under the second-factor rule, from the known device cl presents.
func (w *world) enrolling(t testing.TB, name string) (account.Client, access.Secret) {
	t.Helper()
	cl := client()
	cl.Device = w.knownDevice(t, name)
	w.turnOn(requireSecondFactor)
	out, err := w.svc.PasswordLogin(t.Context(), cl, account.Credentials{Username: name, Password: access.NewSecret(password)})
	if err != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol {
		t.Fatalf("PasswordLogin(%s) = %+v, %v; want a pending enrolment", name, out.Pending, err)
	}
	return cl, out.Pending.Ticket
}

// withDevice is r presenting the device cookie cl carries.
func (w *world) withDevice(r *http.Request, cl account.Client) *http.Request { //nolint:gocritic // hugeParam: the request's Client
	cfg := w.authn.Cookie().Derive("device", http.SameSiteLaxMode)
	r.AddCookie(&http.Cookie{Name: cfg.CookieName(), Value: cl.Device.Reveal()})
	return r
}
