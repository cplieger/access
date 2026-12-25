package webauthn_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/webauthn"
)

// methodRig is the operation set over one relying party at
// https://example.com, two accounts, and a fixed begin time far from the
// wall clock, so a ceremony that verifies read the now it was handed.
type methodRig struct {
	begun  time.Time
	set    wiring.PasskeyOps
	origin access.Origin
	alice  *access.User
	bob    *access.User
}

func newMethodRig(t *testing.T) *methodRig {
	t.Helper()
	rp, err := webauthn.New(webauthn.RPConfig{ID: "example.com", DisplayName: "Example"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	set, ok := wiring.ResolvePasskeys(webauthn.Method(func() *webauthn.RelyingParty { return rp }))
	if !ok {
		t.Fatal("ResolvePasskeys(Method(rp)) = false, want the set")
	}
	origin, err := access.ParseOrigin("https://example.com")
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	return &methodRig{
		begun:  time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC),
		set:    set,
		origin: origin,
		alice:  &access.User{ID: 1, Username: "alice", WebAuthnHandle: []byte("alice's user handle")},
		bob:    &access.User{ID: 2, Username: "bob", WebAuthnHandle: []byte("bob's user handle")},
	}
}

// beginLogin is r's BeginLogin with its state opened, as account opens it
// at the finish.
func (r *methodRig) beginLogin(t *testing.T) (json.RawMessage, wiring.Ceremony) {
	t.Helper()
	options, state, err := r.set.BeginLogin(r.origin, r.begun)
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	c, err := r.set.OpenLogin(state, r.origin)
	if err != nil {
		t.Fatalf("OpenLogin: %v", err)
	}
	return options, c
}

// enrol registers dev for u through the set and answers the record.
func (r *methodRig) enrol(t *testing.T, u *access.User, dev *accesstest.PasskeyDevice) access.PasskeyCredential {
	t.Helper()
	options, c, err := r.set.BeginRegistration(u, nil, r.origin, r.begun)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	cred, err := r.set.FinishRegistration(u, c, bytes.NewReader(dev.Register(options)), r.begun)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return cred
}

// records is a finder over fixed accounts and their records, by user
// handle; it counts its calls and keeps the handle last asked.
type records struct {
	creds map[int64][]access.PasskeyCredential
	users []*access.User
	asked []byte
	calls int
}

func (f *records) find(_ context.Context, handle, credID []byte) (*access.User, access.PasskeyCredential, bool, error) {
	f.calls++
	f.asked = bytes.Clone(handle)
	for _, u := range f.users {
		if !bytes.Equal(u.WebAuthnHandle, handle) {
			continue
		}
		for _, c := range f.creds[u.ID] {
			if bytes.Equal(c.CredentialID, credID) {
				return u, c, true, nil
			}
		}
	}
	return nil, access.PasskeyCredential{}, false, nil
}

// heldBy is a step-up's finder: the user identified before the ceremony and
// its record credID, whatever handle is asked.
func heldBy(u *access.User, creds ...access.PasskeyCredential) wiring.PasskeyFinder {
	return func(_ context.Context, _, credID []byte) (*access.User, access.PasskeyCredential, bool, error) {
		for _, c := range creds {
			if bytes.Equal(c.CredentialID, credID) {
				return u, c, true, nil
			}
		}
		return nil, access.PasskeyCredential{}, false, nil
	}
}

// TestMethod_nilIsTheZeroValue checks that a nil func wires nothing: Method
// answers the carrier's zero value (The Go Programming Language
// Specification, The zero value), which reads unwired and resolves to no
// set.
func TestMethod_nilIsTheZeroValue(t *testing.T) {
	t.Parallel()
	m := webauthn.Method(nil)
	if !reflect.DeepEqual(m, wiring.Passkeys{}) || wiring.PasskeysWired(m) {
		t.Errorf("Method(nil) = %+v, wired %t; want the zero value, unwired", m, wiring.PasskeysWired(m))
	}
	if _, ok := wiring.ResolvePasskeys(m); ok {
		t.Error("ResolvePasskeys(Method(nil)) = true, want false")
	}
}

// TestMethod_resolvesCurrentOnce checks that each resolution calls current
// once and builds the set over the relying party it answered, and that a nil
// *RelyingParty is off now: wired, resolving to no set, never boxed into a
// set that reads as on (Go FAQ, "Why is my nil error value not equal to
// nil?").
func TestMethod_resolvesCurrentOnce(t *testing.T) {
	t.Parallel()
	first, err := webauthn.New(webauthn.RPConfig{ID: "example.com"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	second, err := webauthn.New(webauthn.RPConfig{ID: "login.example.com"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var off *webauthn.RelyingParty
	for _, c := range []struct {
		rp     *webauthn.RelyingParty
		name   string
		wantID string
	}{
		{name: "a relying party", rp: first, wantID: "example.com"},
		{name: "another relying party", rp: second, wantID: "login.example.com"},
		{name: "a nil relying party", rp: off},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			m := webauthn.Method(func() *webauthn.RelyingParty {
				calls++
				return c.rp
			})
			if !wiring.PasskeysWired(m) || calls != 0 {
				t.Fatalf("PasskeysWired = %t after %d calls, want wired without a call", wiring.PasskeysWired(m), calls)
			}
			for i := 1; i <= 2; i++ {
				set, ok := wiring.ResolvePasskeys(m)
				if ok != (c.rp != nil) || set.ID != c.wantID || calls != i {
					t.Errorf("resolution %d = ID %q, %t after %d calls; want ID %q, %t after %d", i, set.ID, ok, calls, c.wantID, c.rp != nil, i)
				}
			}
		})
	}
}

// TestMethod_WebAuthn7_1_registration runs a registration through the set:
// the begin answers the bare PublicKeyCredentialCreationOptionsJSON
// dictionary (WebAuthn L3 §5.1.8) whose timeout is the ceremony's
// (access.PasskeyCeremonyTimeout), and the finish answers the credential
// record (WebAuthn L3 §7.1) with no Name, which Name derives.
func TestMethod_WebAuthn7_1_registration(t *testing.T) {
	t.Parallel()
	r := newMethodRig(t)
	options, c, err := r.set.BeginRegistration(r.alice, nil, r.origin, r.begun)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	var dict struct {
		Rp      struct{ ID string }
		User    struct{ ID string }
		Timeout int64
	}
	if err := json.Unmarshal(options, &dict); err != nil || dict.Rp.ID != "example.com" || dict.User.ID != "YWxpY2UncyB1c2VyIGhhbmRsZQ" {
		t.Errorf("options %s (%v), want rp.id example.com and user.id alice's handle", options, err)
	}
	if dict.Timeout != access.PasskeyCeremonyTimeout.Milliseconds() {
		t.Errorf("options timeout %d, want %d", dict.Timeout, access.PasskeyCeremonyTimeout.Milliseconds())
	}
	dev := accesstest.NewPasskeyDevice(t)
	cred, err := r.set.FinishRegistration(r.alice, c, bytes.NewReader(dev.Register(options)), r.begun.Add(time.Minute))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if !bytes.Equal(cred.CredentialID, dev.CredentialID) || cred.UserID != r.alice.ID || cred.RPID != "example.com" || cred.Name != "" {
		t.Errorf("credential = %+v, want dev's for alice under example.com with no Name", cred)
	}
	if got := r.set.Name(cred.AAGUID, []string{"Passkey 1"}); got != "Passkey 2" {
		t.Errorf("Name(the zero AAGUID, [Passkey 1]) = %q, want Passkey 2", got)
	}
}

// TestMethod_WebAuthn7_2_assertion runs both assertion kinds through the
// set: FinishAssertion identifies the credential through the finder alone,
// called once (WebAuthn L3 §7.2's identification step), stores nothing, and
// answers the custody update at the now it was handed, with the asserted
// count and flags and the signCount step's clone signal.
func TestMethod_WebAuthn7_2_assertion(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		stored    uint32
		regressed bool
	}{
		{name: "an advancing count"},
		{name: "a count not above the stored one", stored: 1000, regressed: true},
	} {
		t.Run("login "+c.name, func(t *testing.T) {
			t.Parallel()
			r := newMethodRig(t)
			dev := accesstest.NewPasskeyDevice(t)
			cred := r.enrol(t, r.alice, dev)
			cred.SignCount = c.stored
			options, cer := r.beginLogin(t)
			f := &records{users: []*access.User{r.alice, r.bob}, creds: map[int64][]access.PasskeyCredential{r.alice.ID: {cred}}}
			at := r.begun.Add(time.Minute)
			a, err := r.set.FinishAssertion(t.Context(), cer, bytes.NewReader(dev.Assert(options)), f.find, at)
			if err != nil {
				t.Fatalf("FinishAssertion: %v", err)
			}
			if a.User != r.alice || !bytes.Equal(a.CredentialID, dev.CredentialID) {
				t.Errorf("assertion = %+v, want alice's credential", a)
			}
			want := access.PasskeyLoginUpdate{At: at, SignCount: dev.SignCount, RawFlags: 0x1d, CloneWarning: c.regressed}
			if a.Update != want {
				t.Errorf("Update = %+v, want %+v", a.Update, want)
			}
			if f.calls != 1 || !bytes.Equal(f.asked, r.alice.WebAuthnHandle) {
				t.Errorf("finder called %d times for %q, want once for alice's handle", f.calls, f.asked)
			}
		})
	}
	t.Run("reauthentication", func(t *testing.T) {
		t.Parallel()
		r := newMethodRig(t)
		dev := accesstest.NewPasskeyDevice(t)
		cred := r.enrol(t, r.alice, dev)
		options, cer, err := r.set.BeginReauthentication(r.alice, []access.PasskeyCredential{cred}, r.origin, r.begun)
		if err != nil {
			t.Fatalf("BeginReauthentication: %v", err)
		}
		f := &records{users: []*access.User{r.alice}, creds: map[int64][]access.PasskeyCredential{r.alice.ID: {cred}}}
		a, err := r.set.FinishAssertion(t.Context(), cer, bytes.NewReader(dev.Assert(options)), f.find, r.begun)
		if err != nil {
			t.Fatalf("FinishAssertion: %v", err)
		}
		if a.User != r.alice || !bytes.Equal(a.CredentialID, dev.CredentialID) || f.calls != 1 || !bytes.Equal(f.asked, r.alice.WebAuthnHandle) {
			t.Errorf("assertion = %+v after %d finder calls for %q, want alice's, found once by her handle", a, f.calls, f.asked)
		}
	})
}

// TestMethod_WebAuthn7_ceremonyArms checks that every finish refuses a
// ceremony that is not one it may complete as access.ErrCeremonyInvalid: one
// of another kind, one begun for another user, one past its expiry at the
// now handed to the finish (WebAuthn L3 §13.4.3), the zero Ceremony and one
// sealed as another engine's state (WebAuthn L3 §7.1 and §7.2, the ceremony's
// options and challenge bind its finish).
func TestMethod_WebAuthn7_ceremonyArms(t *testing.T) {
	t.Parallel()
	expired := access.PasskeyCeremonyTimeout
	for _, c := range []struct {
		run  func(t *testing.T, r *methodRig) error
		name string
	}{
		{name: "a registration ceremony to FinishAssertion", run: func(t *testing.T, r *methodRig) error {
			_, cer, err := r.set.BeginRegistration(r.alice, nil, r.origin, r.begun)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			_, err = r.set.FinishAssertion(t.Context(), cer, strings.NewReader("{}"), failFinder(t), r.begun)
			return err
		}},
		{name: "a login ceremony to FinishRegistration", run: func(t *testing.T, r *methodRig) error {
			_, cer := r.beginLogin(t)
			_, err := r.set.FinishRegistration(r.alice, cer, strings.NewReader("{}"), r.begun)
			return err
		}},
		{name: "a registration begun for another user", run: func(t *testing.T, r *methodRig) error {
			options, cer, err := r.set.BeginRegistration(r.alice, nil, r.origin, r.begun)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(options)
			_, err = r.set.FinishRegistration(r.bob, cer, bytes.NewReader(body), r.begun)
			return err
		}},
		{name: "a reauthentication begun for another user", run: func(t *testing.T, r *methodRig) error {
			dev := accesstest.NewPasskeyDevice(t)
			cred := r.enrol(t, r.alice, dev)
			options, cer, err := r.set.BeginReauthentication(r.alice, []access.PasskeyCredential{cred}, r.origin, r.begun)
			if err != nil {
				t.Fatalf("BeginReauthentication: %v", err)
			}
			dev.UserHandle = []byte{}
			_, err = r.set.FinishAssertion(t.Context(), cer, bytes.NewReader(dev.Assert(options)), heldBy(r.bob, cred), r.begun)
			return err
		}},
		{name: "a registration at its expiry", run: func(t *testing.T, r *methodRig) error {
			options, cer, err := r.set.BeginRegistration(r.alice, nil, r.origin, r.begun)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(options)
			_, err = r.set.FinishRegistration(r.alice, cer, bytes.NewReader(body), r.begun.Add(expired))
			return err
		}},
		{name: "a login at its expiry", run: func(t *testing.T, r *methodRig) error {
			dev := accesstest.NewPasskeyDevice(t)
			r.enrol(t, r.alice, dev)
			options, cer := r.beginLogin(t)
			_, err := r.set.FinishAssertion(t.Context(), cer, bytes.NewReader(dev.Assert(options)), failFinder(t), r.begun.Add(expired))
			return err
		}},
		{name: "the zero Ceremony to FinishRegistration", run: func(t *testing.T, r *methodRig) error {
			_, err := r.set.FinishRegistration(r.alice, wiring.Ceremony{}, strings.NewReader("{}"), r.begun)
			return err
		}},
		{name: "the zero Ceremony to FinishAssertion", run: func(t *testing.T, r *methodRig) error {
			_, err := r.set.FinishAssertion(t.Context(), wiring.Ceremony{}, strings.NewReader("{}"), failFinder(t), r.begun)
			return err
		}},
		{name: "another engine's state to FinishRegistration", run: func(t *testing.T, r *methodRig) error {
			_, err := r.set.FinishRegistration(r.alice, wiring.SealCeremony("state", r.begun), strings.NewReader("{}"), r.begun)
			return err
		}},
		{name: "another engine's state to FinishAssertion", run: func(t *testing.T, r *methodRig) error {
			_, err := r.set.FinishAssertion(t.Context(), wiring.SealCeremony("state", r.begun), strings.NewReader("{}"), failFinder(t), r.begun)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if err := c.run(t, newMethodRig(t)); !errors.Is(err, access.ErrCeremonyInvalid) {
				t.Errorf("finish = %v, want access.ErrCeremonyInvalid", err)
			}
		})
	}
	t.Run("a login an instant before its expiry", func(t *testing.T) {
		t.Parallel()
		r := newMethodRig(t)
		dev := accesstest.NewPasskeyDevice(t)
		cred := r.enrol(t, r.alice, dev)
		options, cer := r.beginLogin(t)
		f := &records{users: []*access.User{r.alice}, creds: map[int64][]access.PasskeyCredential{r.alice.ID: {cred}}}
		if _, err := r.set.FinishAssertion(t.Context(), cer, bytes.NewReader(dev.Assert(options)), f.find, r.begun.Add(expired-time.Nanosecond)); err != nil {
			t.Errorf("FinishAssertion = %v, want a login", err)
		}
	})
}

// failFinder fails the test when a refused ceremony reaches the finder.
func failFinder(t *testing.T) wiring.PasskeyFinder {
	return func(context.Context, []byte, []byte) (*access.User, access.PasskeyCredential, bool, error) {
		t.Error("the finder was called for a refused ceremony")
		return nil, access.PasskeyCredential{}, false, nil
	}
}

// TestMethod_WebAuthn7_2_identification checks the identification step's
// refusals through the set: a credential the finder does not hold is
// access.ErrUnknownCredential (what a passkey deleted server-side looks
// like), and a finder failure is access.ErrAuthBackend wrapping it.
func TestMethod_WebAuthn7_2_identification(t *testing.T) {
	t.Parallel()
	errDown := errors.New("store down")
	for _, c := range []struct {
		find wiring.PasskeyFinder
		want error
		name string
	}{
		{name: "not found", want: access.ErrUnknownCredential, find: func(context.Context, []byte, []byte) (*access.User, access.PasskeyCredential, bool, error) {
			return nil, access.PasskeyCredential{}, false, nil
		}},
		{name: "the finder fails", want: errDown, find: func(context.Context, []byte, []byte) (*access.User, access.PasskeyCredential, bool, error) {
			return nil, access.PasskeyCredential{}, false, errDown
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newMethodRig(t)
			dev := accesstest.NewPasskeyDevice(t)
			r.enrol(t, r.alice, dev)
			options, cer := r.beginLogin(t)
			a, err := r.set.FinishAssertion(t.Context(), cer, bytes.NewReader(dev.Assert(options)), c.find, r.begun)
			if !errors.Is(err, c.want) || a.User != nil {
				t.Errorf("FinishAssertion = %+v, %v; want %v", a, err, c.want)
			}
			if errors.Is(c.want, errDown) && !errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("FinishAssertion = %v, want access.ErrAuthBackend", err)
			}
		})
	}
}

// TestMethod_WebAuthn13_4_9_beginOrigin checks that every begin refuses an
// origin the relying party does not accept with its *access.OriginError and
// answers no options (WebAuthn L3 §13.4.9).
func TestMethod_WebAuthn13_4_9_beginOrigin(t *testing.T) {
	t.Parallel()
	r := newMethodRig(t)
	evil, err := access.ParseOrigin("https://evilexample.com")
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	held := []access.PasskeyCredential{{CredentialID: []byte("credential")}}
	for name, begin := range map[string]func() (json.RawMessage, wiring.Ceremony, error){
		"BeginRegistration": func() (json.RawMessage, wiring.Ceremony, error) {
			return r.set.BeginRegistration(r.alice, nil, evil, r.begun)
		},
		"BeginReauthentication": func() (json.RawMessage, wiring.Ceremony, error) {
			return r.set.BeginReauthentication(r.alice, held, evil, r.begun)
		},
		"BeginLogin": func() (json.RawMessage, wiring.Ceremony, error) {
			options, state, err := r.set.BeginLogin(evil, r.begun)
			if state != nil {
				t.Errorf("BeginLogin(%v) answered a state beside %v", evil, err)
			}
			return options, wiring.Ceremony{}, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options, c, err := begin()
			if oe, ok := errors.AsType[*access.OriginError](err); !ok || oe.Reason != access.OriginRejectHostNotCovered || options != nil || c != (wiring.Ceremony{}) {
				t.Errorf("%s(%v) = %s, %+v, %v; want an *access.OriginError %q and nothing else", name, evil, options, c, err, access.OriginRejectHostNotCovered)
			}
		})
	}
}

// TestMethod_WebAuthn5_1_10_signals checks that Signals answers the
// payloads for the user and credentials it is handed alone: rpId the set's
// ID, every credential ID listed (WebAuthn L3 §5.1.10.3), the names
// registration sent (WebAuthn L3 §5.1.10.4), and an empty list as [], which
// tells the credential manager to forget every passkey.
func TestMethod_WebAuthn5_1_10_signals(t *testing.T) {
	t.Parallel()
	r := newMethodRig(t)
	creds := []access.PasskeyCredential{{CredentialID: []byte("one")}, {CredentialID: []byte("two")}}
	for _, c := range []struct {
		name  string
		want  string
		creds []access.PasskeyCredential
	}{
		{name: "two passkeys", creds: creds, want: `{"currentUserDetails":{"rpId":"example.com","name":"alice","displayName":"alice","userId":"YWxpY2UncyB1c2VyIGhhbmRsZQ"},` +
			`"allAcceptedCredentials":{"rpId":"example.com","userId":"YWxpY2UncyB1c2VyIGhhbmRsZQ","allAcceptedCredentialIds":["b25l","dHdv"]}}`},
		{name: "none", want: `{"currentUserDetails":{"rpId":"example.com","name":"alice","displayName":"alice","userId":"YWxpY2UncyB1c2VyIGhhbmRsZQ"},` +
			`"allAcceptedCredentials":{"rpId":"example.com","userId":"YWxpY2UncyB1c2VyIGhhbmRsZQ","allAcceptedCredentialIds":[]}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := r.set.Signals(r.alice, c.creds); string(got) != c.want {
				t.Errorf("Signals =\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

// TestMethod_WebAuthn7_responseBound checks that both finishes read at most
// access.MaxPasskeyResponseBytes+1 bytes of a response and refuse a longer
// one as access.ErrPasskeyResponseTooLarge.
func TestMethod_WebAuthn7_responseBound(t *testing.T) {
	t.Parallel()
	r := newMethodRig(t)
	_, reg, err := r.set.BeginRegistration(r.alice, nil, r.origin, r.begun)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	_, login := r.beginLogin(t)
	for name, finish := range map[string]func(io.Reader) error{
		"FinishRegistration": func(b io.Reader) error {
			_, err := r.set.FinishRegistration(r.alice, reg, b, r.begun)
			return err
		},
		"FinishAssertion": func(b io.Reader) error {
			_, err := r.set.FinishAssertion(t.Context(), login, b, failFinder(t), r.begun)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			body := &io.LimitedReader{R: strings.NewReader(strings.Repeat(" ", access.MaxPasskeyResponseBytes+100)), N: access.MaxPasskeyResponseBytes + 100}
			if err := finish(body); !errors.Is(err, access.ErrPasskeyResponseTooLarge) {
				t.Errorf("%s(an oversized body) = %v, want access.ErrPasskeyResponseTooLarge", name, err)
			}
			if read := access.MaxPasskeyResponseBytes + 100 - body.N; read > access.MaxPasskeyResponseBytes+1 {
				t.Errorf("%s read %d bytes, want at most %d", name, read, access.MaxPasskeyResponseBytes+1)
			}
		})
	}
}
