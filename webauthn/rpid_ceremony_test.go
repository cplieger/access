package webauthn_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/webauthn"
)

// switchedParties are two relying parties that both accept the origin
// https://login.example.com: example.com listing it, and login.example.com
// by default, so an app switching between them keeps serving that origin.
func switchedParties(t *testing.T) (before, after wiring.PasskeyOps, origin access.Origin) {
	t.Helper()
	for i, cfg := range []webauthn.RPConfig{
		{ID: "example.com", Origins: []string{"https://login.example.com"}},
		{ID: "login.example.com"},
	} {
		rp, err := webauthn.New(cfg)
		if err != nil {
			t.Fatalf("New(%+v): %v", cfg, err)
		}
		set, ok := wiring.ResolvePasskeys(webauthn.Method(func() *webauthn.RelyingParty { return rp }))
		if !ok {
			t.Fatal("ResolvePasskeys = false")
		}
		if i == 0 {
			before = set
		} else {
			after = set
		}
	}
	origin, err := access.ParseOrigin("https://login.example.com")
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	return before, after, origin
}

// renamed is options with the relying-party ID member at path set to id,
// as an authenticator answering the later party would hash it.
func renamed(t *testing.T, options json.RawMessage, id string, path ...string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(options, &m); err != nil {
		t.Fatalf("options: %v", err)
	}
	at := m
	for _, key := range path[:len(path)-1] {
		at, _ = at[key].(map[string]any)
	}
	at[path[len(path)-1]] = id
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("options: %v", err)
	}
	return out
}

// TestCeremonyKeepsRPID checks that a ceremony finishes only under the
// relying-party ID its begin offered, whose hash the authenticator data
// must carry, so a response for a later ID cannot answer the earlier
// ceremony's challenge.
func TestCeremonyKeepsRPID(t *testing.T) {
	// WebAuthn Level 3 §7.1 step 13 and §7.2 step 15: rpIdHash is the
	// SHA-256 of the RP ID the Relying Party expects for this ceremony.
	t.Parallel()
	r := newMethodRig(t)
	before, after, origin := switchedParties(t)
	t.Run("registration", func(t *testing.T) {
		t.Parallel()
		options, c, err := before.BeginRegistration(r.alice, nil, origin, r.begun)
		if err != nil {
			t.Fatalf("BeginRegistration: %v", err)
		}
		dev := device(t, origin)
		body := dev.Register(renamed(t, options, after.ID, "rp", "id"))
		if _, err := after.FinishRegistration(r.alice, c, bytes.NewReader(body), r.begun); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("a registration begun under %s finished under %s = %v, want access.ErrCeremonyInvalid", before.ID, after.ID, err)
		}
	})
	t.Run("assertion", func(t *testing.T) {
		t.Parallel()
		dev := device(t, origin)
		cred := enrolUnder(t, before, r, origin, dev)
		options, state, err := before.BeginLogin(origin, r.begun)
		if err != nil {
			t.Fatalf("BeginLogin: %v", err)
		}
		c, err := before.OpenLogin(state, origin)
		if err != nil {
			t.Fatalf("OpenLogin: %v", err)
		}
		body := dev.Assert(renamed(t, options, after.ID, "rpId"))
		f := &records{users: []*access.User{r.alice}, creds: map[int64][]access.PasskeyCredential{r.alice.ID: {cred}}}
		if _, err := after.FinishAssertion(t.Context(), c, bytes.NewReader(body), f.find, r.begun); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("an assertion begun under %s finished under %s = %v, want access.ErrCeremonyInvalid", before.ID, after.ID, err)
		}
	})
	t.Run("sign_in_state", func(t *testing.T) {
		t.Parallel()
		_, state, err := before.BeginLogin(origin, r.begun)
		if err != nil {
			t.Fatalf("BeginLogin: %v", err)
		}
		if _, err := after.OpenLogin(state, origin); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("a sign-in begun under %s opened under %s = %v, want access.ErrCeremonyInvalid", before.ID, after.ID, err)
		}
	})
	t.Run("same_id_rebuilt", func(t *testing.T) {
		t.Parallel()
		again, _, _ := switchedParties(t)
		options, c, err := before.BeginRegistration(r.bob, nil, origin, r.begun)
		if err != nil {
			t.Fatalf("BeginRegistration: %v", err)
		}
		dev := device(t, origin)
		cred, err := again.FinishRegistration(r.bob, c, bytes.NewReader(dev.Register(options)), r.begun)
		if err != nil || cred.RPID != before.ID {
			t.Errorf("a registration finished under a party rebuilt with the same ID = %v, RPID %q; want it stored under %s", err, cred.RPID, before.ID)
		}
	})
}

// device is a passkey device whose client data names origin.
func device(t *testing.T, origin access.Origin) *accesstest.PasskeyDevice {
	t.Helper()
	dev := accesstest.NewPasskeyDevice(t)
	dev.Origin = origin.String()
	return dev
}

// enrolUnder registers dev for r.alice through set at origin.
func enrolUnder(t *testing.T, set wiring.PasskeyOps, r *methodRig, origin access.Origin, dev *accesstest.PasskeyDevice) access.PasskeyCredential {
	t.Helper()
	options, c, err := set.BeginRegistration(r.alice, nil, origin, r.begun)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	cred, err := set.FinishRegistration(r.alice, c, bytes.NewReader(dev.Register(options)), r.begun)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return cred
}
