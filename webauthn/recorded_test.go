package webauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// TestChromiumMLDSA reads what Chromium's own authenticator answered to access's options: it took
// the first algorithm they offer, ML-DSA-44 (RFC 9964 §5), for which WebAuthn §16 has no example.
func TestChromiumMLDSA(t *testing.T) {
	t.Parallel()
	type answered struct {
		Response  json.RawMessage `json:"response"`
		Challenge base64URL       `json:"challenge"`
	}
	var tape struct {
		Origin       string     `json:"origin"`
		Registration answered   `json:"registration"`
		UserHandle   base64URL  `json:"user_handle"`
		Logins       []answered `json:"logins"`
	}
	raw, err := os.ReadFile("testdata/recorded/chromium-mldsa44.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &tape); err != nil {
		t.Fatal(err)
	}
	origin := mustParseOrigin(t, tape.Origin)
	rp := mustNew(t, RPConfig{ID: origin.Host()})
	now := time.Now()
	begun := func(kind ceremonyKind, challenge, handle []byte) wiring.Ceremony {
		return wiring.SealCeremony(&ceremonyState{kind: kind, origin: origin, rpID: rp.id, challenge: challenge, userHandle: handle, expires: now.Add(time.Minute)}, now)
	}
	user := &access.User{ID: 1, Username: "alice@home", WebAuthnHandle: tape.UserHandle, Enabled: true}
	cred, err := rp.ops().FinishRegistration(user, begun(ceremonyRegistration, tape.Registration.Challenge, tape.UserHandle), bytes.NewReader(tape.Registration.Response), now)
	if err != nil {
		t.Fatalf("FinishRegistration = %v, want the passkey", err)
	}
	// {1: 7, 3: -48, ...}: kty AKP and alg ML-DSA-44 (RFC 9964 §3 and §5).
	if !bytes.HasPrefix(cred.PublicKey, []byte{0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f}) || cred.SignCount != 1 || cred.Transport != "internal" {
		t.Errorf("the passkey has key %x..., count %d, transport %q; want ML-DSA-44, 1, internal", cred.PublicKey[:6], cred.SignCount, cred.Transport)
	}
	cred.ID, cred.UserID = 7, user.ID
	for i, l := range tape.Logins {
		find := func(_ context.Context, handle, id []byte) (*access.User, access.PasskeyCredential, bool, error) {
			return user, cred, bytes.Equal(handle, tape.UserHandle) && bytes.Equal(id, cred.CredentialID), nil
		}
		got, err := rp.ops().FinishAssertion(t.Context(), begun(ceremonyLogin, l.Challenge, nil), bytes.NewReader(l.Response), find, now)
		if want := cred.SignCount + 1; err != nil || got.Update.SignCount != want || got.Update.CloneWarning {
			t.Fatalf("sign-in %d = %+v, %v; want count %d and no clone warning", i+1, got.Update, err, want)
		}
		cred.SignCount = got.Update.SignCount
		// The same answer to another challenge is a replay.
		if _, err := rp.ops().FinishAssertion(t.Context(), begun(ceremonyLogin, tape.Registration.Challenge, nil), bytes.NewReader(l.Response), find, now); err == nil {
			t.Errorf("sign-in %d answers another challenge too", i+1)
		}
	}
}
