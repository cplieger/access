package webauthn

import (
	"bytes"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/webauthn/internal/cose"
)

// fuzzCeremony is a ceremony of kind begun at now at origin, the WebAuthn §16
// vectors', with challenge, which the fuzz input carries so that a body
// answering it reaches every step after the client data's; handle is the
// registering user's.
func fuzzCeremony(kind ceremonyKind, challenge []byte, origin access.Origin, handle []byte, now time.Time) *ceremonyState {
	return &ceremonyState{
		kind:       kind,
		challenge:  challenge,
		origin:     origin,
		rpID:       vectorRPID,
		userHandle: handle,
		expires:    now.Add(access.PasskeyCeremonyTimeout),
	}
}

// FuzzFinishRegistration runs untrusted bodies through the registration
// ceremony, seeded with every WebAuthn §16 registration half as published and
// rebuilt under none with UV set. It never panics, returns a record or a
// refusal, and a record is of a present, verified user (WebAuthn §7.1), holds
// no more bytes than the body (no slice sized from a declared length) and a
// key that parses again for the sign-in that reads it.
func FuzzFinishRegistration(f *testing.F) {
	for section, v := range s16(f) {
		published := regCaseWith(f, section, v.Registration.bytes(f, "attestationObject"))
		f.Add(published.st.challenge, marshal(f, published.m))
		rebuilt := noneCase(f, section)
		f.Add(rebuilt.st.challenge, marshal(f, rebuilt.m))
	}
	rp := mustNew(f, RPConfig{ID: vectorRPID})
	origin := mustParseOrigin(f, vectorOrigin)
	f.Fuzz(func(t *testing.T, challenge, body []byte) {
		user, now := regUser(), time.Now()
		rec, err := rp.register(fuzzCeremony(ceremonyRegistration, challenge, origin, user.WebAuthnHandle, now), user, body, now)
		if (err == nil) != (rec != nil) {
			t.Fatalf("register = %v, %v: want a record or a refusal", rec, err)
		}
		if rec == nil {
			return
		}
		if n := len(rec.CredentialID) + len(rec.PublicKey) + len(rec.AAGUID) + len(rec.Transport); n > len(body) {
			t.Fatalf("the record holds %d bytes of a %d-byte body", n, len(body))
		}
		if up, uv, _, _ := access.DecodePasskeyFlags(rec.RawFlags); !up || !uv {
			t.Fatalf("a record with flags %#x, want UP and UV", rec.RawFlags)
		}
		if _, err := cose.ParseKey(rec.PublicKey); err != nil {
			t.Fatalf("the stored key does not parse: %v", err)
		}
	})
}

// FuzzFinishAssertion runs untrusted bodies through the sign-in against every
// WebAuthn §16 credential, seeded with every WebAuthn §16 authentication half
// as published and with vectors 16.2, 16.3, 16.10 and 16.11 re-signed with UV
// set. It never panics; a refusal answers no update, and a sign-in is of a
// present, verified user (WebAuthn §7.2) and of a credential the finder
// answered, in one call.
func FuzzFinishAssertion(f *testing.F) {
	vectors := s16(f)
	creds := make([]access.PasskeyCredential, 0, len(vectors))
	for section, v := range vectors {
		cred := vectorCredential(f, section)
		creds = append(creds, cred)
		published := assertCase(f, v.Authentication, cred)
		f.Add(published.st.challenge, published.body(f))
	}
	for _, section := range []string{"16.2", "16.3", "16.10", "16.11"} {
		c := resigned(f, section)
		f.Add(c.st.challenge, c.body(f))
	}
	rp := mustNew(f, RPConfig{ID: vectorRPID})
	origin := mustParseOrigin(f, vectorOrigin)
	f.Fuzz(func(t *testing.T, challenge, body []byte) {
		user, now := regUser(), time.Now()
		finder := &loginFinder{users: []*access.User{user, bob()}, passkeys: map[int64][]access.PasskeyCredential{42: creds}}
		a, err := rp.assert(t.Context(), fuzzCeremony(ceremonyLogin, challenge, origin, nil, now), body, finder.find, now)
		if finder.calls > 1 {
			t.Fatalf("%d finder calls, want at most 1", finder.calls)
		}
		if err != nil {
			if a.Update != (access.PasskeyLoginUpdate{}) {
				t.Fatalf("refused (%v) but answered %+v", err, a)
			}
			return
		}
		if finder.calls != 1 || !bytes.Equal(finder.asked, user.WebAuthnHandle) {
			t.Fatalf("signed in after %d finder calls, the last for %x; want one for the account holding the credentials", finder.calls, finder.asked)
		}
		if up, uv, _, _ := access.DecodePasskeyFlags(a.Update.RawFlags); !up || !uv {
			t.Fatalf("signed in with flags %#x, want UP and UV", a.Update.RawFlags)
		}
	})
}
