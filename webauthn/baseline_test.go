package webauthn

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// baselineCase is one finish of TestPasskeyBaseline, built from a vector of
// WebAuthn §16 and differing from the accepted finish only in its set fields.
type baselineCase struct {
	want     error
	rp       *RelyingParty         // nil: the default for vectorRPID, which expects vectorOrigin alone
	authData func(a []byte) []byte // edits the authenticator data, its flags at a[32]
	counts   *[2]uint32            // the stored and the asserted signature counters
	name     string
	section  string         // the WebAuthn §16 vector; 16.2, registered BE and BS, when empty
	begunAt  string         // the origin the ceremony began at; vectorOrigin when empty
	origin   string         // the client data's origin; begunAt when empty
	extra    string         // members appended to the client data
	kinds    []ceremonyKind // the finishes the case applies to; nil: all three
	clone    bool           // an accepted assertion's CloneWarning
}

// TestPasskeyBaseline pins WebAuthn Level 3's relying-party checks of
// registration (WebAuthn §7.1), sign-in and step-up (WebAuthn §7.2): the exact
// origin (WebAuthn §13.4.9) and a subdomain only when listed, the rpIdHash,
// UP, the UV access always requires, BS only with BE and BE unchanged
// (WebAuthn §6.1.3), attested data on a registration alone (WebAuthn §6.1), no
// cross-origin frame (WebAuthn §5.8.1), and a counter that does not advance
// marking a clone, never refusing (WebAuthn §6.1.1).
func TestPasskeyBaseline(t *testing.T) {
	t.Parallel()
	const sub = "https://login.example.org"
	cred := registered(t, "16.2")
	assertions := []ceremonyKind{ceremonyLogin, ceremonyReauthentication}
	flags := func(edit func(f byte) byte) func([]byte) []byte {
		return func(a []byte) []byte {
			a[32] = edit(a[32])
			return a
		}
	}
	for _, c := range []baselineCase{
		{name: "accepted"},
		{name: "origin_other_scheme", origin: "http://example.org", want: errOrigin},
		{name: "origin_other_port", origin: "https://example.org:8443", want: errOrigin},
		{name: "origin_other_host", origin: sub, want: errOrigin},
		{name: "subdomain_not_listed", begunAt: sub, want: errOriginRemoved},
		{name: "subdomain_listed", begunAt: sub, rp: mustNew(t, RPConfig{ID: vectorRPID, Origins: []string{vectorOrigin, sub}})},
		{name: "subdomain_allowed", begunAt: sub, rp: mustNew(t, RPConfig{ID: vectorRPID, AllowSubdomains: true})},
		{name: "rp_id_hash_of_another_id", authData: func(a []byte) []byte {
			h := sha256.Sum256([]byte("login.example.org"))
			copy(a[:32], h[:])
			return a
		}, want: errRPIDHash},
		{name: "up_clear", authData: flags(func(f byte) byte { return f &^ 0x01 }), want: errUserPresence},
		{name: "uv_clear", authData: flags(func(f byte) byte { return f &^ 0x04 }), want: errUserVerification},
		{name: "be_without_bs", authData: flags(func(f byte) byte { return f &^ 0x10 })},
		{name: "bs_without_be", section: "16.11", authData: flags(func(f byte) byte { return f | 0x10 }), want: errBackupState},
		{name: "be_changed", kinds: assertions, authData: flags(func(f byte) byte { return f &^ 0x18 }), want: errBackupEligibility},
		{name: "registration_without_attested_data", kinds: []ceremonyKind{ceremonyRegistration}, authData: func(a []byte) []byte {
			a = a[:37]
			a[32] &^= flagAttested
			return a
		}, want: errAttestedData},
		{name: "assertion_with_attested_data", kinds: assertions, authData: func(a []byte) []byte {
			a = append(a, make([]byte, 16)...)
			a = binary.BigEndian.AppendUint16(a, uint16(len(cred.CredentialID)))
			a = append(append(a, cred.CredentialID...), cred.PublicKey...)
			a[32] |= flagAttested
			return a
		}, want: errAttestedData},
		{name: "cross_origin_false", extra: `,"crossOrigin":false`},
		{name: "cross_origin_true", extra: `,"crossOrigin":true`, want: errFramed},
		{name: "top_origin", extra: `,"topOrigin":"https://example.org"`, want: errFramed},
		{name: "counter_advances", kinds: assertions, counts: &[2]uint32{5, 6}},
		{name: "counter_both_zero", kinds: assertions, counts: &[2]uint32{0, 0}},
		{name: "counter_repeated", kinds: assertions, counts: &[2]uint32{5, 5}, clone: true},
		{name: "counter_goes_back", kinds: assertions, counts: &[2]uint32{5, 4}, clone: true},
	} {
		kinds := c.kinds
		if kinds == nil {
			kinds = []ceremonyKind{ceremonyRegistration, ceremonyLogin, ceremonyReauthentication}
		}
		for _, kind := range kinds {
			t.Run(c.name+"_"+baselineKindName[kind], func(t *testing.T) {
				t.Parallel()
				c.run(t, kind)
			})
		}
	}
	t.Run("subdomain_begin", func(t *testing.T) {
		t.Parallel()
		origin := mustParseOrigin(t, sub)
		for _, rp := range []struct {
			rp     *RelyingParty
			name   string
			listed bool
		}{
			{name: "default", rp: mustNew(t, RPConfig{ID: vectorRPID})},
			{name: "listed", rp: mustNew(t, RPConfig{ID: vectorRPID, Origins: []string{vectorOrigin, sub}}), listed: true},
		} {
			set := rp.rp.ops()
			_, _, regErr := set.BeginRegistration(regUser(), nil, origin, time.Now())
			_, _, loginErr := set.BeginLogin(origin, time.Now())
			var oe *access.OriginError
			for name, err := range map[string]error{"registration": regErr, "login": loginErr} {
				if rp.listed && err != nil || !rp.listed && !errors.As(err, &oe) {
					t.Errorf("%s: %s begin at %s = %v, want refused only when not listed (listed %t)", rp.name, name, sub, err, rp.listed)
				}
			}
		}
	})
	t.Run("user_verification_required", func(t *testing.T) {
		t.Parallel()
		set := mustNew(t, RPConfig{ID: vectorRPID}).ops()
		origin := mustParseOrigin(t, vectorOrigin)
		now := time.Now()
		creation, _, err := set.BeginRegistration(regUser(), nil, origin, now)
		if err != nil {
			t.Fatalf("BeginRegistration = %v", err)
		}
		var c struct {
			AuthenticatorSelection struct {
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		}
		if err := json.Unmarshal(creation, &c); err != nil || c.AuthenticatorSelection.UserVerification != "required" {
			t.Errorf("creation options' authenticatorSelection.userVerification = %q (%v), want required", c.AuthenticatorSelection.UserVerification, err)
		}
		login, _, loginErr := set.BeginLogin(origin, now)
		reauth, _, reauthErr := set.BeginReauthentication(regUser(), []access.PasskeyCredential{cred}, origin, now)
		for name, got := range map[string]struct {
			err     error
			options json.RawMessage
		}{"login": {loginErr, login}, "reauthentication": {reauthErr, reauth}} {
			var r struct {
				UserVerification string `json:"userVerification"`
			}
			if got.err != nil {
				t.Errorf("%s begin = %v", name, got.err)
				continue
			}
			if err := json.Unmarshal(got.options, &r); err != nil || r.UserVerification != "required" {
				t.Errorf("%s request options' userVerification = %q (%v), want required", name, r.UserVerification, err)
			}
		}
	})
}

var baselineKindName = map[ceremonyKind]string{
	ceremonyRegistration:     "registration",
	ceremonyLogin:            "login",
	ceremonyReauthentication: "reauthentication",
}

// run finishes c as a ceremony of kind and checks its answer.
func (c *baselineCase) run(t *testing.T, kind ceremonyKind) {
	t.Helper()
	section := cmp.Or(c.section, "16.2")
	v := s16Section(t, section)
	begun := cmp.Or(c.begunAt, vectorOrigin)
	origin := cmp.Or(c.origin, begun)
	if kind == ceremonyRegistration {
		a := uvSet(t, v)
		if c.authData != nil {
			a = c.authData(a)
		}
		rc := regCaseWith(t, section, attObj(formatNone, cborMap{}, a))
		if c.rp != nil {
			rc.rp = c.rp
		}
		rc.st.origin = mustParseOrigin(t, begun)
		response(rc.m)["clientDataJSON"] = b64(clientDataJSON("webauthn.create", b64(v.Registration.bytes(t, "challenge")), origin, c.extra))
		rec, err := rc.finish(t)
		switch {
		case c.want == nil && (err != nil || rec == nil):
			t.Errorf("register = %v, want a record", err)
		case c.want != nil && (!errors.Is(err, c.want) || rec != nil):
			t.Errorf("register = %v (a record %t), want %v and no record", err, rec != nil, c.want)
		}
		return
	}
	lc := resigned(t, kind, section)
	if c.rp != nil {
		lc.rp = c.rp
	}
	lc.st.origin = mustParseOrigin(t, begun)
	lc.clientData = clientDataJSON("webauthn.get", b64(v.Authentication.bytes(t, "challenge")), origin, c.extra)
	if c.authData != nil {
		lc.authData = c.authData(lc.authData)
	}
	if c.counts != nil {
		lc.finder.passkeys[42][0].SignCount = c.counts[0]
		binary.BigEndian.PutUint32(lc.authData[33:37], c.counts[1])
	}
	lc.sign(t)
	a, err := lc.finish(t)
	if c.want != nil {
		wantNoLogin(t, a, err, c.want)
		return
	}
	wantLoggedIn(t, lc, a, err)
	if a.Update.CloneWarning != c.clone {
		t.Errorf("Update.CloneWarning = %t, want %t", a.Update.CloneWarning, c.clone)
	}
}
