package webauthn

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/ceremonyfail"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/webauthn/internal/cose"
)

// lookupAnswer bends a loginFinder's answer off the PasskeyFinder contract,
// for the finish to refuse.
type lookupAnswer uint8

const (
	lookupHonest       lookupAnswer = iota
	lookupNotFound                  // the account and record beside found false
	lookupNoAccount                 // found true with a nil account
	lookupOtherAccount              // another account than the handle names
	lookupOtherRecord               // a record whose id is not the one asked
)

// loginFinder is a PasskeyFinder over fixed accounts and passkeys that counts
// its calls and keeps the handle last asked; a set err fails it.
type loginFinder struct {
	err      error
	passkeys map[int64][]access.PasskeyCredential
	users    []*access.User
	asked    []byte
	calls    int
	lookup   lookupAnswer
}

func (f *loginFinder) find(_ context.Context, handle, credID []byte) (*access.User, access.PasskeyCredential, bool, error) {
	f.calls++
	f.asked = bytes.Clone(handle)
	if f.err != nil {
		return nil, access.PasskeyCredential{}, false, f.err
	}
	for _, u := range f.users {
		if !bytes.Equal(u.WebAuthnHandle, handle) {
			continue
		}
		for _, c := range f.passkeys[u.ID] {
			if !bytes.Equal(c.CredentialID, credID) {
				continue
			}
			switch f.lookup {
			case lookupHonest:
			case lookupNotFound:
				return u, c, false, nil
			case lookupNoAccount:
				return nil, c, true, nil
			case lookupOtherAccount:
				return bob(), c, true, nil
			case lookupOtherRecord:
				c.CredentialID = []byte("another credential")
				return u, c, true, nil
			}
			return u, c, true, nil
		}
	}
	return nil, access.PasskeyCredential{}, false, nil
}

// bob is a second account, holding no passkey.
func bob() *access.User {
	return &access.User{ID: 43, Username: "bob", WebAuthnHandle: []byte("bob's user handle")}
}

// loginCase is one assertion finish at now: the relying party, the
// ceremony, the finder, the account, and the response's members. A nil
// userHandle sends none; sign re-signs the members with signer.
type loginCase struct {
	now        time.Time
	rp         *RelyingParty
	st         *ceremonyState
	finder     *loginFinder
	user       *access.User
	signer     crypto.Signer
	ext        any
	userHandle []byte
	rawID      []byte
	clientData []byte
	authData   []byte
	sig        []byte
}

// assertCase answers half's authentication ceremony of kind, begun at the
// vectors' origin, for regUser holding cred as stored record 7.
func assertCase(t testing.TB, kind ceremonyKind, half vectorHalf, cred access.PasskeyCredential) *loginCase {
	t.Helper()
	user := regUser()
	cred.ID = 7
	now := time.Now()
	st := &ceremonyState{
		kind:      kind,
		challenge: half.bytes(t, "challenge"),
		origin:    mustParseOrigin(t, vectorOrigin),
		rpID:      vectorRPID,
		expires:   now.Add(access.PasskeyCeremonyTimeout),
	}
	if kind == ceremonyReauthentication {
		st.userHandle = user.WebAuthnHandle
		st.allowed = [][]byte{cred.CredentialID}
	}
	return &loginCase{
		now:        now,
		rp:         mustNew(t, RPConfig{ID: vectorRPID}),
		st:         st,
		finder:     &loginFinder{users: []*access.User{user, bob()}, passkeys: map[int64][]access.PasskeyCredential{42: {cred}}},
		user:       user,
		ext:        map[string]any{},
		userHandle: user.WebAuthnHandle,
		rawID:      cred.CredentialID,
		clientData: half.bytes(t, "clientDataJSON"),
		authData:   half.bytes(t, "authenticatorData"),
		sig:        half.bytes(t, "signature"),
	}
}

// resigned is section's authentication half against the record
// register returns for its registration half, its authData with UV
// set, signed anew with the vector's private key.
func resigned(t testing.TB, kind ceremonyKind, section string) *loginCase {
	t.Helper()
	c := assertCase(t, kind, s16Section(t, section).Authentication, registered(t, section))
	c.signer = vectorSigner(t, section)
	c.authData = bytes.Clone(c.authData)
	c.authData[32] |= 0x04
	c.sign(t)
	return c
}

// registered is the record register stores for section's
// credential: WebAuthn §16.3's self attestation as published, every other
// with UV set under none.
func registered(t testing.TB, section string) access.PasskeyCredential {
	t.Helper()
	c := noneCase(t, section)
	if section == "16.3" {
		c = regCaseWith(t, section, s16Section(t, section).Registration.bytes(t, "attestationObject"))
	}
	rec, err := c.finish(t)
	if err != nil {
		t.Fatalf("register(%s) = %v", section, err)
	}
	return *rec
}

// vectorSigner is section's credential private key: credential_private_key
// for ES256, the RSA key of WebAuthn §16.10 from private_key_p and
// private_key_q with e = 65537, and the Ed25519 seed private_key of
// WebAuthn §16.11.
func vectorSigner(t testing.TB, section string) crypto.Signer {
	t.Helper()
	r := s16Section(t, section).Registration
	switch section {
	case "16.10":
		p := new(big.Int).SetBytes(r.bytes(t, "private_key_p"))
		q := new(big.Int).SetBytes(r.bytes(t, "private_key_q"))
		one := big.NewInt(1)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		k := &rsa.PrivateKey{
			N:      new(big.Int).Mul(p, q),
			E:      65537,
			D:      new(big.Int).ModInverse(big.NewInt(65537), phi),
			Primes: []*big.Int{p, q},
		}
		k.Precompute()
		if err := k.Validate(); err != nil {
			t.Fatal(err)
		}
		return k
	case "16.11":
		return ed25519.NewKeyFromSeed(r.bytes(t, "private_key"))
	default:
		k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), r.bytes(t, "credential_private_key"))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
}

// signM signs m as k's COSE algorithm does: ES256 and RS256 over SHA-256(m),
// EdDSA and ML-DSA over m itself.
func signM(t testing.TB, k crypto.Signer, m []byte) []byte {
	t.Helper()
	digest, opts := m, crypto.SignerOpts(crypto.Hash(0))
	switch k.(type) {
	case *ecdsa.PrivateKey, *rsa.PrivateKey:
		d := sha256.Sum256(m)
		digest, opts = d[:], crypto.SHA256
	}
	sig, err := k.Sign(rand.Reader, digest, opts)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// signedMessage is WebAuthn §7.2's signed message, authData ‖ SHA-256(cData).
func signedMessage(authData, clientData []byte) []byte {
	hash := sha256.Sum256(clientData)
	return append(bytes.Clone(authData), hash[:]...)
}

func (c *loginCase) sign(t testing.TB) {
	t.Helper()
	c.sig = signM(t, c.signer, signedMessage(c.authData, c.clientData))
}

// members is the case's AuthenticationResponseJSON (WebAuthn §5.1), as a
// browser's toJSON() writes it.
func (c *loginCase) members() map[string]any {
	id := b64(c.rawID)
	resp := map[string]any{
		"clientDataJSON":    b64(c.clientData),
		"authenticatorData": b64(c.authData),
		"signature":         b64(c.sig),
	}
	if c.userHandle != nil {
		resp["userHandle"] = b64(c.userHandle)
	}
	return map[string]any{
		"id": id, "rawId": id, "type": "public-key", "response": resp,
		"clientExtensionResults": c.ext,
	}
}

func (c *loginCase) body(t testing.TB) []byte {
	t.Helper()
	return marshal(t, c.members())
}

// finish runs the case's assertion through the finder.
func (c *loginCase) finish(t testing.TB) (wiring.PasskeyAssertion, error) {
	t.Helper()
	return c.assert(t, c.body(t))
}

func (c *loginCase) assert(t testing.TB, body []byte) (wiring.PasskeyAssertion, error) {
	t.Helper()
	return c.rp.assert(t.Context(), c.st, body, c.finder.find, c.now)
}

// wantMarked checks that the case's assertion, finished as account finishes
// one, answers want, marked as the response's refusal exactly when refusal.
func (c *loginCase) wantMarked(t *testing.T, want error, refusal bool) {
	t.Helper()
	_, err := c.rp.ops().FinishAssertion(t.Context(), wiring.SealCeremony(c.st, c.now), bytes.NewReader(c.body(t)), c.finder.find, c.now)
	if _, marked := errors.AsType[*ceremonyfail.Error](err); !errors.Is(err, want) || marked != refusal {
		t.Errorf("FinishAssertion = %v, marked as the response's refusal: %t; want %v, marked: %t", err, marked, want, refusal)
	}
}

func wantNoLogin(t *testing.T, a wiring.PasskeyAssertion, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("finish = %v, want %v", err, want)
	}
	if a.User != nil || a.CredentialID != nil || a.PublicKey != nil || a.RecordID != 0 || a.Update != (access.PasskeyLoginUpdate{}) {
		t.Errorf("finish returned %+v beside its refusal", a)
	}
}

// wantLoggedIn checks a is user 42's assertion of the case's credential,
// naming the record it verified against (WebAuthn L3 §7.2, the credential
// record the assertion updates), found by one finder call, its
// custody update taken at the case's now.
func wantLoggedIn(t *testing.T, c *loginCase, a wiring.PasskeyAssertion, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("finish = %v, want a login", err)
	}
	if a.User == nil || a.User.ID != 42 || !bytes.Equal(a.CredentialID, c.rawID) {
		t.Errorf("assertion = %+v, want user 42 and credential %x", a, c.rawID)
	}
	if held := c.finder.passkeys[42]; len(held) != 1 || a.RecordID != held[0].ID || !bytes.Equal(a.PublicKey, held[0].PublicKey) {
		t.Errorf("assertion names record %d with key %x, want the one verified record and its key", a.RecordID, a.PublicKey)
	}
	if c.finder.calls != 1 {
		t.Errorf("%d finder calls, want 1", c.finder.calls)
	}
	if !a.Update.At.Equal(c.now) {
		t.Errorf("Update.At = %v, want the finish's now %v", a.Update.At, c.now)
	}
}

var bothKinds = []struct {
	name string
	kind ceremonyKind
}{{"login", ceremonyLogin}, {"reauthentication", ceremonyReauthentication}}

// TestAssert_WebAuthn7_2_ceremony checks that the response answers an
// assertion ceremony: one from a Begin function (access.ErrCeremonyInvalid
// otherwise), of a login or reauthentication kind, holding a challenge that
// has not outlived it at the finish's now (WebAuthn §13.4.3). Every refusal
// is an access.ErrCeremonyInvalid.
func TestAssert_WebAuthn7_2_ceremony(t *testing.T) {
	t.Parallel()
	for _, k := range bothKinds {
		for _, c := range []struct {
			edit func(*loginCase)
			want error
			name string
		}{
			{name: "no ceremony", edit: func(c *loginCase) { c.st = nil }, want: access.ErrCeremonyInvalid},
			{name: "a registration ceremony", edit: func(c *loginCase) { c.st.kind = ceremonyRegistration }, want: errCeremonyKind},
			{name: "a ceremony of no kind", edit: func(c *loginCase) { c.st.kind = 0 }, want: errCeremonyKind},
			{name: "at its expiry", edit: func(c *loginCase) { c.now = c.st.expires }, want: errCeremonyExpired},
			{name: "no expiry", edit: func(c *loginCase) { c.st.expires = time.Time{} }, want: errCeremonyExpired},
		} {
			t.Run(k.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				lc := resigned(t, k.kind, "16.2")
				c.edit(lc)
				a, err := lc.finish(t)
				wantNoLogin(t, a, err, c.want)
				if !errors.Is(err, access.ErrCeremonyInvalid) {
					t.Errorf("finish = %v, want an access.ErrCeremonyInvalid", err)
				}
			})
		}
		t.Run(k.name+" an instant before its expiry", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.now = lc.st.expires.Add(-time.Nanosecond)
			a, err := lc.finish(t)
			wantLoggedIn(t, lc, a, err)
		})
	}
}

// TestAssert_WebAuthn7_2_response checks that the finish reads the response
// as WebAuthn §5.1's AuthenticationResponseJSON before any other step, its
// userHandle 1 to 64 bytes when present (WebAuthn §5.4.3).
func TestAssert_WebAuthn7_2_response(t *testing.T) {
	t.Parallel()
	for _, k := range bothKinds {
		for _, c := range []struct {
			body func(t *testing.T, m map[string]any) []byte
			want error
			name string
		}{
			{name: "not JSON", body: func(*testing.T, map[string]any) []byte { return []byte("{") }, want: errResponseJSON},
			{name: "a duplicate member", body: func(t *testing.T, m map[string]any) []byte {
				return withMember(marshal(t, m), `"type":"public-key"`)
			}, want: errResponseJSON},
			{name: "type", body: func(t *testing.T, m map[string]any) []byte {
				m["type"] = "password"
				return marshal(t, m)
			}, want: errCredentialType},
			{name: "id not rawId", body: func(t *testing.T, m map[string]any) []byte {
				m["id"] = b64([]byte("another credential"))
				return marshal(t, m)
			}, want: errIDMismatch},
		} {
			t.Run(k.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				lc := resigned(t, k.kind, "16.2")
				a, err := lc.assert(t, c.body(t, lc.members()))
				wantNoLogin(t, a, err, c.want)
			})
		}
		t.Run(k.name+" a userHandle of 65 bytes", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.userHandle = bytes.Repeat([]byte{'h'}, 65)
			a, err := lc.finish(t)
			wantNoLogin(t, a, err, errUserHandle)
		})
	}
}

// TestAssert_WebAuthn7_2_identification checks §7.2's identification step
// for a user not identified before the ceremony: userHandle is required, and
// the account it names must hold a credential record whose id is rawId;
// anything else is access.ErrUnknownCredential. A finder failure, and a
// found answer for no account or for another account or record than the
// handle and rawId it was asked for, are access.ErrAuthBackend, which a
// finish does not mark as the response's refusal.
func TestAssert_WebAuthn7_2_identification(t *testing.T) {
	t.Parallel()
	errStore := errors.New("store down")
	for _, c := range []struct {
		edit    func(*loginCase)
		want    error
		name    string
		refusal bool
	}{
		{name: "no userHandle", edit: func(c *loginCase) { c.userHandle = nil }, want: errNoUserHandle, refusal: true},
		{name: "a handle with no account", edit: func(c *loginCase) { c.userHandle = []byte("nobody") }, want: access.ErrUnknownCredential, refusal: true},
		{name: "another user's handle", edit: func(c *loginCase) { c.userHandle = bob().WebAuthnHandle }, want: access.ErrUnknownCredential, refusal: true},
		{name: "the account holds no such credential", edit: func(c *loginCase) { c.finder.passkeys[42] = nil }, want: access.ErrUnknownCredential, refusal: true},
		{name: "another credential of the account", edit: func(c *loginCase) {
			c.finder.passkeys[42] = []access.PasskeyCredential{registered(t, "16.3")}
		}, want: access.ErrUnknownCredential, refusal: true},
		{name: "the finder fails", edit: func(c *loginCase) { c.finder.err = errStore }, want: access.ErrAuthBackend},
		{name: "not found beside an account", edit: func(c *loginCase) { c.finder.lookup = lookupNotFound }, want: access.ErrUnknownCredential, refusal: true},
		{name: "found with no account", edit: func(c *loginCase) { c.finder.lookup = lookupNoAccount }, want: errFinderAnswer},
		{name: "found as another account", edit: func(c *loginCase) { c.finder.lookup = lookupOtherAccount }, want: errFinderAnswer},
		{name: "found as another record", edit: func(c *loginCase) { c.finder.lookup = lookupOtherRecord }, want: errFinderAnswer},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, ceremonyLogin, "16.2")
			c.edit(lc)
			a, err := lc.finish(t)
			wantNoLogin(t, a, err, c.want)
			lc.wantMarked(t, c.want, c.refusal)
			if errors.Is(c.want, access.ErrAuthBackend) && !errors.Is(c.want, errFinderAnswer) && !errors.Is(err, errStore) {
				t.Errorf("finish = %v, want it to wrap the finder's error", err)
			}
			if errors.Is(c.want, access.ErrUnknownCredential) && errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("finish = %v, an unknown credential is not a backend failure", err)
			}
		})
	}
	t.Run("the finder is asked for the response's userHandle", func(t *testing.T) {
		t.Parallel()
		lc := resigned(t, ceremonyLogin, "16.2")
		a, err := lc.finish(t)
		wantLoggedIn(t, lc, a, err)
		if !bytes.Equal(lc.finder.asked, lc.userHandle) {
			t.Errorf("finder asked for %x, want the response's userHandle %x", lc.finder.asked, lc.userHandle)
		}
	})
}

// TestAssertReauthentication_WebAuthn7_2_identification checks §7.2's
// identification step for a user identified before the ceremony: rawId must
// be on the ceremony's allowCredentials and the user's passkey now, so one
// deleted since Begin fails; a userHandle, when present, must be the
// ceremony's user's; and the finder is asked for the ceremony's user, so a
// ceremony begun for another user signs nobody in.
func TestAssertReauthentication_WebAuthn7_2_identification(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		edit func(*loginCase)
		want error
		name string
	}{
		{name: "held but not allowed", edit: func(c *loginCase) { c.st.allowed = [][]byte{[]byte("another credential")} }, want: access.ErrUnknownCredential},
		{name: "no allowed credential", edit: func(c *loginCase) { c.st.allowed = nil }, want: access.ErrUnknownCredential},
		{name: "deleted since Begin", edit: func(c *loginCase) { c.finder.passkeys[42] = nil }, want: access.ErrUnknownCredential},
		{name: "another user's handle", edit: func(c *loginCase) { c.userHandle = bob().WebAuthnHandle }, want: errAssertionUser},
		{name: "begun for another user", edit: func(c *loginCase) { c.st.userHandle = bob().WebAuthnHandle }, want: errAssertionUser},
		{name: "begun for another user, no userHandle", edit: func(c *loginCase) {
			c.st.userHandle = bob().WebAuthnHandle
			c.userHandle = nil
		}, want: access.ErrUnknownCredential},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, ceremonyReauthentication, "16.2")
			c.edit(lc)
			a, err := lc.finish(t)
			wantNoLogin(t, a, err, c.want)
		})
	}
	t.Run("no userHandle", func(t *testing.T) {
		t.Parallel()
		lc := resigned(t, ceremonyReauthentication, "16.2")
		lc.userHandle = nil
		a, err := lc.finish(t)
		wantLoggedIn(t, lc, a, err)
		if !bytes.Equal(lc.finder.asked, lc.st.userHandle) {
			t.Errorf("finder asked for %x, want the ceremony's user handle %x", lc.finder.asked, lc.st.userHandle)
		}
	})
}

// TestAssert_WebAuthn7_2_clientData checks §7.2's client data steps against
// the ceremony, each response re-signed so only the step refuses: type
// webauthn.get, the ceremony's challenge, the origin it began at, so a
// second allowlisted origin is refused (WebAuthn §13.4.9), and no frame.
func TestAssert_WebAuthn7_2_clientData(t *testing.T) {
	t.Parallel()
	challenge := b64(s16Section(t, "16.2").Authentication.bytes(t, "challenge"))
	for _, k := range bothKinds {
		for _, c := range []struct {
			want       error
			name       string
			clientData []byte
		}{
			{name: "type webauthn.create", clientData: clientDataJSON("webauthn.create", challenge, vectorOrigin, ""), want: errClientDataType},
			{name: "another ceremony's challenge", clientData: s16Section(t, "16.3").Authentication.bytes(t, "clientDataJSON"), want: errChallenge},
			{name: "a second allowed origin", clientData: clientDataJSON("webauthn.get", challenge, "https://login.example.org", ""), want: errOrigin},
			{name: "crossOrigin", clientData: clientDataJSON("webauthn.get", challenge, vectorOrigin, `,"crossOrigin":true`), want: errFramed},
			{name: "topOrigin", clientData: clientDataJSON("webauthn.get", challenge, vectorOrigin, `,"topOrigin":"https://example.com"`), want: errFramed},
		} {
			t.Run(k.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				lc := resigned(t, k.kind, "16.2")
				lc.rp = mustNew(t, RPConfig{ID: vectorRPID, Origins: []string{vectorOrigin, "https://login.example.org"}})
				lc.clientData = c.clientData
				lc.sign(t)
				a, err := lc.finish(t)
				wantNoLogin(t, a, err, c.want)
			})
		}
	}
}

// TestAssert_WebAuthn7_2_extensions checks §7.2's extension step: no Begin
// requests an extension, and unsolicited client outputs (WebAuthn §16.17's
// prf, appid) and authenticator outputs (ED set, one CBOR map) are ignored.
func TestAssert_WebAuthn7_2_extensions(t *testing.T) {
	t.Parallel()
	for _, k := range bothKinds {
		t.Run(k.name+" client outputs", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.ext = map[string]any{"prf": map[string]any{"results": map[string]any{"first": b64([]byte("prf output"))}}, "appid": true}
			a, err := lc.finish(t)
			wantLoggedIn(t, lc, a, err)
		})
		t.Run(k.name+" authenticator outputs", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.authData = append(lc.authData, cborEnc(cborMap{"credProtect", 2})...)
			lc.authData[32] |= flagExtensions
			lc.sign(t)
			a, err := lc.finish(t)
			wantLoggedIn(t, lc, a, err)
		})
	}
}

// TestAssert_WebAuthn7_2_authData checks §7.2's authenticator-data steps,
// each response re-signed so only the step refuses: the rpIdHash, UP, UV
// (access always requires it), BS only with BE (WebAuthn §6.1.3), BE equal
// to the stored record's, which never changes (WebAuthn §6.1.3), and no
// attested credential data (WebAuthn §6.1).
func TestAssert_WebAuthn7_2_authData(t *testing.T) {
	t.Parallel()
	// WebAuthn §16.2's credential is registered BE and BS (0x5d), §16.11's
	// with BE clear (0x45).
	for _, k := range bothKinds {
		for _, c := range []struct {
			edit    func(*loginCase)
			want    error
			name    string
			section string
		}{
			{name: "scoped to another RP ID", section: "16.2", edit: func(c *loginCase) {
				h := sha256.Sum256([]byte("login.example.org"))
				copy(c.authData[:32], h[:])
			}, want: errRPIDHash},
			{name: "an origin the relying party no longer expects", section: "16.2", edit: func(c *loginCase) {
				c.rp = mustNew(t, RPConfig{ID: vectorRPID, Origins: []string{"https://login.example.org"}})
			}, want: errOriginRemoved},
			{name: "UP clear", section: "16.2", edit: func(c *loginCase) { c.authData[32] &^= 0x01 }, want: errUserPresence},
			{name: "UV clear", section: "16.2", edit: func(c *loginCase) { c.authData[32] &^= 0x04 }, want: errUserVerification},
			{name: "BS without BE", section: "16.11", edit: func(c *loginCase) { c.authData[32] |= 0x10 }, want: errBackupState},
			{name: "BE cleared", section: "16.2", edit: func(c *loginCase) { c.authData[32] &^= 0x18 }, want: errBackupEligibility},
			{name: "BE set", section: "16.11", edit: func(c *loginCase) { c.authData[32] |= 0x08 }, want: errBackupEligibility},
			{name: "a store that dropped RawFlags", section: "16.2", edit: func(c *loginCase) { c.finder.passkeys[42][0].RawFlags = 0 }, want: errBackupEligibility},
			{name: "AT set", section: "16.2", edit: func(c *loginCase) {
				id := c.rawID
				c.authData = append(c.authData, make([]byte, 16)...)
				c.authData = binary.BigEndian.AppendUint16(c.authData, uint16(len(id)))
				c.authData = append(append(c.authData, id...), c.finder.passkeys[42][0].PublicKey...)
				c.authData[32] |= flagAttested
			}, want: errAttestedData},
		} {
			t.Run(k.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				lc := resigned(t, k.kind, c.section)
				c.edit(lc)
				lc.sign(t)
				a, err := lc.finish(t)
				wantNoLogin(t, a, err, c.want)
			})
		}
		t.Run(k.name+" BS cleared", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.authData[32] &^= 0x10
			lc.sign(t)
			a, err := lc.finish(t)
			wantLoggedIn(t, lc, a, err)
			if got := a.Update.RawFlags; got != 0x0d {
				t.Errorf("Update.RawFlags = %#x, want the assertion's 0x0d", got)
			}
		})
	}
}

// TestAssert_WebAuthn7_2_signature checks §7.2's signature step: sig over
// authData ‖ SHA-256(cData) as received, under the stored key, which is read
// under the parser's rules each time.
func TestAssert_WebAuthn7_2_signature(t *testing.T) {
	t.Parallel()
	for _, k := range bothKinds {
		for _, c := range []struct {
			edit func(*loginCase)
			want error
			name string
		}{
			{name: "a flipped signature byte", edit: func(c *loginCase) { c.sig[len(c.sig)-1] ^= 1 }, want: errAssertionSignature},
			{name: "signed over authData alone", edit: func(c *loginCase) { c.sig = signM(t, c.signer, c.authData) }, want: errAssertionSignature},
			{name: "signed over the cData parsed", edit: func(c *loginCase) {
				c.sig = signM(t, c.signer, signedMessage(c.authData, c.clientData))
				c.clientData = append(bytes.Clone(utf8BOM), c.clientData...)
			}, want: errAssertionSignature},
			{name: "signed by another credential", edit: func(c *loginCase) {
				c.sig = signM(t, vectorSigner(t, "16.3"), signedMessage(c.authData, c.clientData))
			}, want: errAssertionSignature},
			{name: "a stored key of an algorithm not offered", edit: func(c *loginCase) {
				v := s16Section(t, "16.8")
				c.finder.passkeys[42][0].PublicKey = vectorAuthData(t, v)[55+len(v.Registration.bytes(t, "credential_id")):]
			}, want: cose.ErrUnsupported},
			{name: "a stored key that does not parse", edit: func(c *loginCase) {
				c.finder.passkeys[42][0].PublicKey = c.finder.passkeys[42][0].PublicKey[:10]
			}, want: errCredentialKey},
		} {
			t.Run(k.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				lc := resigned(t, k.kind, "16.2")
				c.edit(lc)
				a, err := lc.finish(t)
				wantNoLogin(t, a, err, c.want)
			})
		}
		t.Run(k.name+" a stored key that does not parse is a backend fault", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.finder.passkeys[42][0].PublicKey = lc.finder.passkeys[42][0].PublicKey[:10]
			if _, err := lc.finish(t); !errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("finish over a stored key that does not parse = %v, want access.ErrAuthBackend: the record is the store's, not the response's", err)
			}
			lc.wantMarked(t, access.ErrAuthBackend, false)
		})
		t.Run(k.name+" signed over the cData as received", func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			lc.clientData = append(bytes.Clone(utf8BOM), lc.clientData...)
			lc.sign(t)
			a, err := lc.finish(t)
			wantLoggedIn(t, lc, a, err)
		})
	}
}

// TestAssert_WebAuthn7_2_signCount checks §7.2's signCount step against the
// count the finder read: when either is nonzero and the new one is not
// greater, the update signals a clone. The update carries the asserted
// count, flags and this assertion's signal; merging them with the stored
// record is the caller's.
func TestAssert_WebAuthn7_2_signCount(t *testing.T) {
	t.Parallel()
	for _, k := range bothKinds {
		for _, c := range []struct {
			name             string
			stored, asserted uint32
			storedWarning    bool
			regressed        bool
		}{
			{name: "both zero", stored: 0, asserted: 0},
			{name: "first count", stored: 0, asserted: 1},
			{name: "greater", stored: 4, asserted: 5},
			{name: "equal", stored: 5, asserted: 5, regressed: true},
			{name: "lower", stored: 5, asserted: 4, regressed: true},
			{name: "zero after nonzero", stored: 5, asserted: 0, regressed: true},
			{name: "greater after a stored warning", stored: 5, asserted: 6, storedWarning: true},
		} {
			t.Run(k.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				lc := resigned(t, k.kind, "16.2")
				lc.finder.passkeys[42][0].SignCount = c.stored
				lc.finder.passkeys[42][0].CloneWarning = c.storedWarning
				binary.BigEndian.PutUint32(lc.authData[33:37], c.asserted)
				lc.sign(t)
				a, err := lc.finish(t)
				wantLoggedIn(t, lc, a, err)
				if upd := a.Update; upd.SignCount != c.asserted || upd.CloneWarning != c.regressed || upd.RawFlags != lc.authData[32] {
					t.Errorf("Update = %+v, want SignCount %d, CloneWarning %v, RawFlags %#x", upd, c.asserted, c.regressed, lc.authData[32])
				}
			})
		}
	}
}

// TestAssert_resultOwnsItsBytes checks that the assertion's credential ID and
// public key are not the finder's record's slices.
func TestAssert_resultOwnsItsBytes(t *testing.T) {
	t.Parallel()
	for _, k := range bothKinds {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			lc := resigned(t, k.kind, "16.2")
			want := slices.Clone(lc.rawID)
			wantKey := slices.Clone(lc.finder.passkeys[42][0].PublicKey)
			a, err := lc.finish(t)
			wantLoggedIn(t, lc, a, err)
			a.CredentialID[0] ^= 0xff
			a.PublicKey[0] ^= 0xff
			if !bytes.Equal(lc.finder.passkeys[42][0].CredentialID, want) {
				t.Error("changing the assertion's CredentialID changed the stored record")
			}
			if !bytes.Equal(lc.finder.passkeys[42][0].PublicKey, wantKey) {
				t.Error("changing the assertion's PublicKey changed the stored record")
			}
		})
	}
}
