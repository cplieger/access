package oidc

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

const (
	testIssuer  = "https://idp.example/realms/main"
	testClient  = "client"
	testNonce   = "sealed-nonce"
	testSubject = "user-1"
	googleIss   = "https://accounts.google.com"
)

var tokenNow = time.Unix(1_760_000_000, 0)

func rulesFor(intent wiring.OIDCIntent) *claimRules {
	return &claimRules{
		now:      tokenNow,
		flow:     wiring.OIDCFlow{Intent: intent, BeganAt: tokenNow.Add(-30 * time.Second)},
		issuer:   testIssuer,
		clientID: testClient,
		nonce:    testNonce,
	}
}

// idToken is a payload holding the claims OpenID Connect Core 1.0 §2 makes
// required, with set's members in place, a json.RawMessage written as
// given, and drop's members removed.
func idToken(t *testing.T, set map[string]any, drop ...string) []byte {
	t.Helper()
	claims := map[string]any{
		"iss": testIssuer, "sub": testSubject, "aud": testClient, "nonce": testNonce,
		"iat": tokenNow.Add(-time.Second).Unix(), "exp": tokenNow.Add(5 * time.Minute).Unix(),
	}
	maps.Copy(claims, set)
	for _, k := range drop {
		delete(claims, k)
	}
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withMember writes member, raw JSON text, as payload's first member, for
// text json.Marshal would refuse or rewrite.
func withMember(payload []byte, member string) []byte {
	return []byte("{" + member + "," + string(payload[1:]))
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

func mustAccept(t *testing.T, payload []byte, r *claimRules) wiring.OIDCClaims {
	t.Helper()
	c, _, err := checkIDToken(payload, r)
	if err != nil {
		t.Fatalf("checkIDToken(%.200s) = %v, want nil", payload, err)
	}
	return c
}

func wantRefused(t *testing.T, payload []byte, r *claimRules, want error) {
	t.Helper()
	c, _, err := checkIDToken(payload, r)
	if !errors.Is(err, want) {
		t.Errorf("checkIDToken(%.200s) = %v, want %v", payload, err, want)
	}
	if !reflect.DeepEqual(c, wiring.OIDCClaims{}) {
		t.Errorf("checkIDToken(%.200s) Claims = %+v on a refusal, want zero", payload, c)
	}
}

// OpenID Connect Core 1.0 §2 and §3.1.3.7: a token carrying every required
// claim, each of its type and rule, is accepted; the identity is the
// configured issuer and the subject.
func TestIDToken_Accepted(t *testing.T) {
	t.Parallel()
	payload := idToken(t, map[string]any{
		"email": "a@example.com", "email_verified": true, "preferred_username": "alice",
		"auth_time": tokenNow.Add(-10 * time.Second).Unix(), "groups": []string{"g"}, "azp": testClient,
		"nbf": tokenNow.Add(-time.Minute).Unix(),
	})
	c := mustAccept(t, payload, rulesFor(wiring.OIDCSignIn))
	if want := (access.OIDCIdentity{Issuer: testIssuer, Subject: testSubject}); c.Identity != want {
		t.Errorf("Identity = %+v, want %+v", c.Identity, want)
	}
	if c.Email != "a@example.com" || !c.EmailVerified || c.PreferredUsername != "alice" {
		t.Errorf("Claims = %+v, want the profile claims read", c)
	}
}

// OpenID Connect Core 1.0 §3.1.3.7 step 2 and §14: iss is a string equal
// to the configured issuer code point for code point, so a prefix, an
// extension, a trailing slash, a case or scheme variant is another issuer
// (PyJWT CVE-2024-53861, a partial issuer match).
func TestIDToken_Issuer(t *testing.T) {
	t.Parallel()
	mustAccept(t, idToken(t, nil), rulesFor(wiring.OIDCSignIn))
	for name, iss := range map[string]any{
		"a number":       5,
		"null":           raw(`null`),
		"an array":       []string{testIssuer},
		"a prefix":       "https://idp.example/realms",
		"an extension":   testIssuer + "x",
		"a child path":   testIssuer + "/x",
		"trailing slash": testIssuer + "/",
		"host case":      "https://IDP.example/realms/main",
		"path case":      "https://idp.example/realms/Main",
		"http":           "http://idp.example/realms/main",
		"empty":          "",
		"a NUL suffix":   testIssuer + "\x00",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"iss": iss}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		wantRefused(t, idToken(t, nil, "iss"), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	})
}

// OpenID Connect Core 1.0 §2: sub is a string of at most 255 ASCII characters
// (RFC 20), required and never empty; a control character (RFC 20 §5.2, 0x00
// to 0x1F and 0x7F) is refused too.
func TestIDToken_Subject(t *testing.T) {
	t.Parallel()
	for _, sub := range []string{"a", strings.Repeat("a", 255), "a b", "!~", "248289761001"} {
		if c := mustAccept(t, idToken(t, map[string]any{"sub": sub}), rulesFor(wiring.OIDCSignIn)); c.Identity.Subject != sub {
			t.Errorf("Identity.Subject = %q, want %q", c.Identity.Subject, sub)
		}
	}
	for name, sub := range map[string]any{
		"empty":            "",
		"256 characters":   strings.Repeat("a", 256),
		"NUL":              "a\x00b",
		"a newline":        "a\nb",
		"0x1F":             "a\x1fb",
		"DEL":              "a\x7fb",
		"non-ASCII":        "é",
		"non-ASCII in 255": strings.Repeat("a", 253) + "é",
		"a number":         5,
		"null":             raw(`null`),
		"an array":         []string{"a"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"sub": sub}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		wantRefused(t, idToken(t, nil, "sub"), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	})
}

// OpenID Connect Core 1.0 §2 and §3.1.3.7 step 3, RFC 7519 §4.1.3: aud is
// a string or an array of strings, and every entry must be this client, so
// no other audience is trusted; an empty array names no audience
// (golang-jwt CVE-2020-26160).
func TestIDToken_Audience(t *testing.T) {
	t.Parallel()
	for name, aud := range map[string]any{
		"a string":            testClient,
		"an array of one":     []string{testClient},
		"the client repeated": []string{testClient, testClient},
	} {
		t.Run("accepted "+name, func(t *testing.T) {
			t.Parallel()
			mustAccept(t, idToken(t, map[string]any{"aud": aud}), rulesFor(wiring.OIDCSignIn))
		})
	}
	for name, aud := range map[string]any{
		"an empty array":      []string{},
		"a number in array":   []any{5},
		"a null in array":     []any{testClient, nil},
		"another client too":  []string{testClient, "other"},
		"another client":      "other",
		"another in an array": []string{"other"},
		"null":                raw(`null`),
		"a number":            5,
		"an object":           map[string]string{"a": testClient},
		"empty":               "",
		"case variant":        "Client",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"aud": aud}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		wantRefused(t, idToken(t, nil, "aud"), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	})
}

// OpenID Connect Core 1.0 §3.1.3.7 steps 4 and 5: azp, when present, is a
// string equal to the client ID, whatever the audience count.
func TestIDToken_AuthorizedParty(t *testing.T) {
	t.Parallel()
	mustAccept(t, idToken(t, map[string]any{"azp": testClient}), rulesFor(wiring.OIDCSignIn))
	mustAccept(t, idToken(t, map[string]any{"azp": testClient, "aud": []string{testClient, testClient}}), rulesFor(wiring.OIDCSignIn))
	for name, azp := range map[string]any{
		"another client": "other",
		"empty":          "",
		"null":           raw(`null`),
		"a number":       5,
		"an array":       []string{testClient},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"azp": azp}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
}

// numericDateRefusals are values RFC 7519 §2 does not make a NumericDate
// in [0, 253402300799], judged on the number before any truncation.
var numericDateRefusals = map[string]json.RawMessage{
	"a string":     raw(`"1760000000"`),
	"null":         raw(`null`),
	"-0.1":         raw(`-0.1`),
	"1e300":        raw(`1e300`),
	"253402300800": raw(`253402300800`),
	"a boolean":    raw(`true`),
	"an array":     raw(`[1760000000]`),
}

// OpenID Connect Core 1.0 §3.1.3.7 step 9, RFC 7519 §4.1.4: now must be
// before exp; the 5-minute skew extends exp, so a token 4 minutes 59
// seconds past it is accepted and one at 5 minutes is not.
func TestIDToken_Expiry(t *testing.T) {
	t.Parallel()
	mustAccept(t, idToken(t, map[string]any{"exp": tokenNow.Add(-4*time.Minute - 59*time.Second).Unix()}), rulesFor(wiring.OIDCSignIn))
	mustAccept(t, idToken(t, map[string]any{"exp": raw(`1760000000.5`), "iat": tokenNow.Add(-time.Hour).Unix()}), rulesFor(wiring.OIDCSignIn))
	for name, exp := range map[string]int64{
		"5 minutes past":          tokenNow.Add(-5 * time.Minute).Unix(),
		"5 minutes 1 second past": tokenNow.Add(-5*time.Minute - time.Second).Unix(),
		"the epoch":               0,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"exp": exp, "iat": exp - 60}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
	for name, exp := range numericDateRefusals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"exp": exp}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		wantRefused(t, idToken(t, nil, "exp"), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	})
}

// OpenID Connect Core 1.0 §3.1.3.7 step 10, RFC 7519 §4.1.6: iat is
// required and not after now plus the 5-minute skew.
func TestIDToken_IssuedAt(t *testing.T) {
	t.Parallel()
	for _, ahead := range []time.Duration{4*time.Minute + 59*time.Second, 5 * time.Minute} {
		mustAccept(t, idToken(t, map[string]any{"iat": tokenNow.Add(ahead).Unix(), "exp": tokenNow.Add(time.Hour).Unix()}), rulesFor(wiring.OIDCSignIn))
	}
	wantRefused(t, idToken(t, map[string]any{"iat": tokenNow.Add(5*time.Minute + time.Second).Unix(), "exp": tokenNow.Add(time.Hour).Unix()}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	for name, iat := range numericDateRefusals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"iat": iat}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		wantRefused(t, idToken(t, nil, "iat"), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	})
}

// RFC 7519 §4.1.5: nbf, when present, is not after now plus the 5-minute
// skew. null reads as absent, as go-oidc's *jsonTime read it.
func TestIDToken_NotBefore(t *testing.T) {
	t.Parallel()
	for _, nbf := range []any{tokenNow.Add(4*time.Minute + 59*time.Second).Unix(), tokenNow.Add(5 * time.Minute).Unix(), raw(`null`), 0} {
		mustAccept(t, idToken(t, map[string]any{"nbf": nbf}), rulesFor(wiring.OIDCSignIn))
	}
	wantRefused(t, idToken(t, map[string]any{"nbf": tokenNow.Add(5*time.Minute + time.Second).Unix()}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
	refusals := maps.Clone(numericDateRefusals)
	delete(refusals, "null")
	for name, nbf := range refusals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"nbf": nbf}), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
}

// OpenID Connect Core 1.0 §3.1.3.7 step 11: the nonce sent in the
// authentication request must be present and equal, on every flow, and no
// claim switches the check off (Authlib CVE-2026-114617). A nonce that is
// missing or not a string is a malformed token (Core 1.0 §2), refused before
// any comparison; a string other than the sealed one is a mismatch.
func TestIDToken_Nonce(t *testing.T) {
	t.Parallel()
	fresh := tokenNow.Unix()
	for _, intent := range []wiring.OIDCIntent{wiring.OIDCSignIn, wiring.OIDCLink, wiring.OIDCStepUp} {
		for name, tc := range map[string]struct {
			want    error
			payload []byte
		}{
			"missing":                       {access.ErrOIDCTokenInvalid, idToken(t, map[string]any{"auth_time": fresh}, "nonce")},
			"null":                          {access.ErrOIDCTokenInvalid, idToken(t, map[string]any{"nonce": raw(`null`), "auth_time": fresh})},
			"a number":                      {access.ErrOIDCTokenInvalid, idToken(t, map[string]any{"nonce": 5, "auth_time": fresh})},
			"an array":                      {access.ErrOIDCTokenInvalid, idToken(t, map[string]any{"nonce": []string{testNonce}, "auth_time": fresh})},
			"nonce_supported false, absent": {access.ErrOIDCTokenInvalid, idToken(t, map[string]any{"nonce_supported": false, "auth_time": fresh}, "nonce")},
			"empty":                         {access.ErrOIDCNonceMismatch, idToken(t, map[string]any{"nonce": "", "auth_time": fresh})},
			"another":                       {access.ErrOIDCNonceMismatch, idToken(t, map[string]any{"nonce": "other-nonce", "auth_time": fresh})},
			"a prefix":                      {access.ErrOIDCNonceMismatch, idToken(t, map[string]any{"nonce": testNonce[:5], "auth_time": fresh})},
			"case variant":                  {access.ErrOIDCNonceMismatch, idToken(t, map[string]any{"nonce": strings.ToUpper(testNonce), "auth_time": fresh})},
			"nonce_supported false, wrong":  {access.ErrOIDCNonceMismatch, idToken(t, map[string]any{"nonce_supported": false, "nonce": "x", "auth_time": fresh})},
		} {
			t.Run(string(intent)+" "+name, func(t *testing.T) {
				t.Parallel()
				wantRefused(t, tc.payload, rulesFor(intent), tc.want)
			})
		}
	}
}

// Every claim is type-checked before any is compared
// (Core 1.0 §2 and §3.1.3.7), so a token that also carries another nonce is
// refused as malformed.
func TestIDToken_TypesBeforeComparisons(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]map[string]any{
		"exp a string":       {"exp": "1760000300"},
		"iat null":           {"iat": raw(`null`)},
		"email a number":     {"email": 5},
		"auth_time a string": {"auth_time": "x"},
		"aud empty":          {"aud": []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			set["nonce"] = "other-nonce"
			wantRefused(t, idToken(t, set), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
}

// OpenID Connect Core 1.0 §5.1: email and preferred_username are strings
// and email_verified a boolean; auth_time is a NumericDate (Core 1.0 §2).
// null reads as absent on each, and email_verified also takes the strings
// "true" and "false", as providers send and go-oidc's stringAsBool read.
func TestIDToken_ProfileClaims(t *testing.T) {
	t.Parallel()
	c := mustAccept(t, idToken(t, map[string]any{
		"email": raw(`null`), "preferred_username": raw(`null`),
		"email_verified": raw(`null`), "auth_time": raw(`null`),
	}), rulesFor(wiring.OIDCSignIn))
	if c.Email != "" || c.PreferredUsername != "" || c.EmailVerified {
		t.Errorf("Claims of null profile claims = %+v, want zero fields", c)
	}
	for v, want := range map[string]bool{`true`: true, `false`: false, `"true"`: true, `"false"`: false, `null`: false} {
		if c := mustAccept(t, idToken(t, map[string]any{"email_verified": raw(v)}), rulesFor(wiring.OIDCSignIn)); c.EmailVerified != want {
			t.Errorf("email_verified %s: EmailVerified = %v, want %v", v, c.EmailVerified, want)
		}
	}
	if c := mustAccept(t, idToken(t, nil), rulesFor(wiring.OIDCSignIn)); c.EmailVerified || c.Email != "" || c.PreferredUsername != "" {
		t.Errorf("Claims without profile claims = %+v, want zero fields", c)
	}
	for name, set := range map[string]map[string]any{
		"email a number":              {"email": 5},
		"preferred_username an array": {"preferred_username": []string{"a"}},
		`email_verified "yes"`:        {"email_verified": "yes"},
		`email_verified "TRUE"`:       {"email_verified": "TRUE"},
		"email_verified a number":     {"email_verified": 1},
		"email_verified an array":     {"email_verified": []bool{true}},
		"email_verified an object":    {"email_verified": map[string]bool{}},
		`email_verified "True"`:       {"email_verified": "True"},
		"auth_time a string":          {"auth_time": "1760000000"},
		"auth_time negative":          {"auth_time": -1},
		"auth_time past 9999":         {"auth_time": 253402300800},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, set), rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
}

// RFC 7519 §4: claims an implementation does not understand must be
// ignored, so a null at_hash, picture, groups or custom claim, and a claim of
// any other shape, a number past float64's range included (RFC 8259 §6), is
// never type-checked; none is a string or an array of strings, so none is in
// Strings.
func TestIDToken_UnreadClaims(t *testing.T) {
	t.Parallel()
	c := mustAccept(t, idToken(t, map[string]any{
		"at_hash": raw(`null`), "picture": raw(`null`), "groups": raw(`null`), "x-custom": raw(`null`),
		"amr": raw(`5`), "hd": raw(`{"a":[1,{"b":null}]}`), "big": raw(`1E1000`),
	}), rulesFor(wiring.OIDCSignIn))
	for _, name := range []string{"at_hash", "picture", "groups", "x-custom", "amr", "hd", "big"} {
		if got, ok := c.Strings[name]; ok {
			t.Errorf("Strings[%s] = %q, want absent", name, got)
		}
	}
}

// OpenID Connect Core 1.0 §3.1.3.8: at_hash is optional under the code
// flow and the access token is never used, so a wrong one is not checked.
func TestIDToken_AccessTokenHashUnchecked(t *testing.T) {
	t.Parallel()
	mustAccept(t, idToken(t, map[string]any{"at_hash": "not-the-hash"}), rulesFor(wiring.OIDCSignIn))
}

// RFC 7519 §7.2 step 10 and RFC 8259 §4, §8.1: the payload is one JSON
// object with unique names and valid UTF-8 at every depth, unread claims
// included, and bounded nesting (PyJWT CVE-2026-102265, CVE-2026-101918,
// Nimbus CVE-2025-53864).
func TestIDToken_Payload(t *testing.T) {
	t.Parallel()
	base := idToken(t, nil)
	deep := strings.Repeat("[", 20_000) + strings.Repeat("]", 20_000)
	for name, payload := range map[string][]byte{
		"a duplicate custom claim":         withMember(withMember(base, `"x":1`), `"x":2`),
		"a duplicate sub":                  withMember(base, `"sub":"other"`),
		"a duplicate nested name":          withMember(base, `"x":{"a":1,"a":2}`),
		"invalid UTF-8 in an unread claim": withMember(base, "\"x\":[\"\xff\"]"),
		"invalid UTF-8 in sub":             withMember(idToken(t, nil, "sub"), "\"sub\":\"\xc3\x28\""),
		"a 20,000-deep unread claim":       withMember(base, `"x":`+deep),
		"an array":                         []byte(`[` + string(base) + `]`),
		"a string":                         []byte(`"x"`),
		"null":                             []byte(`null`),
		"empty":                            nil,
		"a trailing value":                 append(slices.Clone(base), ` {}`...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, payload, rulesFor(wiring.OIDCSignIn), access.ErrOIDCTokenInvalid)
		})
	}
}

// Google documents both https://accounts.google.com and accounts.google.com
// as its ID tokens' iss
// (https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken),
// an exception to OpenID Connect Core 1.0 §3.1.3.7 step 2 for that issuer
// alone. Either form is one identity, the configured issuer's.
func TestIDToken_GoogleIssuer(t *testing.T) {
	t.Parallel()
	google := rulesFor(wiring.OIDCSignIn)
	google.issuer = googleIss
	for _, iss := range []string{googleIss, "accounts.google.com"} {
		c := mustAccept(t, idToken(t, map[string]any{"iss": iss}), google)
		if want := (access.OIDCIdentity{Issuer: googleIss, Subject: testSubject}); c.Identity != want {
			t.Errorf("iss %s: Identity = %+v, want %+v", iss, c.Identity, want)
		}
	}
	for _, iss := range []string{"http://accounts.google.com", "accounts.google.com/", "ACCOUNTS.GOOGLE.COM", "https://accounts.google.com/", "www.accounts.google.com"} {
		wantRefused(t, idToken(t, map[string]any{"iss": iss}), google, access.ErrOIDCTokenInvalid)
	}
	slash := rulesFor(wiring.OIDCSignIn)
	slash.issuer = googleIss + "/"
	for name, r := range map[string]*claimRules{"another issuer": rulesFor(wiring.OIDCSignIn), "Google with a slash": slash} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantRefused(t, idToken(t, map[string]any{"iss": "accounts.google.com"}), r, access.ErrOIDCTokenInvalid)
		})
	}
}

// OpenID Connect Core 1.0 §3.1.3.7 step 12: a link, step-up or invite asked
// for a max_age, so auth_time is required and must not be before the flow
// began; a sign-in needs none.
func TestIDToken_AuthTime(t *testing.T) {
	t.Parallel()
	began := rulesFor(wiring.OIDCLink).flow.BeganAt
	for _, intent := range []wiring.OIDCIntent{wiring.OIDCLink, wiring.OIDCStepUp, wiring.OIDCInvite} {
		t.Run(string(intent), func(t *testing.T) {
			t.Parallel()
			for _, after := range []time.Duration{0, time.Second, 10 * time.Second} {
				mustAccept(t, idToken(t, map[string]any{"auth_time": began.Add(after).Unix()}), rulesFor(intent))
			}
			for name, payload := range map[string][]byte{
				"absent":        idToken(t, nil),
				"null":          idToken(t, map[string]any{"auth_time": raw(`null`)}),
				"61 s before":   idToken(t, map[string]any{"auth_time": began.Add(-61 * time.Second).Unix()}),
				"an hour ago":   idToken(t, map[string]any{"auth_time": began.Add(-time.Hour).Unix()}),
				"the epoch (0)": idToken(t, map[string]any{"auth_time": 0}),
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					wantRefused(t, payload, rulesFor(intent), access.ErrOIDCStaleAuthentication)
				})
			}
		})
	}
	mustAccept(t, idToken(t, nil), rulesFor(wiring.OIDCSignIn))
	mustAccept(t, idToken(t, map[string]any{"auth_time": began.Add(-time.Hour).Unix()}), rulesFor(wiring.OIDCSignIn))
}

// OpenID Connect Core 1.0 §2 (auth_time) and §3.1.3.7: auth_time is carried
// as verified, absent is the zero time, and a time later than now by more
// than the clock skew is refused on every intent.
func TestIDTokenAuthTime(t *testing.T) {
	t.Parallel()
	for _, intent := range []wiring.OIDCIntent{wiring.OIDCSignIn, wiring.OIDCLink, wiring.OIDCStepUp, wiring.OIDCInvite} {
		t.Run(string(intent), func(t *testing.T) {
			t.Parallel()
			for name, at := range map[string]time.Time{
				"at the flow's start":   tokenNow.Add(-30 * time.Second),
				"now":                   tokenNow,
				"ahead within the skew": tokenNow.Add(5 * time.Minute),
			} {
				c := mustAccept(t, idToken(t, map[string]any{"auth_time": at.Unix()}), rulesFor(intent))
				if !c.AuthTime.Equal(at) {
					t.Errorf("%s: AuthTime = %v, want %v", name, c.AuthTime, at)
				}
			}
			for name, at := range map[string]time.Time{
				"a second past the skew": tokenNow.Add(5*time.Minute + time.Second),
				"a day ahead":            tokenNow.Add(24 * time.Hour),
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					wantRefused(t, idToken(t, map[string]any{"auth_time": at.Unix()}), rulesFor(intent), access.ErrOIDCTokenInvalid)
				})
			}
		})
	}
	for name, payload := range map[string][]byte{
		"absent": idToken(t, nil),
		"null":   idToken(t, map[string]any{"auth_time": raw(`null`)}),
	} {
		if c := mustAccept(t, payload, rulesFor(wiring.OIDCSignIn)); !c.AuthTime.IsZero() {
			t.Errorf("sign-in, auth_time %s: AuthTime = %v, want the zero time", name, c.AuthTime)
		}
	}
	old := tokenNow.Add(-time.Hour)
	if c := mustAccept(t, idToken(t, map[string]any{"auth_time": old.Unix()}), rulesFor(wiring.OIDCSignIn)); !c.AuthTime.Equal(old) {
		t.Errorf("sign-in, auth_time an hour ago: AuthTime = %v, want %v", c.AuthTime, old)
	}
}

// OpenID Connect Core 1.0 §3.1.2.1 (prompt=login, max_age) and §2
// (auth_time): a flow that forced a provider sign-in takes only a sign-in
// during the attempt, so its auth_time, a whole second, may not be before
// the second the flow began. A sign-in forces nothing and takes any time.
func TestForcedFlowAuthTimeAfterBegin(t *testing.T) {
	t.Parallel()
	beganSec := tokenNow.Add(-30 * time.Second)
	rules := func(intent wiring.OIDCIntent) *claimRules {
		r := rulesFor(intent)
		r.flow.BeganAt = beganSec.Add(700 * time.Millisecond)
		return r
	}
	for _, intent := range []wiring.OIDCIntent{wiring.OIDCLink, wiring.OIDCStepUp, wiring.OIDCInvite, wiring.OIDCConfirm} {
		t.Run(string(intent), func(t *testing.T) {
			t.Parallel()
			for name, at := range map[string]time.Time{
				"one second before": beganSec.Add(-time.Second),
				"59 seconds before": beganSec.Add(-59 * time.Second),
				"the Unix epoch":    time.Unix(0, 0),
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					wantRefused(t, idToken(t, map[string]any{"auth_time": at.Unix()}), rules(intent), access.ErrOIDCStaleAuthentication)
				})
			}
			for name, at := range map[string]time.Time{
				"the began second": beganSec,
				"a second after":   beganSec.Add(time.Second),
				"now":              tokenNow,
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					if c := mustAccept(t, idToken(t, map[string]any{"auth_time": at.Unix()}), rules(intent)); !c.AuthTime.Equal(at) {
						t.Errorf("AuthTime = %v, want %v", c.AuthTime, at)
					}
				})
			}
		})
	}
	t.Run("guard: sign-in", func(t *testing.T) {
		t.Parallel()
		mustAccept(t, idToken(t, map[string]any{"auth_time": beganSec.Add(-time.Second).Unix()}), rules(wiring.OIDCSignIn))
	})
}

// OpenID Connect Core 1.0 §2 and RFC 7519 §2 (NumericDate): auth_time 0 is
// a stated time, the Unix epoch, and reads apart from an omitted or null
// auth_time, which states none.
func TestAuthTimePresence(t *testing.T) {
	t.Parallel()
	epoch := mustAccept(t, idToken(t, map[string]any{"auth_time": 0}), rulesFor(wiring.OIDCSignIn))
	if !epoch.HasAuthTime || !epoch.AuthTime.Equal(time.Unix(0, 0)) {
		t.Errorf("auth_time 0: HasAuthTime %v, AuthTime %v; want true and the Unix epoch", epoch.HasAuthTime, epoch.AuthTime)
	}
	stated := mustAccept(t, idToken(t, map[string]any{"auth_time": tokenNow.Unix()}), rulesFor(wiring.OIDCLink))
	if !stated.HasAuthTime || !stated.AuthTime.Equal(tokenNow) {
		t.Errorf("auth_time now: HasAuthTime %v, AuthTime %v; want true and %v", stated.HasAuthTime, stated.AuthTime, tokenNow)
	}
	for name, payload := range map[string][]byte{
		"omitted": idToken(t, nil),
		"null":    idToken(t, map[string]any{"auth_time": raw(`null`)}),
	} {
		if c := mustAccept(t, payload, rulesFor(wiring.OIDCSignIn)); c.HasAuthTime || !c.AuthTime.IsZero() {
			t.Errorf("auth_time %s: HasAuthTime %v, AuthTime %v; want false and the zero time", name, c.HasAuthTime, c.AuthTime)
		}
	}
}
