package oidc

import (
	"crypto/subtle"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc/internal/jsonmember"
)

// claimRules are what an ID token's claims are checked against.
type claimRules struct {
	now      time.Time
	issuer   string
	clientID string
	nonce    string
	flow     wiring.OIDCFlow
	// refreshed is for the ID token of a later answer, which need not repeat the
	// nonce (OpenID Connect Core 1.0 §12.2).
	refreshed bool
}

const (
	// tokenSkew is the clock difference exp, iat and nbf tolerate between
	// the provider and this host: go-oidc's nbf leeway and
	// Microsoft.IdentityModel's default ClockSkew.
	tokenSkew = 5 * time.Minute
	// maxSubjectBytes is OpenID Connect Core 1.0 §2's bound on sub.
	maxSubjectBytes = 255
)

// Google documents both forms as its ID tokens' iss:
// https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken
const (
	googleIssuer         = "https://accounts.google.com"
	googleIssuerNoScheme = "accounts.google.com"
)

const (
	claimACR = "acr"
	claimAMR = "amr"
)

// idClaims are the claims checkIDToken compares, each read by its kind.
type idClaims struct {
	exp, iat, nbf   time.Time
	iss, sub, nonce string
	azp             string
	aud             []string
	hasAZP, hasNBF  bool
}

// checkIDToken checks payload, a verified JWS payload, as an ID token (OpenID
// Connect Core 1.0 §2, §3.1.3.7 steps 2 to 12) and decodes its claims. Every
// claim is read and type-checked before any is compared. A malformed or failing
// claim, an auth_time past now plus tokenSkew included, is
// access.ErrOIDCTokenInvalid, a nonce that is a string other than the sealed one
// access.ErrOIDCNonceMismatch, and any intent but sign-in whose auth_time is
// absent or before the whole second the flow began
// access.ErrOIDCStaleAuthentication. It answers the token's members too.
func checkIDToken(payload []byte, r *claimRules) (wiring.OIDCClaims, map[string]jsontext.Value, error) {
	m, err := jsonmember.Object(payload)
	if err != nil {
		return wiring.OIDCClaims{}, nil, fmt.Errorf("%w: payload: %w", access.ErrOIDCTokenInvalid, err)
	}
	if _, repeated := m["nonce"]; r.refreshed && !repeated {
		m["nonce"] = jsontext.Value(strconv.Quote(r.nonce)) // rand.Text, so it needs no escape
	}
	ic, err := readIDClaims(m)
	if err != nil {
		return wiring.OIDCClaims{}, nil, err
	}
	c, err := decodeClaims(m)
	if err != nil {
		return wiring.OIDCClaims{}, nil, err
	}
	if err := r.compare(&ic); err != nil {
		return wiring.OIDCClaims{}, nil, err
	}
	if c.AuthTime.After(r.now.Add(tokenSkew)) {
		return wiring.OIDCClaims{}, nil, fmt.Errorf("%w: auth_time is ahead", access.ErrOIDCTokenInvalid)
	}
	// Every intent but sign-in sent prompt=login, so only a sign-in during
	// this attempt answers it (Core 1.0 §3.1.2.1); auth_time is whole seconds.
	if r.flow.Intent != wiring.OIDCSignIn && (!c.HasAuthTime || c.AuthTime.Before(time.Unix(r.flow.BeganAt.Unix(), 0))) {
		return wiring.OIDCClaims{}, nil, access.ErrOIDCStaleAuthentication
	}
	c.Identity = access.OIDCIdentity{Issuer: r.issuer, Subject: ic.sub}
	return c, m, nil
}

// readIDClaims reads, by kind, the claims Core 1.0 §2 and §3.1.3.7 require or
// bound: a missing required claim, or one of the wrong kind, null included
// except on nbf, is access.ErrOIDCTokenInvalid.
func readIDClaims(m map[string]jsontext.Value) (idClaims, error) {
	var ic idClaims
	if err := ic.readParties(m); err != nil {
		return idClaims{}, err
	}
	var ok bool
	if ic.exp, ok = jsonmember.NumericDate(m["exp"]); !ok {
		return idClaims{}, fmt.Errorf("%w: exp is not a NumericDate", access.ErrOIDCTokenInvalid)
	}
	if ic.iat, ok = jsonmember.NumericDate(m["iat"]); !ok {
		return idClaims{}, fmt.Errorf("%w: iat is not a NumericDate", access.ErrOIDCTokenInvalid)
	}
	if v, present := nonNull(m, "nbf"); present {
		if ic.nbf, ok = jsonmember.NumericDate(v); !ok {
			return idClaims{}, fmt.Errorf("%w: nbf is not a NumericDate", access.ErrOIDCTokenInvalid)
		}
		ic.hasNBF = true
	}
	return ic, nil
}

// readParties reads iss, sub, aud, azp and nonce.
func (ic *idClaims) readParties(m map[string]jsontext.Value) error {
	var ok bool
	if ic.iss, ok = jsonmember.String(m["iss"]); !ok {
		return fmt.Errorf("%w: iss is not a string", access.ErrOIDCTokenInvalid)
	}
	if ic.sub, ok = jsonmember.String(m["sub"]); !ok || !validSubject(ic.sub) {
		return fmt.Errorf("%w: sub is not 1 to %d printable ASCII characters", access.ErrOIDCTokenInvalid, maxSubjectBytes)
	}
	if one, isString := jsonmember.String(m["aud"]); isString {
		ic.aud = []string{one}
	} else if ic.aud, ok = jsonmember.Strings(m["aud"]); !ok || len(ic.aud) == 0 {
		return fmt.Errorf("%w: aud is not a string or a non-empty array of strings", access.ErrOIDCTokenInvalid)
	}
	if v, present := m["azp"]; present {
		if ic.azp, ok = jsonmember.String(v); !ok {
			return fmt.Errorf("%w: azp is not a string", access.ErrOIDCTokenInvalid)
		}
		ic.hasAZP = true
	}
	if ic.nonce, ok = jsonmember.String(m["nonce"]); !ok {
		return fmt.Errorf("%w: nonce is not a string", access.ErrOIDCTokenInvalid)
	}
	return nil
}

// nonNull is m's member name when it is present and not null, the claims
// that read null as absent.
func nonNull(m map[string]jsontext.Value, name string) (jsontext.Value, bool) {
	v, present := m[name]
	return v, present && v.Kind() != 'n'
}

// compare runs steps 2 to 5 and 9 to 11 on claims readIDClaims read. Every
// audience must be this client, so no other audience is trusted.
func (r *claimRules) compare(ic *idClaims) error {
	if ic.iss != r.issuer && (r.issuer != googleIssuer || ic.iss != googleIssuerNoScheme) {
		return fmt.Errorf("%w: iss is not the issuer", access.ErrOIDCTokenInvalid)
	}
	for _, a := range ic.aud {
		if a != r.clientID {
			return fmt.Errorf("%w: aud holds another client", access.ErrOIDCTokenInvalid)
		}
	}
	if ic.hasAZP && ic.azp != r.clientID {
		return fmt.Errorf("%w: azp is not the client ID", access.ErrOIDCTokenInvalid)
	}
	latest := r.now.Add(tokenSkew)
	switch {
	case !r.now.Before(ic.exp.Add(tokenSkew)):
		return fmt.Errorf("%w: exp is past", access.ErrOIDCTokenInvalid)
	case ic.iat.After(latest):
		return fmt.Errorf("%w: iat is ahead", access.ErrOIDCTokenInvalid)
	case ic.hasNBF && ic.nbf.After(latest):
		return fmt.Errorf("%w: nbf is ahead", access.ErrOIDCTokenInvalid)
	}
	if subtle.ConstantTimeCompare([]byte(ic.nonce), []byte(r.nonce)) != 1 {
		return access.ErrOIDCNonceMismatch
	}
	return nil
}

// validSubject reports a sub of 1 to 255 ASCII characters with no control
// character (Core §2; RFC 20 §5.2).
func validSubject(sub string) bool {
	if sub == "" || len(sub) > maxSubjectBytes {
		return false
	}
	for i := range len(sub) {
		if sub[i] < 0x20 || sub[i] > 0x7e {
			return false
		}
	}
	return true
}

// decodeClaims reads the profile claims account reads, and auth_time, from
// m, each null reading as absent, and fills Strings (stringClaims).
func decodeClaims(m map[string]jsontext.Value) (c wiring.OIDCClaims, _ error) {
	for claim, dst := range map[string]*string{"email": &c.Email, "preferred_username": &c.PreferredUsername} {
		v, present := nonNull(m, claim)
		var ok bool
		if *dst, ok = jsonmember.String(v); present && !ok {
			return wiring.OIDCClaims{}, fmt.Errorf("%w: claim %s is not a string", access.ErrOIDCTokenInvalid, claim)
		}
	}
	var ok bool
	if v, present := nonNull(m, "email_verified"); present {
		if c.EmailVerified, ok = emailVerified(v); !ok {
			return wiring.OIDCClaims{}, fmt.Errorf("%w: email_verified is neither a boolean nor \"true\" or \"false\"", access.ErrOIDCTokenInvalid)
		}
	}
	if v, present := nonNull(m, "auth_time"); present {
		if c.AuthTime, ok = jsonmember.NumericDate(v); !ok {
			return wiring.OIDCClaims{}, fmt.Errorf("%w: auth_time is not a NumericDate", access.ErrOIDCTokenInvalid)
		}
		c.HasAuthTime = true
	}
	c.Strings = stringClaims(m)
	return c, nil
}

// stringClaims is every member of m that is a string, as one element, an array
// of strings, or an object of objects, as the list of its names: Zitadel states
// roles so, each with the organizations that gave it
// (https://zitadel.com/docs/apis/openidoauth/claims). Any other object is left
// out, since {"admin":false} would name admin; so are an amr that is not an array
// and an acr that is not a string (OpenID Connect Core 1.0 §2).
func stringClaims(m map[string]jsontext.Value) map[string][]string {
	out := make(map[string][]string, len(m))
	for claim, v := range m {
		if one, isString := jsonmember.String(v); isString && claim != claimAMR {
			out[claim] = []string{one}
		} else if many, isStrings := jsonmember.Strings(v); isStrings && claim != claimACR {
			out[claim] = many
		} else if names, is := rolesOf(v); is && claim != claimAMR && claim != claimACR {
			out[claim] = names
		}
	}
	return out
}

func rolesOf(v jsontext.Value) (names []string, ok bool) {
	roles, err := jsonmember.Object(v)
	if err != nil {
		return nil, false
	}
	for _, given := range roles {
		if given.Kind() != '{' {
			return nil, false
		}
	}
	return slices.Sorted(maps.Keys(roles)), true
}

// emailVerified reads a JSON boolean, or the string "true" or "false",
// which some providers send (Google's own example ID token does).
func emailVerified(v jsontext.Value) (verified, ok bool) {
	if b, ok := jsonmember.Bool(v); ok {
		return b, true
	}
	s, _ := jsonmember.String(v)
	return s == "true", s == "true" || s == "false"
}
