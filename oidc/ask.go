package oidc

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc/internal/discovery"
	"github.com/cplieger/access/oidc/internal/jsonmember"
	"github.com/cplieger/go/core/sealed"
	"golang.org/x/oauth2"
)

// maxLeft is ten thousand years in seconds, more than any end means.
const maxLeft = 10_000 * 366 * 24 * 3600

// lastingKey is what an OIDCKey seals.
type lastingKey struct {
	// Token is the provider's refresh token (RFC 6749 §1.5).
	Token string `json:"t"`
	// Subject is the person it is about, and Nonce the one of their sign-in, which
	// an ID token of a later answer repeats where it has one (OpenID Connect Core
	// 1.0 §12.2).
	Subject string `json:"s"`
	Nonce   string `json:"n"`
	From    stated `json:"f"`
	// InBody reports that the provider takes the client's name in the body and not
	// in the header.
	InBody bool `json:"b,omitempty"`
	// Until is when Token ends, as it or the provider states, in Unix seconds, zero
	// for no end.
	Until int64 `json:"u,omitempty"`
}

// stated is where the provider stated a claim, or the person's name under
// theName, when they signed in: inIDToken, atUserInfo or nowhere. A claim that no
// rule read then is missing, and its scope may not have been asked for.
type stated map[string]string

const (
	inIDToken  = "t"
	atUserInfo = "u"
	nowhere    = ""
	// theName is no claim's name, since a claim of that name could be needed.
	theName = "\x00name"
)

// has reports whether each of needed was read when the person signed in. A refresh
// brings what the scopes of then give (RFC 6749 §6), so the absence of any other says
// nothing of the person.
func (s stated) has(needed []string) bool {
	for _, name := range needed {
		if _, read := s[name]; !read {
			return false
		}
	}
	return true
}

// inToken is where the ID token m stated what c has of needed, and the name.
func inToken(m map[string]jsontext.Value, needed []string, c *wiring.OIDCClaims) stated {
	from := stated{}
	for _, name := range needed {
		from[name] = nowhere
		if _, is := nonNull(m, name); is {
			from[name] = inIDToken
		}
	}
	if c.Name() != "" {
		from[theName] = inIDToken
	}
	return from
}

// lasting asks cfg for a lasting key, unless the app asks nothing or the provider
// has refused this browser's sign-in for it. Google has a parameter for it in place
// of the scope, and gives one at the first consent alone:
// https://developers.google.com/identity/protocols/oauth2/web-server#offline
func (p *Provider) lasting(cfg *oauth2.Config, hint string) []oauth2.AuthCodeOption {
	switch {
	case p.cfg.LastingKeys == nil:
	case p.cfg.IssuerURL == googleIssuer && hint == p.hint(hintConsent):
		return []oauth2.AuthCodeOption{oauth2.AccessTypeOffline, oauth2.ApprovalForce}
	case p.cfg.IssuerURL == googleIssuer:
		return []oauth2.AuthCodeOption{oauth2.AccessTypeOffline}
	case p.offline && hint != p.hint(hintPlain) && !slices.Contains(cfg.Scopes, scopeOffline):
		cfg.Scopes = append(cfg.Scopes, scopeOffline)
	}
	return nil
}

// What a browser's next sign-in does otherwise, for hintFor: it goes without the
// scope offline_access, which the provider refused, or asks for consent again.
const (
	hintPlain   = "plain"
	hintConsent = "consent"
	hintFor     = 7 * 24 * time.Hour
)

// hintCookie remembers it in the browser it happened in. Whoever writes the cookie
// themselves is asked about by the key of an earlier sign-in, or signs in once a week.
func hintCookie(session *access.CookieConfig) access.CookieConfig {
	return session.Derive("oidc_hint", http.SameSiteLaxMode)
}

// hint is what as the cookie says it, for this provider and client alone.
func (p *Provider) hint(what string) string { return what + "-" + hex.EncodeToString(p.binding[:8]) }

// wantKey is wiring.OIDCOps.WantKey.
func (p *Provider) wantKey(w http.ResponseWriter, session access.CookieConfig) {
	hint := hintCookie(&session)
	hint.SetCookie(w, p.hint(hintConsent), int(hintFor/time.Second))
}

// refusedScope reports whether code refuses a sign-in that the scope offline_access
// may have caused. A provider can list the scope and not give it to this client, or
// to this person.
func (p *Provider) refusedScope(code string) bool {
	if p.cfg.LastingKeys == nil || !p.offline || code != codeInvalidScope && code != codeNotAllowed || slices.Contains(p.cfg.Scopes, scopeOffline) {
		return false
	}
	p.scopeWarn.Log(context.Background(), p.log(), slog.LevelWarn, "scope", "access.oidc.scope_refused", "issuer", p.cfg.IssuerURL, "detail", "the provider refused offline_access, so that browser's next sign-in goes without it and nobody is asked about later; allow the scope for this app at the provider, or switch the question off")
	return true
}

// keyPurpose binds a sealed key to the issuer and the client it was given to.
func (p *Provider) keyPurpose() sealed.Purpose {
	return "access/oidc-lasting-key\x00" + sealed.Purpose(appendString(appendString(nil, p.cfg.IssuerURL), p.cfg.ClientID))
}

// firstKey is the key of a sign-in that tok answers, none where the provider gave
// none. What scopes the answer states says nothing of it: Entra ID gives a key and
// leaves offline_access out of the list.
func (p *Provider) firstKey(tok *oauth2.Token, k *lastingKey) wiring.OIDCKey {
	if p.cfg.LastingKeys == nil || tok.RefreshToken == "" {
		return wiring.OIDCKey{}
	}
	k.Token = tok.RefreshToken
	return p.sealKey(k, statedLeft(tok))
}

// statedLeft is for how many seconds tok says its refresh token works on, zero for
// nothing.
func statedLeft(tok *oauth2.Token) int64 {
	left, _ := tok.Extra("refresh_token_expires_in").(float64)
	return int64(min(max(left, 0), maxLeft))
}

// sealKey is k for the store. Its end is left seconds from now where the provider
// states them, else the one k has, else what its token states.
func (p *Provider) sealKey(k *lastingKey, left int64) wiring.OIDCKey {
	from, until := timesOf(k.Token)
	switch {
	case left > 0:
		k.Until = p.cfg.Now().Unix() + left
	case k.Until == 0 && !until.IsZero():
		k.Until = until.Unix()
	}
	plain, err := json.Marshal(k)
	if err != nil {
		return wiring.OIDCKey{}
	}
	value, err := p.cfg.LastingKeys.SealAtRest(p.keyPurpose(), plain)
	if err != nil {
		p.log().Warn("access.oidc.key_too_long", "issuer", p.cfg.IssuerURL, "detail", "nobody is asked about with a key that is too long to keep")
		return wiring.OIDCKey{}
	}
	out := wiring.OIDCKey{Sealed: value, From: from}
	if k.Until != 0 {
		out.Until = time.Unix(k.Until, 0)
	}
	return out
}

// timesOf is when a token that is a readable JWT is taken (RFC 7519 §4.1.4,
// §4.1.5). A refresh token is the provider's own affair, and most cannot be read.
// Rauthy destroys one that comes before its nbf, together with the person's stay.
func timesOf(token string) (from, until time.Time) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return from, until
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return from, until
	}
	m, err := jsonmember.Object(payload)
	if err != nil {
		return from, until
	}
	from, _ = jsonmember.NumericDate(m["nbf"])
	if at, ok := jsonmember.NumericDate(m["exp"]); ok && at.Unix() > 0 { // 0 is Keycloak's word for no end
		until = at
	}
	return from, until
}

// ask is wiring.OIDCOps.Ask: a refresh (RFC 6749 §6), then the checks of OpenID
// Connect Core 1.0 §12.2 on an ID token, where the answer has one, and what
// UserInfo states now.
func (p *Provider) ask(ctx context.Context, value string, needed []string, keep func(wiring.OIDCKey) error) wiring.OIDCAnswer {
	plain, current, err := p.cfg.LastingKeys.OpenAtRest(p.keyPurpose(), value)
	var k lastingKey
	if err != nil || json.Unmarshal(plain, &k) != nil || !k.From.has(needed) {
		return wiring.OIDCAnswer{Outcome: wiring.OIDCUnusable}
	}
	if !current { // before the app lets its own key before go
		again := p.sealKey(&k, 0)
		if again.Leaves = true; again.Sealed == "" || keep(again) != nil {
			return wiring.OIDCAnswer{Outcome: wiring.OIDCNoAnswer}
		}
	}
	out, tok := p.refresh(ctx, &k)
	if tok == nil {
		return out
	}
	out.Outcome = wiring.OIDCNoAnswer // until all of it has been read
	left, another := statedLeft(tok), tok.RefreshToken != "" && tok.RefreshToken != k.Token
	if another {
		k.Token, k.Until = tok.RefreshToken, 0
	}
	if another || left > 0 {
		if fresh := p.sealKey(&k, left); fresh.Sealed == "" || keep(fresh) != nil {
			return out
		}
	}
	if claims, outcome := p.claimsNow(ctx, tok, &k, needed); outcome != wiring.OIDCNoAnswer {
		out.Claims, out.Outcome = claims, outcome
	}
	return out
}

// claimsNow reads who the person is now. UserInfo wins, since some providers
// repeat old groups in the ID token; a claim it does not state is the ID token's,
// since others state groups there alone.
func (p *Provider) claimsNow(ctx context.Context, tok *oauth2.Token, k *lastingKey, needed []string) (wiring.OIDCClaims, wiring.OIDCOutcome) {
	c, m, ok := p.tokenNow(ctx, tok, k)
	if !ok {
		return c, wiring.OIDCNoAnswer
	}
	var u map[string]jsontext.Value
	if p.userInfo != "" {
		said, members, status, err := p.askUserInfo(ctx, tok, k.Subject)
		switch {
		case err == nil:
			u = members
			c = fromUserInfo(c, &said, u, needed)
		case !errors.Is(err, errUserInfo), status >= http.StatusInternalServerError, status == http.StatusTooManyRequests:
			return c, wiring.OIDCNoAnswer // the ID token may repeat what was true at the sign-in
		}
	}
	outcome := k.judge(&c, m, u, needed)
	return c, outcome
}

// tokenNow is what the ID token of tok states, and its members, nil without one,
// or false for one that is not of k's person.
func (p *Provider) tokenNow(ctx context.Context, tok *oauth2.Token, k *lastingKey) (c wiring.OIDCClaims, m map[string]jsontext.Value, ok bool) {
	id := access.OIDCIdentity{Issuer: p.cfg.IssuerURL, Subject: k.Subject}
	if raw, _ := tok.Extra("id_token").(string); raw != "" {
		payload, err := p.verifiedPayload(ctx, tok)
		if err != nil {
			return c, nil, false
		}
		c, m, err = checkIDToken(payload, &claimRules{now: p.cfg.Now(), issuer: p.cfg.IssuerURL, clientID: p.cfg.ClientID, nonce: k.Nonce, refreshed: true, flow: wiring.OIDCFlow{Intent: wiring.OIDCSignIn}})
		if err != nil || c.Identity != id {
			return c, nil, false
		}
	}
	c.Identity = id
	if c.Strings == nil {
		c.Strings = map[string][]string{}
	}
	return c, m, true
}

// judge is what c says of k's person, read from the ID token m and UserInfo u, nil
// for one that did not answer. A claim that neither states is an empty one only
// when the place that stated it at the sign-in has answered.
func (k *lastingKey) judge(c *wiring.OIDCClaims, m, u map[string]jsontext.Value, needed []string) wiring.OIDCOutcome {
	if m == nil && u == nil {
		return wiring.OIDCNoAnswer
	}
	silent := func(name string) bool {
		return k.From[name] == inIDToken && m == nil || k.From[name] == atUserInfo && u == nil
	}
	for _, name := range needed {
		if _, has := c.Strings[name]; !has && (silent(name) || elsewhere(m, name)) {
			return wiring.OIDCNoAnswer
		}
	}
	switch {
	case k.From[theName] == "", c.Name() != "":
		return wiring.OIDCGood
	case silent(theName):
		return wiring.OIDCNoAnswer
	default:
		return wiring.OIDCGone
	}
}

// fromUserInfo is c with what UserInfo, said with its members u, states of the
// name and of needed.
func fromUserInfo(c wiring.OIDCClaims, said *wiring.OIDCClaims, u map[string]jsontext.Value, needed []string) wiring.OIDCClaims {
	if _, is := nonNull(u, "email"); is {
		c.Email, c.EmailVerified = said.Email, said.EmailVerified
	}
	if _, is := nonNull(u, "preferred_username"); is {
		c.PreferredUsername = said.PreferredUsername
	}
	for _, name := range needed {
		if _, is := nonNull(u, name); is && !slices.Contains(tokenOnly, name) {
			c.Strings[name] = said.Strings[name]
		}
	}
	return c
}

// elsewhere reports that m names another place for claim, as Entra ID does for
// somebody in more than 200 groups (OpenID Connect Core 1.0 §5.6.2), or says only
// that they are in some
// (https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference).
func elsewhere(m map[string]jsontext.Value, claim string) bool {
	names, err := jsonmember.Object(m["_claim_names"])
	_, there := names[claim]
	_, some := m["hasgroups"]
	return err == nil && there || some && claim == "groups"
}

// denials are the codes and descriptions that refuse the person: access_denied,
// which Pocket ID and Ory Hydra send for somebody who may not use the app any more,
// and Zitadel's word for somebody switched off, with a 400 invalid_request
// (https://github.com/zitadel/zitadel/blob/v4.23.2/internal/api/oidc/error.go#L43).
const (
	codeDenied       = "access_denied"
	zitadelOff       = "Errors.User.NotActive"
	zitadelKeyIsOver = "Errors.OIDCSession.RefreshTokenInvalid"
)

// refusals are the codes that refuse the key or the person, nobody can tell which:
// RFC 6749 §5.2's invalid_grant, and the three by which a provider asks for the
// person themselves (OpenID Connect Core 1.0 §3.1.2.6), as Entra ID does.
var refusals = []string{codeInvalidGrant, "interaction_required", "login_required", "consent_required"}

// notSetUp are RFC 6749 §5.2's codes for an app that may not ask at all. A wrong
// client secret is none of them: once it is right the same key works.
var notSetUp = []string{codeUnauthorizedClient, "unsupported_grant_type", codeInvalidScope}

// refresh sends k once, with the way to name the client that worked at the
// sign-in. x/oauth2's own refresh tries two ways, and the first may have used the
// key up. It answers a token, or what the answer says without one.
func (p *Provider) refresh(ctx context.Context, k *lastingKey) (out wiring.OIDCAnswer, tok *oauth2.Token) {
	var sent atomic.Bool // a transport may still write it after it has answered
	defer func() { out.Sent = sent.Load() }()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {k.Token}}
	id, secret := p.cfg.ClientID, p.cfg.ClientSecret.Reveal()
	if k.InBody {
		form.Set("client_id", id)
		if secret != "" {
			form.Set("client_secret", secret)
		}
	}
	trace := &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, p.endpoint.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return out, nil
	}
	req.GetBody = nil // never sent a second time by the transport itself
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !k.InBody {
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret)) // RFC 6749 §2.3.1
	}
	resp, err := discovery.NoRedirect(p.cfg.HTTPClient).Do(req)
	if err != nil {
		return out, nil
	}
	defer resp.Body.Close()
	out.Status = resp.StatusCode
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return out, nil
	}
	m, err := jsonmember.Object(body)
	if err != nil {
		return out, nil
	}
	if resp.StatusCode == http.StatusOK {
		return out, tokenOf(m)
	}
	out.Outcome, out.Code = refusalOf(resp.StatusCode, m)
	return out, nil
}

// tokenOf is the token answer m (RFC 6749 §5.1), nil without an access token.
func tokenOf(m map[string]jsontext.Value) *oauth2.Token {
	member := func(name string) string { s, _ := jsonmember.String(m[name]); return s }
	tok := &oauth2.Token{AccessToken: member("access_token"), TokenType: member("token_type"), RefreshToken: member("refresh_token")}
	if tok.AccessToken == "" {
		return nil
	}
	extra := map[string]any{"id_token": member("id_token")}
	var left float64
	if json.Unmarshal(m["refresh_token_expires_in"], &left) == nil {
		extra["refresh_token_expires_in"] = left
	}
	return tok.WithExtra(extra)
}

// refusalOf is what the error answer m says. A failure of the server itself says
// nothing, whatever its code: Dex answers 500 for a source that is down.
func refusalOf(status int, m map[string]jsontext.Value) (outcome wiring.OIDCOutcome, code string) {
	code, _ = jsonmember.String(m["error"])
	described, _ := jsonmember.String(m["error_description"])
	bad := status == http.StatusBadRequest && code == codeInvalidRequest
	switch {
	case status < 400 || status >= 500 || status == http.StatusTooManyRequests:
	case code == codeDenied, bad && described == zitadelOff:
		outcome = wiring.OIDCDenied
	case slices.Contains(refusals, code), bad && described == zitadelKeyIsOver:
		outcome = wiring.OIDCRefused
	case slices.Contains(notSetUp, code):
		outcome = wiring.OIDCNotSetUp
	}
	if code != "" && code != codeDenied && !slices.Contains(tokenErrorCodes, code) && !slices.Contains(refusals, code) {
		code = codeOther
	}
	return outcome, code
}
