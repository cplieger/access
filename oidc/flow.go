package oidc

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/oidcfail"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc/internal/bodycap"
	"github.com/cplieger/access/oidc/internal/discovery"
	"github.com/cplieger/access/oidc/internal/jws"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"golang.org/x/oauth2"
)

// sessionBound reports whether i starts from a session.
func sessionBound(i wiring.OIDCIntent) bool { return i == wiring.OIDCLink || i == wiring.OIDCStepUp }

// maxInviteHashBytes is the longest invite hash a flow accepts: the hex
// SHA-256 account stores a one-time token under.
const maxInviteHashBytes = 64

// maxSessionDigestBytes is the most a session-bound flow carries of its
// session for account: a SHA-256 digest.
const maxSessionDigestBytes = 32

// maxAttemptBytes is the most a confirm flow carries of its pending attempt
// for account, which names one in 22 characters.
const maxAttemptBytes = 32

// checkBegin refuses, with access.ErrOIDCFlowInvalid, an unknown intent, and
// IDs, a hash or a subject that do not fit it: a session ID of at most
// maxSessionIDBytes, 1 to maxSessionDigestBytes of SessionDigest and a
// positive user ID for exactly the session-bound intents, an invite hash of
// at most maxInviteHashBytes for exactly the invite intent, and a subject
// validSubject accepts and 1 to maxAttemptBytes of attempt for exactly the
// confirm intent.
func checkBegin(req *wiring.OIDCBegin) error {
	switch req.Intent {
	case wiring.OIDCSignIn, wiring.OIDCLink, wiring.OIDCStepUp, wiring.OIDCInvite, wiring.OIDCConfirm, wiring.OIDCRecover:
	default:
		return fmt.Errorf("%w: unknown intent %q", access.ErrOIDCFlowInvalid, req.Intent)
	}
	bound := sessionBound(req.Intent)
	switch {
	case !bound && (req.SessionID != "" || req.UserID != 0 || len(req.SessionDigest) > 0):
		return fmt.Errorf("%w: intent %q carries no session or user", access.ErrOIDCFlowInvalid, req.Intent)
	case bound && (req.SessionID == "" || req.UserID <= 0 || len(req.SessionDigest) == 0):
		return fmt.Errorf("%w: intent %q needs a session ID, a session digest and a positive user ID", access.ErrOIDCFlowInvalid, req.Intent)
	case len(req.SessionID) > maxSessionIDBytes:
		return fmt.Errorf("%w: a session ID over %d bytes", access.ErrOIDCFlowInvalid, maxSessionIDBytes)
	case len(req.SessionDigest) > maxSessionDigestBytes:
		return fmt.Errorf("%w: a session digest over %d bytes", access.ErrOIDCFlowInvalid, maxSessionDigestBytes)
	case (req.Intent == wiring.OIDCInvite) != (len(req.InviteHash) > 0):
		return fmt.Errorf("%w: an invite hash belongs to the invite intent alone, which needs one", access.ErrOIDCFlowInvalid)
	case len(req.InviteHash) > maxInviteHashBytes:
		return fmt.Errorf("%w: an invite hash over %d bytes", access.ErrOIDCFlowInvalid, maxInviteHashBytes)
	}
	return checkSubject(req)
}

// checkSubject is checkBegin's check of the confirm intent's subject and
// attempt.
func checkSubject(req *wiring.OIDCBegin) error {
	confirm := req.Intent == wiring.OIDCConfirm
	switch {
	case confirm != (req.Subject != "") || confirm != (req.Attempt != ""):
		return fmt.Errorf("%w: a subject and an attempt belong to the confirm intent alone, which needs both", access.ErrOIDCFlowInvalid)
	case req.Subject != "" && !validSubject(req.Subject):
		return fmt.Errorf("%w: a subject that is not 1 to %d printable ASCII characters", access.ErrOIDCFlowInvalid, maxSubjectBytes)
	case len(req.Attempt) > maxAttemptBytes:
		return fmt.Errorf("%w: an attempt over %d bytes", access.ErrOIDCFlowInvalid, maxAttemptBytes)
	}
	return nil
}

// maxSessionIDBytes bounds a flow's session ID, so NewProvider can size
// the largest flow: twice the 32 hex characters account mints.
const maxSessionIDBytes = 64

// maxFlowCookieName is the longest flow cookie name: __Host- and the
// longest session cookie Name access.CookieConfig.Validate accepts, derived
// with flowCookieSuffix.
const maxFlowCookieName = len("__Host-") + access.MaxCookieNameBytes + len("_") + len(flowCookieSuffix)

const (
	flowPurpose      = "access/oidc-flow"
	flowLifetime     = 10 * time.Minute
	flowCookieSuffix = "oidc"
	// maxCookieBytes bounds a cookie's name plus value: a user agent drops
	// a longer one (RFC 6265bis section 5.6).
	maxCookieBytes = 4096
)

// forcedMaxAge is the max_age of a flow that needs a new sign-in, which
// prompt=login asks for. It makes auth_time required (OpenID Connect Core 1.0
// §2), and checkIDToken refuses one from before the second the flow began. It is
// not 0: Authelia 4.39.0 to 4.39.28 finds no sign-in new enough for 0 and asks
// for the password for ever
// (https://github.com/authelia/authelia/pull/13828). It is as long as the flow
// lives, since authentik compares it once more on the way back from its login,
// and whoever comes back in time must not start over.
var forcedMaxAge = strconv.Itoa(int(flowLifetime / time.Second))

// begin seals req into the flow cookie, session.Derive("oidc", Lax) under its
// secure name, and answers the authorization URL, with prompt=login and
// max_age=forcedMaxAge for every intent but sign-in. Before any Set-Cookie it refuses
// a Redirect over access.MaxOIDCRedirectBytes with access.ErrOIDCRedirectTooLong,
// first; with access.ErrOIDCFlowInvalid, a req checkBegin refuses, and a
// request whose Sec-Fetch-Site is present and not same-origin.
// NewProvider owns the flow cookie's size.
func (p *Provider) begin(w http.ResponseWriter, r *http.Request, session access.CookieConfig, req wiring.OIDCBegin) (authURL string, err error) {
	if len(req.Redirect) > access.MaxOIDCRedirectBytes {
		return "", access.ErrOIDCRedirectTooLong
	}
	if cerr := checkBegin(&req); cerr != nil {
		return "", cerr
	}
	if site, sent := r.Header["Sec-Fetch-Site"]; sent && !slices.Equal(site, []string{"same-origin"}) {
		return "", fmt.Errorf("%w: intent %q from a request that is not same-origin", access.ErrOIDCFlowInvalid, req.Intent)
	}
	now := p.cfg.Now()
	st := flowState{
		state:    rand.Text(),
		nonce:    rand.Text(),
		verifier: oauth2.GenerateVerifier(),
		flow: wiring.OIDCFlow{
			Intent:        req.Intent,
			SessionID:     req.SessionID,
			SessionDigest: slices.Clone(req.SessionDigest),
			UserID:        req.UserID,
			InviteHash:    slices.Clone(req.InviteHash),
			Subject:       req.Subject,
			Attempt:       req.Attempt,
			BeganAt:       now,
			Redirect:      access.ValidateRedirectURI(req.Redirect),
			TrustedDevice: req.TrustedDevice,
		},
		issuer:      p.cfg.IssuerURL,
		clientID:    p.cfg.ClientID,
		redirectURL: p.cfg.RedirectURL,
	}
	value, err := p.cfg.FlowSealer.Seal(flowPurpose, st.encode(), flowLifetime)
	if err != nil {
		return "", fmt.Errorf("%w: flow cookie: %w", ErrConfigInvalid, err)
	}
	cookie := session.Derive(flowCookieSuffix, http.SameSiteLaxMode)
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(st.verifier), oauth2.SetAuthURLParam("nonce", st.nonce)}
	if req.Intent != wiring.OIDCSignIn {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", forcedMaxAge), oauth2.SetAuthURLParam("prompt", "login"))
	}
	cfg := p.oauth2Config()
	cfg.Scopes = p.scopesFor(req.Claims)
	hint := hintCookie(&session)
	opts = append(opts, p.lasting(&cfg, hint.ReadCookie(r))...)
	authURL = cfg.AuthCodeURL(st.state, opts...)
	cookie.SetCookie(w, value, int(flowLifetime/time.Second))
	return authURL, nil
}

// scopesFor is the configured scopes and each supported one named like one of
// claims: a provider such as Authelia sends groups only to a client that asks
// for the scope groups.
func (p *Provider) scopesFor(claims []string) []string {
	scopes := slices.Clone(p.cfg.Scopes)
	for _, name := range claims {
		if slices.Contains(p.claimScopes, name) && !slices.Contains(scopes, name) && !strings.Contains(name, " ") {
			scopes = append(scopes, name)
		}
	}
	return scopes
}

// finish reads the flow cookie derived from session, under its secure name,
// checks cb.State, exchanges cb.Code, verifies the ID token and asks UserInfo
// for a claim of needed or a name the token lacks (complement), reading the
// request only for the cookie and its context. It clears the cookie on every
// outcome but a state that is not the cookie's: that callback belongs to an
// earlier flow, and the flow the browser began last must still finish
// (RFC 6749 section 10.12). An error after the cookie opened comes with the
// opened flow, so the caller can return the browser to the page the flow
// began on; before that, the flow is zero.
func (p *Provider) finish(w http.ResponseWriter, r *http.Request, session access.CookieConfig, cb access.OIDCCallback, needed []string) (wiring.OIDCFlow, wiring.OIDCClaims, error) {
	cookie := session.Derive(flowCookieSuffix, http.SameSiteLaxMode)
	st, err := p.openFlow(cookie.ReadCookie(r))
	if err != nil {
		cookie.ClearCookie(w)
		return wiring.OIDCFlow{}, wiring.OIDCClaims{}, err
	}
	if subtle.ConstantTimeCompare([]byte(st.state), []byte(cb.State)) != 1 {
		return st.flow, wiring.OIDCClaims{}, fmt.Errorf("%w: state mismatch", access.ErrOIDCFlowInvalid)
	}
	cookie.ClearCookie(w)
	claims, err := p.complete(r.Context(), &st, cb, needed)
	if err != nil {
		if p.refusedScope(cb.Error) || errors.Is(err, errScope) && p.refusedScope(codeInvalidScope) {
			hint := hintCookie(&session)
			hint.SetCookie(w, p.hint(hintPlain), int(hintFor/time.Second))
		}
		return st.flow, wiring.OIDCClaims{}, err
	}
	switch hint := hintCookie(&session); {
	case claims.Key.Sealed == "":
	case p.offline && p.hint(hintPlain) == hint.ReadCookie(r):
		// Asked for without the scope, it ends with the person's stay at the
		// provider: after 30 minutes at Keycloak, which would look like a no.
		claims.Key = wiring.OIDCKey{}
	case p.hint(hintConsent) == hint.ReadCookie(r):
		hint.ClearCookie(w)
	}
	return st.flow, claims, nil
}

// openFlow opens the flow cookie and requires it sealed for this provider's
// issuer, client ID and redirect URL, so a provider edited mid-flight fails
// closed. A cookie that is absent, not one cookie, or unopenable or
// unreadable is access.ErrOIDCStateLost; a provider edited since begin is
// access.ErrOIDCFlowInvalid.
func (p *Provider) openFlow(value string) (flowState, error) {
	if value == "" {
		return flowState{}, fmt.Errorf("%w: no single flow cookie", access.ErrOIDCStateLost)
	}
	payload, _, err := p.cfg.FlowSealer.Open(flowPurpose, value)
	if err != nil {
		return flowState{}, fmt.Errorf("%w: %w", access.ErrOIDCStateLost, err)
	}
	st, ok := decodeFlowState(payload)
	if !ok {
		return flowState{}, fmt.Errorf("%w: malformed flow cookie", access.ErrOIDCStateLost)
	}
	if !p.cfg.Now().Before(st.flow.BeganAt.Add(flowLifetime)) {
		return flowState{}, fmt.Errorf("%w: %w", access.ErrOIDCStateLost, sealed.ErrExpired)
	}
	if st.issuer != p.cfg.IssuerURL || st.clientID != p.cfg.ClientID || st.redirectURL != p.cfg.RedirectURL {
		return flowState{}, fmt.Errorf("%w: the provider changed since Begin", access.ErrOIDCFlowInvalid)
	}
	return st, nil
}

// complete runs finish past the cookie and its state: a code beside an
// error (RFC 6749 §4.1.2 and §4.1.2.1 send one or the other), the provider's
// error, the code exchange, the token checks and, for every intent but
// sign-in, the auth_time freshness (OpenID Connect Core 1.0 §2: max_age
// makes auth_time required), then what UserInfo adds (complement).
func (p *Provider) complete(ctx context.Context, st *flowState, cb access.OIDCCallback, needed []string) (wiring.OIDCClaims, error) {
	if cb.Malformed {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: a parameter repeated or malformed", access.ErrOIDCFlowInvalid)
	}
	if cb.Error != "" && cb.Code != "" {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: a code beside an error", access.ErrOIDCFlowInvalid)
	}
	if cb.Error != "" {
		return wiring.OIDCClaims{}, providerError(cb.Error)
	}
	if cb.Code == "" {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: no code", access.ErrOIDCExchange)
	}
	tok, inBody, err := p.exchange(ctx, st, cb.Code, p.cfg.ClientSecret)
	if err != nil {
		return wiring.OIDCClaims{}, err
	}
	payload, err := p.verifiedPayload(ctx, tok)
	if err != nil {
		return wiring.OIDCClaims{}, err
	}
	claims, m, err := checkIDToken(payload, &claimRules{now: p.cfg.Now(), issuer: p.cfg.IssuerURL, clientID: p.cfg.ClientID, nonce: st.nonce, flow: st.flow})
	if err != nil {
		return wiring.OIDCClaims{}, err
	}
	from, err := p.complement(ctx, tok, m, needed, &claims)
	if err != nil {
		return wiring.OIDCClaims{}, err
	}
	claims.Key = p.firstKey(tok, &lastingKey{Subject: claims.Identity.Subject, Nonce: st.nonce, From: from, InBody: inBody})
	return claims, nil
}

// errScope is a refusal of a sign-in for its scopes at the token endpoint.
var errScope = errors.New("oidc: the scopes are refused")

// codeSpent are the error codes of a provider that took the client's name and
// looked at the code, so that naming the client another way changes nothing.
var codeSpent = []string{codeInvalidGrant, codeDenied, codeInvalidScope, codeNotAllowed}

// exchange redeems code, naming the client in the header and, where the provider
// answers an error that may be about that, in the body, as inBody says. x/oauth2
// tries the second way after any error, which spends the code twice and hides what
// the first answer said.
func (p *Provider) exchange(ctx context.Context, st *flowState, code string, secret masked.Secret) (tok *oauth2.Token, inBody bool, err error) {
	oc := p.oauth2Config()
	oc.ClientSecret = secret.Reveal()
	// A 307 or 308 would resend the code, verifier and secret
	// (RFC 9700 §4.12), so the exchange follows no redirect, as discovery does.
	client := discovery.NoRedirect(p.cfg.HTTPClient)
	watch := &capWatch{next: client.Transport}
	client.Transport = watch
	ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
	for _, oc.Endpoint.AuthStyle = range []oauth2.AuthStyle{oauth2.AuthStyleInHeader, oauth2.AuthStyleInParams} {
		tok, err = oc.Exchange(ctx, code, oauth2.VerifierOption(st.verifier))
		re, answered := errors.AsType[*oauth2.RetrieveError](err)
		switch {
		case err == nil:
			return tok, oc.Endpoint.AuthStyle == oauth2.AuthStyleInParams, nil
		case watch.exceeded.Load():
			return nil, false, fmt.Errorf("%w: %w", exchangeError(err), bodycap.ErrTooLarge)
		case answered && (re.ErrorCode == codeInvalidScope || re.ErrorCode == codeNotAllowed):
			return nil, false, fmt.Errorf("%w: %w", exchangeError(err), errScope)
		case !answered, slices.Contains(codeSpent, re.ErrorCode), re.Response != nil && re.Response.StatusCode >= http.StatusInternalServerError:
			return nil, false, exchangeError(err)
		}
	}
	return nil, false, exchangeError(err)
}

// verifiedPayload is the payload of tok's ID token once its signature holds
// under the provider's keys.
func (p *Provider) verifiedPayload(ctx context.Context, tok *oauth2.Token) ([]byte, error) {
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, fmt.Errorf("%w: no id_token in the token response", &access.OIDCExchangeError{})
	}
	idt, err := jws.Parse(rawIDToken, p.algs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", access.ErrOIDCTokenInvalid, err)
	}
	payload, err := p.keys.Verify(ctx, idt)
	// A key set the token needed and could not refetch: the callback answers
	// the provider as down, never the token as forged. The rebuilt error
	// keeps err, the fetch's own, as its cause.
	if de, ok := errors.AsType[*access.OIDCDiscoveryError](err); ok {
		return nil, oidcfail.Discovery(de.Status, err)
	}
	switch {
	case errors.Is(err, discovery.ErrKeysStale):
		return nil, fmt.Errorf("%w: %w", access.ErrOIDCKeysStale, err)
	case errors.Is(err, discovery.ErrKeys):
		return nil, fmt.Errorf("%w: %w", access.ErrOIDCProviderInvalid, err)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", access.ErrOIDCTokenInvalid, err)
	}
	return payload, nil
}

// tokenErrorCodes are RFC 6749 §5.2's error codes.
var tokenErrorCodes = []string{codeInvalidRequest, codeInvalidClient, codeInvalidGrant, codeUnauthorizedClient, "unsupported_grant_type", codeInvalidScope}

// exchangeError is err, x/oauth2's exchange error, as the status and code
// access.OIDCExchangeError keeps. err itself is dropped: a RetrieveError
// holds the answer's body and request, and a transport error the URL.
func exchangeError(err error) *access.OIDCExchangeError {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return &access.OIDCExchangeError{}
	}
	e := &access.OIDCExchangeError{}
	if re.Response != nil {
		e.Status = re.Response.StatusCode
	}
	switch {
	case slices.Contains(tokenErrorCodes, re.ErrorCode):
		e.Code = re.ErrorCode
	case re.ErrorCode != "":
		e.Code = codeOther
	}
	return e
}

// capWatch records a response body that ended at bodycap's cap, which
// x/oauth2 reports with %v, out of errors.Is's reach:
// https://github.com/golang/oauth2/blob/v0.38.0/internal/token.go#L266.
type capWatch struct {
	next     http.RoundTripper
	exceeded atomic.Bool
}

func (w *capWatch) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := w.next.RoundTrip(r)
	if err == nil {
		resp.Body = watchedBody{ReadCloser: resp.Body, w: w}
	}
	return resp, err
}

type watchedBody struct {
	io.ReadCloser
	w *capWatch
}

func (b watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, bodycap.ErrTooLarge) {
		b.w.exceeded.Store(true)
	}
	return n, err
}

// flowState is the sealed payload of the flow cookie.
type flowState struct {
	state       string
	nonce       string
	verifier    string
	issuer      string
	clientID    string
	redirectURL string
	flow        wiring.OIDCFlow
}

const flowFrameVersion = 6

// checkFlowFits refuses a cfg whose largest flow would not seal, or whose
// sealed value would not fit a flow cookie under the longest cookie name.
// begin has no size check of its own, so a flowState field begin fills must
// be filled at its largest here too, or begin sets a cookie browsers drop.
func checkFlowFits(cfg *Config) error {
	now := cfg.Now()
	redirect := string(make([]byte, access.MaxOIDCRedirectBytes))
	flows := []wiring.OIDCFlow{
		{Intent: wiring.OIDCStepUp, SessionID: string(make([]byte, maxSessionIDBytes)), SessionDigest: make([]byte, maxSessionDigestBytes), UserID: math.MaxInt64, BeganAt: now, Redirect: redirect},
		{Intent: wiring.OIDCInvite, InviteHash: make([]byte, maxInviteHashBytes), BeganAt: now, Redirect: redirect},
		{Intent: wiring.OIDCConfirm, Subject: string(make([]byte, maxSubjectBytes)), Attempt: string(make([]byte, maxAttemptBytes)), BeganAt: now, Redirect: redirect},
	}
	for i := range flows {
		flow := &flows[i]
		largest := flowState{
			state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(), flow: *flow,
			issuer: cfg.IssuerURL, clientID: cfg.ClientID, redirectURL: cfg.RedirectURL,
		}
		value, err := cfg.FlowSealer.Seal(flowPurpose, largest.encode(), flowLifetime)
		if err != nil {
			return fmt.Errorf("%w: the largest %s flow cookie: %w", ErrConfigInvalid, flow.Intent, err)
		}
		if maxFlowCookieName+len(value) > maxCookieBytes {
			return fmt.Errorf("%w: the largest %s flow cookie's name and value pass %d bytes", ErrConfigInvalid, flow.Intent, maxCookieBytes)
		}
	}
	return nil
}

// encode writes the fixed binary frame: a version byte, then state, nonce,
// verifier, intent, session ID, user ID, began-at, redirect, issuer, client
// ID, redirect URL, invite hash, subject, session digest and attempt, and the
// trusted device, each string or byte field as a uvarint length and its raw
// bytes, the user ID and the trusted device (1 or 0) as a uvarint and began-at
// as 8 bytes of Unix milliseconds. Nothing is
// escaped, so the frame's size depends only on the lengths.
func (s *flowState) encode() []byte {
	b := []byte{flowFrameVersion}
	for _, v := range []string{s.state, s.nonce, s.verifier, string(s.flow.Intent), s.flow.SessionID} {
		b = appendString(b, v)
	}
	b = binary.AppendUvarint(b, uint64(s.flow.UserID)) //nolint:gosec // G115: check refuses a negative UserID before any flow is sealed
	b = binary.BigEndian.AppendUint64(b, uint64(s.flow.BeganAt.UnixMilli()))
	for _, v := range []string{s.flow.Redirect, s.issuer, s.clientID, s.redirectURL, string(s.flow.InviteHash), s.flow.Subject, string(s.flow.SessionDigest), s.flow.Attempt} {
		b = appendString(b, v)
	}
	if s.flow.TrustedDevice {
		return append(b, 1)
	}
	return append(b, 0)
}

func appendString(b []byte, s string) []byte {
	return append(binary.AppendUvarint(b, uint64(len(s))), s...)
}

// decodeFlowState reverses encode, refusing a frame with another version,
// a short or overlong field, trailing bytes, or a flow checkBegin would
// refuse.
func decodeFlowState(b []byte) (flowState, bool) {
	if len(b) == 0 || b[0] != flowFrameVersion {
		return flowState{}, false
	}
	r := frameReader{b: b[1:]}
	var s flowState
	s.state, s.nonce, s.verifier = r.str(), r.str(), r.str()
	s.flow.Intent, s.flow.SessionID = wiring.OIDCIntent(r.str()), r.str()
	userID, beganAt := r.uvarint(), r.fixed64()
	s.flow.Redirect, s.issuer, s.clientID, s.redirectURL = r.str(), r.str(), r.str(), r.str()
	if hash := r.str(); hash != "" {
		s.flow.InviteHash = []byte(hash)
	}
	s.flow.Subject = r.str()
	if digest := r.str(); digest != "" {
		s.flow.SessionDigest = []byte(digest)
	}
	s.flow.Attempt = r.str()
	trusted := r.uvarint()
	s.flow.TrustedDevice = trusted == 1
	if r.bad || len(r.b) != 0 || trusted > 1 || userID > math.MaxInt64 {
		return flowState{}, false
	}
	s.flow.UserID = int64(userID)
	s.flow.BeganAt = time.UnixMilli(int64(beganAt)) //nolint:gosec // G115: encode wrote a signed millisecond count
	if checkBegin(&wiring.OIDCBegin{Intent: s.flow.Intent, SessionID: s.flow.SessionID, SessionDigest: s.flow.SessionDigest, UserID: s.flow.UserID, InviteHash: s.flow.InviteHash, Subject: s.flow.Subject, Attempt: s.flow.Attempt}) != nil {
		return flowState{}, false
	}
	return s, true
}

// frameReader reads the frame's fields; the first short field sets bad, and
// every later read returns a zero value.
type frameReader struct {
	b   []byte
	bad bool
}

func (r *frameReader) uvarint() uint64 {
	if r.bad {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *frameReader) fixed64() uint64 {
	if r.bad || len(r.b) < 8 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}

func (r *frameReader) str() string {
	n := r.uvarint()
	if r.bad || n > uint64(len(r.b)) {
		r.bad = true
		return ""
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s
}
