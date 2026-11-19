package oidc

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc/internal/jws"
	"golang.org/x/oauth2"
)

// Intent is what a flow is for.
type Intent string

// The four intents. Every intent but sign-in makes the provider
// authenticate the user again.
const (
	IntentSignIn = Intent(wiring.OIDCSignIn)
	IntentLink   = Intent(wiring.OIDCLink)   // started from a session; links on return
	IntentStepUp = Intent(wiring.OIDCStepUp) // started from a session; re-proves on return
	IntentInvite = Intent(wiring.OIDCInvite) // started from an invite; creates the invited account on return
)

// sessionBound reports whether i starts from a session.
func sessionBound(i wiring.OIDCIntent) bool { return i == wiring.OIDCLink || i == wiring.OIDCStepUp }

// BeginRequest names what the flow is for. SessionID, at most 64 bytes, and
// a positive UserID are required for IntentLink and IntentStepUp and must be
// empty for the other intents.
type BeginRequest struct {
	Intent    Intent
	SessionID string
	// Redirect is the app's relative return path, at most
	// access.MaxOIDCRedirectBytes, passed through access.ValidateRedirectURI,
	// so an unsafe one becomes "/".
	Redirect string
	// InviteHash, opaque to oidc and at most MaxInviteHashBytes, is required
	// for IntentInvite and must be empty for the others. It is sealed in the
	// flow cookie and never sent to the provider.
	InviteHash []byte
	UserID     int64
}

// MaxInviteHashBytes is the longest BeginRequest.InviteHash Begin accepts:
// the hex SHA-256 account stores a one-time token under.
const MaxInviteHashBytes = 64

// checkBegin refuses, with access.ErrOIDCFlowInvalid, an unknown intent, and
// IDs or a hash that do not fit it, as BeginRequest states them.
func checkBegin(req *wiring.OIDCBegin) error {
	switch req.Intent {
	case wiring.OIDCSignIn, wiring.OIDCLink, wiring.OIDCStepUp, wiring.OIDCInvite:
	default:
		return fmt.Errorf("%w: unknown intent %q", access.ErrOIDCFlowInvalid, req.Intent)
	}
	bound := sessionBound(req.Intent)
	switch {
	case !bound && (req.SessionID != "" || req.UserID != 0):
		return fmt.Errorf("%w: intent %q carries no session or user", access.ErrOIDCFlowInvalid, req.Intent)
	case bound && (req.SessionID == "" || req.UserID <= 0):
		return fmt.Errorf("%w: intent %q needs a session ID and a positive user ID", access.ErrOIDCFlowInvalid, req.Intent)
	case len(req.SessionID) > maxSessionIDBytes:
		return fmt.Errorf("%w: a session ID over %d bytes", access.ErrOIDCFlowInvalid, maxSessionIDBytes)
	case (req.Intent == wiring.OIDCInvite) != (len(req.InviteHash) > 0):
		return fmt.Errorf("%w: an invite hash belongs to the invite intent alone, which needs one", access.ErrOIDCFlowInvalid)
	case len(req.InviteHash) > MaxInviteHashBytes:
		return fmt.Errorf("%w: an invite hash over %d bytes", access.ErrOIDCFlowInvalid, MaxInviteHashBytes)
	}
	return nil
}

// maxSessionIDBytes bounds BeginRequest.SessionID, so NewProvider can size
// the largest flow: twice the 32 hex characters account mints.
const maxSessionIDBytes = 64

// maxFlowCookieName is the longest flow cookie name: __Host- and the
// longest session cookie Name access.CookieConfig.Validate accepts, derived
// with flowCookieSuffix.
const maxFlowCookieName = len("__Host-") + access.MaxCookieNameBytes + len("_") + len(flowCookieSuffix)

const (
	flowPurpose      = "oidc-flow"
	flowLifetime     = 10 * time.Minute
	flowCookieSuffix = "oidc"
	// maxCookieBytes bounds a cookie's name plus value: a user agent drops
	// a longer one (RFC 6265bis section 5.6).
	maxCookieBytes = 4096
)

// Flow is what Finish recovers from the flow cookie.
type Flow struct {
	BeganAt    time.Time
	Intent     Intent
	SessionID  string
	Redirect   string
	InviteHash []byte
	UserID     int64
}

// Begin is the operation set's Begin over req.
func (p *Provider) Begin(w http.ResponseWriter, r *http.Request, session access.CookieConfig, req BeginRequest) (authURL string, err error) { //nolint:gocritic // hugeParam: the caller's request, read once
	return p.begin(w, r, session, wiring.OIDCBegin{Intent: wiring.OIDCIntent(req.Intent), SessionID: req.SessionID, Redirect: req.Redirect, InviteHash: req.InviteHash, UserID: req.UserID})
}

// Finish is the operation set's Finish, its flow and claims as a Flow and
// Claims.
func (p *Provider) Finish(w http.ResponseWriter, r *http.Request, session access.CookieConfig, cb access.OIDCCallback) (Flow, Claims, error) {
	f, c, err := p.finish(w, r, session, cb)
	return Flow{BeganAt: f.BeganAt, Intent: Intent(f.Intent), SessionID: f.SessionID, Redirect: f.Redirect, InviteHash: f.InviteHash, UserID: f.UserID}, Claims(c), err
}

// begin seals req into the flow cookie, session.Derive("oidc", Lax) under its
// secure name, and answers the authorization URL, with max_age=0 and
// prompt=login for every intent but sign-in. Before any Set-Cookie it refuses
// a Redirect over access.MaxOIDCRedirectBytes with access.ErrOIDCRedirectTooLong,
// first; with ErrConfigInvalid, a session config that fails Validate; with
// access.ErrOIDCFlowInvalid, a req checkBegin refuses, and any intent but
// sign-in whose Sec-Fetch-Site is present and not same-origin. NewProvider
// owns the flow cookie's size.
func (p *Provider) begin(w http.ResponseWriter, r *http.Request, session access.CookieConfig, req wiring.OIDCBegin) (authURL string, err error) { //nolint:gocritic // hugeParam: the operation set's request, read once
	if len(req.Redirect) > access.MaxOIDCRedirectBytes {
		return "", access.ErrOIDCRedirectTooLong
	}
	if verr := session.Validate(); verr != nil {
		return "", fmt.Errorf("%w: session cookie: %w", ErrConfigInvalid, verr)
	}
	if cerr := checkBegin(&req); cerr != nil {
		return "", cerr
	}
	if req.Intent != wiring.OIDCSignIn {
		if site, sent := r.Header["Sec-Fetch-Site"]; sent && !slices.Equal(site, []string{"same-origin"}) {
			return "", fmt.Errorf("%w: intent %q from a request that is not same-origin", access.ErrOIDCFlowInvalid, req.Intent)
		}
	}
	now := p.cfg.Now()
	st := flowState{
		state:    rand.Text(),
		nonce:    rand.Text(),
		verifier: oauth2.GenerateVerifier(),
		flow: wiring.OIDCFlow{
			Intent:     req.Intent,
			SessionID:  req.SessionID,
			UserID:     req.UserID,
			InviteHash: slices.Clone(req.InviteHash),
			BeganAt:    now,
			Redirect:   access.ValidateRedirectURI(req.Redirect),
		},
		issuer:      p.cfg.IssuerURL,
		clientID:    p.cfg.ClientID,
		redirectURL: p.cfg.RedirectURL,
	}
	sealed, err := p.cfg.FlowSealer.Seal(flowPurpose, st.encode(), now.Add(flowLifetime))
	if err != nil {
		return "", fmt.Errorf("%w: flow cookie: %w", ErrConfigInvalid, err)
	}
	cookie := session.Derive(flowCookieSuffix, http.SameSiteLaxMode)
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(st.verifier), oauth2.SetAuthURLParam("nonce", st.nonce)}
	if req.Intent != wiring.OIDCSignIn {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
	}
	cfg := p.oauth2Config()
	authURL = cfg.AuthCodeURL(st.state, opts...)
	cookie.SetCookie(w, true, sealed, int(flowLifetime/time.Second))
	return authURL, nil
}

// finish reads and clears the flow cookie derived from session, under its
// secure name, on every outcome past session.Validate, checks cb.State,
// exchanges cb.Code and verifies the ID token, reading the request only for
// the cookie and its context. A session config that fails Validate is
// ErrConfigInvalid with no Set-Cookie. An error after the cookie opened comes
// with the opened flow, so the caller can return the browser to the page the
// flow began on; before that, the flow is zero.
func (p *Provider) finish(w http.ResponseWriter, r *http.Request, session access.CookieConfig, cb access.OIDCCallback) (wiring.OIDCFlow, wiring.OIDCClaims, error) {
	if err := session.Validate(); err != nil {
		return wiring.OIDCFlow{}, wiring.OIDCClaims{}, fmt.Errorf("%w: session cookie: %w", ErrConfigInvalid, err)
	}
	cookie := session.Derive(flowCookieSuffix, http.SameSiteLaxMode)
	sealed := cookie.ReadCookie(r, true)
	cookie.ClearCookie(w, true)
	st, err := p.openFlow(sealed)
	if err != nil {
		return wiring.OIDCFlow{}, wiring.OIDCClaims{}, err
	}
	claims, err := p.complete(r.Context(), &st, cb)
	if err != nil {
		return st.flow, wiring.OIDCClaims{}, err
	}
	return st.flow, claims, nil
}

// openFlow opens the flow cookie and requires it sealed for this provider's
// issuer, client ID and redirect URL, so a provider edited mid-flight fails
// closed.
func (p *Provider) openFlow(sealed string) (flowState, error) {
	if sealed == "" {
		return flowState{}, fmt.Errorf("%w: no single flow cookie", access.ErrOIDCFlowInvalid)
	}
	payload, err := p.cfg.FlowSealer.Open(flowPurpose, sealed, p.cfg.Now())
	if err != nil {
		return flowState{}, fmt.Errorf("%w: %w", access.ErrOIDCFlowInvalid, err)
	}
	st, ok := decodeFlowState(payload)
	if !ok {
		return flowState{}, fmt.Errorf("%w: malformed flow cookie", access.ErrOIDCFlowInvalid)
	}
	if st.issuer != p.cfg.IssuerURL || st.clientID != p.cfg.ClientID || st.redirectURL != p.cfg.RedirectURL {
		return flowState{}, fmt.Errorf("%w: the provider changed since Begin", access.ErrOIDCFlowInvalid)
	}
	return st, nil
}

// complete runs Finish past the cookie: the state, then the provider's
// error, the code exchange, the token checks and, for every intent but
// sign-in, the auth_time freshness (OpenID Connect Core 1.0 §2: max_age
// makes auth_time required).
func (p *Provider) complete(ctx context.Context, st *flowState, cb access.OIDCCallback) (wiring.OIDCClaims, error) {
	if subtle.ConstantTimeCompare([]byte(st.state), []byte(cb.State)) != 1 {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: state mismatch", access.ErrOIDCFlowInvalid)
	}
	if cb.Error != "" {
		return wiring.OIDCClaims{}, providerError(cb.Error)
	}
	if cb.Code == "" {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: no code", access.ErrOIDCExchange)
	}
	oc := p.oauth2Config()
	oc.ClientSecret = p.cfg.ClientSecret.Reveal()
	tok, err := oc.Exchange(context.WithValue(ctx, oauth2.HTTPClient, p.cfg.HTTPClient), cb.Code, oauth2.VerifierOption(st.verifier))
	if err != nil {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: %w", access.ErrOIDCExchange, err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: no id_token in the token response", access.ErrOIDCTokenInvalid)
	}
	idt, err := jws.Parse(rawIDToken, p.algs)
	if err != nil {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: %w", access.ErrOIDCTokenInvalid, err)
	}
	payload, err := p.keys.Verify(ctx, idt)
	if err != nil {
		return wiring.OIDCClaims{}, fmt.Errorf("%w: %w", access.ErrOIDCTokenInvalid, err)
	}
	return checkIDToken(payload, &claimRules{now: p.cfg.Now(), issuer: p.cfg.IssuerURL, clientID: p.cfg.ClientID, nonce: st.nonce, flow: st.flow})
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

const flowFrameVersion = 2

// checkFlowFits refuses a cfg whose largest flow would not seal, or whose
// sealed value would not fit a flow cookie under the longest cookie name.
// Begin has no size check of its own, so a flowState field Begin fills must
// be filled at its largest here too, or Begin sets a cookie browsers drop.
func checkFlowFits(cfg *Config) error {
	now := cfg.Now()
	redirect := string(make([]byte, access.MaxOIDCRedirectBytes))
	for _, flow := range []wiring.OIDCFlow{
		{Intent: wiring.OIDCStepUp, SessionID: string(make([]byte, maxSessionIDBytes)), UserID: math.MaxInt64, BeganAt: now, Redirect: redirect},
		{Intent: wiring.OIDCInvite, InviteHash: make([]byte, MaxInviteHashBytes), BeganAt: now, Redirect: redirect},
	} {
		largest := flowState{
			state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(), flow: flow,
			issuer: cfg.IssuerURL, clientID: cfg.ClientID, redirectURL: cfg.RedirectURL,
		}
		sealed, err := cfg.FlowSealer.Seal(flowPurpose, largest.encode(), now.Add(flowLifetime))
		if err != nil {
			return fmt.Errorf("%w: the largest %s flow cookie: %w", ErrConfigInvalid, flow.Intent, err)
		}
		if maxFlowCookieName+len(sealed) > maxCookieBytes {
			return fmt.Errorf("%w: the largest %s flow cookie's name and value pass %d bytes", ErrConfigInvalid, flow.Intent, maxCookieBytes)
		}
	}
	return nil
}

// encode writes the fixed binary frame: a version byte, then state, nonce,
// verifier, intent, session ID, user ID, began-at, redirect, issuer, client
// ID, redirect URL and invite hash, each string or byte field as a uvarint
// length and its raw bytes, the user ID as a uvarint and began-at as 8 bytes
// of Unix milliseconds. Nothing is escaped, so the frame's size depends only
// on the lengths.
func (s *flowState) encode() []byte {
	b := []byte{flowFrameVersion}
	for _, v := range []string{s.state, s.nonce, s.verifier, string(s.flow.Intent), s.flow.SessionID} {
		b = appendString(b, v)
	}
	b = binary.AppendUvarint(b, uint64(s.flow.UserID)) //nolint:gosec // G115: check refuses a negative UserID before any flow is sealed
	b = binary.BigEndian.AppendUint64(b, uint64(s.flow.BeganAt.UnixMilli()))
	for _, v := range []string{s.flow.Redirect, s.issuer, s.clientID, s.redirectURL, string(s.flow.InviteHash)} {
		b = appendString(b, v)
	}
	return b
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
	if r.bad || len(r.b) != 0 || userID > math.MaxInt64 {
		return flowState{}, false
	}
	s.flow.UserID = int64(userID)
	s.flow.BeganAt = time.UnixMilli(int64(beganAt)) //nolint:gosec // G115: encode wrote a signed millisecond count
	if checkBegin(&wiring.OIDCBegin{Intent: s.flow.Intent, SessionID: s.flow.SessionID, UserID: s.flow.UserID, InviteHash: s.flow.InviteHash}) != nil {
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
