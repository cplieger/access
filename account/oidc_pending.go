package account

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/go/sealed/v2"
)

// pendingLinkLabel derives the pending cookie's sealer from Config.Sealer,
// and is the purpose of every value on it: a rotation replaces the derived
// key, so it ends every pending link.
const pendingLinkLabel sealed.Label = "access/pending-link"

// The pending cookie's lifetime, and the bound on its name plus value, past
// which a user agent drops it (RFC 6265bis §5.6).
const (
	pendingLinkLifetime = 10 * time.Minute
	maxCookieBytes      = 4096
)

// pendingLink is a single sign-on identity no account is linked to yet, as
// the pending cookie seals it.
type pendingLink struct {
	// Claims are the verified values, at the callback, of the claims the
	// Rules then named (OIDCAdmission.Claim, OIDCMultiFactor.Claim,
	// Provisioning.RoleClaim); a nil value records a claim absent or of
	// another shape. They never reach a log line, an error or an event.
	Claims map[string][]string `json:"claims,omitempty"`
	// Narrowed is set when Claims keep only the values the callback's Rules
	// list, the whole claims not fitting the cookie: those Rules' prints.
	// A narrowed claim decides only a rule of the same print.
	Narrowed *narrowing `json:"narrowed,omitempty"`
	// AuthTime is proofTime of the callback's verified auth_time
	// in Unix seconds, nil when the provider stated none: the sign-in time
	// of a session made from the link. The epoch is a stated 0.
	AuthTime     *int64 `json:"auth_time,omitempty"`
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	UsernameHint string `json:"hint,omitempty"`  // preferred_username as sent, display only
	Email        string `json:"email,omitempty"` // only when email_verified
	// Suggested is the default name for CreatePendingOIDC, set only when it
	// may create one; it may be taken too.
	Suggested string `json:"suggested,omitempty"`
	// Attempt names the provider sign-in that left the link (newAttempt); a
	// confirm's callback keeps it, as the same attempt renewed.
	Attempt PendingAttempt `json:"attempt"`
	// Binding is the provider binding (wiring.OIDCOps.Binding) of the
	// callback that set the cookie.
	Binding []byte `json:"binding"`
	// Session is pendingSession of the session cookie the callback's
	// request presented: the browser session the link belongs to.
	Session []byte `json:"session,omitempty"`
	// Expires is when the cookie lapses, in Unix seconds, for a write that
	// waited past it.
	Expires int64 `json:"exp"`
	// Offer is set when provisioning admitted the identity at the callback
	// but its name was taken.
	Offer bool `json:"offer,omitempty"`
	// Forced is set when the callback's flow made the provider sign the
	// person in again (prompt=login, max_age=0): a confirm or a recovery.
	Forced bool `json:"forced,omitempty"`
}

// PendingAttempt names one pending identity: PendingLinkView.Attempt, which
// each write on the pending identity takes back, so a page acts only on the
// identity it showed.
type PendingAttempt string

// newAttempt is a fresh PendingAttempt: 128 random bits, base64url with no
// padding.
func newAttempt() PendingAttempt {
	b := make([]byte, 16)
	rand.Read(b) // never returns an error (Go 1.24+); it crashes instead
	return PendingAttempt(base64.RawURLEncoding.EncodeToString(b))
}

func (p *pendingLink) identity() access.OIDCIdentity {
	return access.OIDCIdentity{Issuer: p.Issuer, Subject: p.Subject}
}

// authTime is p.AuthTime as a time, zero when the provider stated none.
func (p *pendingLink) authTime() time.Time {
	if p.AuthTime == nil {
		return time.Time{}
	}
	return time.Unix(*p.AuthTime, 0)
}

// canCreate reports whether CreatePendingOIDC may create an account for p
// under r.
func (p *pendingLink) canCreate(r *Rules) bool {
	return p.Offer && r.Provisioning.Enabled
}

// fresh reports whether p's proof links now under recentAuth: a forced
// provider sign-in whose sign-in time lies in [now - recentAuth, now]
// (OpenID Connect Core 1.0 §2), so a clock stepped back behind the confirm
// refuses it. The zero time of a provider that stated none is before every
// window.
func (p *pendingLink) fresh(now time.Time, recentAuth time.Duration) bool {
	at := p.authTime()
	return p.Forced && !at.Before(now.Add(-recentAuth)) && !at.After(now)
}

// pendingClaimNames are the claims r's OIDCAdmission, OIDCMultiFactor and
// Provisioning read, each once.
func pendingClaimNames(r *Rules) []string {
	var names []string
	for _, name := range []string{r.OIDCAdmission.Claim, r.OIDCMultiFactor.Claim, r.Provisioning.RoleClaim} {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// pendingClaimsOf are the verified values of the claims r names, a nil
// value for one claims does not hold as a string or an array of strings.
func pendingClaimsOf(claims wiring.OIDCClaims, r *Rules) map[string][]string { //nolint:gocritic // hugeParam: the claims are plain data, passed as the caller holds them
	names := pendingClaimNames(r)
	if len(names) == 0 {
		return nil
	}
	carried := make(map[string][]string, len(names))
	for _, name := range names {
		carried[name] = claims.Strings[name]
	}
	return carried
}

// narrowing is the prints of the decisions a pending link's claims were
// narrowed for.
type narrowing struct {
	Admit       []byte `json:"admit"`
	MultiFactor []byte `json:"mfa"`
	Role        []byte `json:"role"`
}

// admitFor is n's admission print, nil when n is nil: nothing narrowed.
func (n *narrowing) admitFor() []byte {
	if n == nil {
		return nil
	}
	return n.Admit
}

// multiFactorFor is n's multi-factor print, nil when n is nil.
func (n *narrowing) multiFactorFor() []byte {
	if n == nil {
		return nil
	}
	return n.MultiFactor
}

// roleFor is n's role-mapping print, nil when n is nil: nothing narrowed.
func (n *narrowing) roleFor() []byte {
	if n == nil {
		return nil
	}
	return n.Role
}

// valuesPrint is a digest of a rule deciding on claim's values: its name
// and its values as a set.
func valuesPrint(claim string, values []string) []byte {
	set := slices.Clone(values)
	slices.Sort(set)
	set = slices.Compact(set)
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s;%d;", len(claim), claim, len(set))
	for _, v := range set {
		fmt.Fprintf(h, "%d:%s", len(v), v)
	}
	return h.Sum(nil)
}

// admitPrint is the print of a, the admission or the multi-factor rule.
func admitPrint(a *OIDCAdmission) []byte { return valuesPrint(a.Claim, a.AllowedValues) }

func rolePrint(p *Provisioning) []byte { return valuesPrint(p.RoleClaim, p.AdminValues) }

// narrow keeps in p.Claims only the values r lists for each claim, which
// decide r's admission, multi-factor evidence and role mapping as the whole
// claims do, and records r's prints in p.Narrowed.
func (p *pendingLink) narrow(r *Rules) {
	lists := func(a *OIDCAdmission, name, v string) bool {
		return name == a.Claim && slices.Contains(a.AllowedValues, v)
	}
	for name, values := range p.Claims {
		if values == nil {
			continue
		}
		p.Claims[name] = slices.DeleteFunc(slices.Clone(values), func(v string) bool {
			maps := name == r.Provisioning.RoleClaim && slices.Contains(r.Provisioning.AdminValues, v)
			return !lists(&r.OIDCAdmission, name, v) && !lists(&r.OIDCMultiFactor, name, v) && !maps
		})
	}
	p.Narrowed = &narrowing{Admit: admitPrint(&r.OIDCAdmission), MultiFactor: admitPrint(&r.OIDCMultiFactor), Role: rolePrint(&r.Provisioning)}
}

// claimFor is claim as p carries it, in the shape a rule on it reads; false
// when it cannot decide the rule printed current: not carried, or values
// narrowed for a rule of another print. An absent claim decides every rule.
func (p *pendingLink) claimFor(claim string, narrowedFor, current []byte) (wiring.OIDCClaims, bool) {
	values, carried := p.Claims[claim]
	if !carried || values != nil && narrowedFor != nil && !bytes.Equal(narrowedFor, current) {
		return wiring.OIDCClaims{}, false
	}
	claims := wiring.OIDCClaims{Identity: p.identity()}
	if values != nil {
		claims.Strings = map[string][]string{claim: values}
	}
	return claims, true
}

// admittedUnder reports whether r's OIDCAdmission admits p's carried
// claims, then for an admitted identity OIDCMultiFactor's decision
// (Rules.assured); ErrConfirmRequired when they cannot decide either.
func (p *pendingLink) admittedUnder(r *Rules) (bool, error) {
	if a := &r.OIDCAdmission; a.Claim != "" {
		claims, ok := p.claimFor(a.Claim, p.Narrowed.admitFor(), admitPrint(a))
		switch {
		case !ok:
			return false, ErrConfirmRequired
		case a.admit(claims) != nil:
			return false, nil
		}
	}
	var evidence wiring.OIDCClaims
	if mf := &r.OIDCMultiFactor; r.RequireSecondFactor && mf.Claim != "" {
		var ok bool
		if evidence, ok = p.claimFor(mf.Claim, p.Narrowed.multiFactorFor(), admitPrint(mf)); !ok {
			return false, ErrConfirmRequired
		}
	}
	return true, r.assured(evidence)
}

// provesUnder is Rules.proves on p's carried claims; false for claims not
// carried for r's OIDCMultiFactor.
func (p *pendingLink) provesUnder(r *Rules) bool {
	mf := &r.OIDCMultiFactor
	claims, ok := p.claimFor(mf.Claim, p.Narrowed.multiFactorFor(), admitPrint(mf))
	return ok && r.proves(claims)
}

// roleUnder is the role r's Provisioning maps p's carried claims to;
// ErrConfirmRequired when they cannot decide it.
func (p *pendingLink) roleUnder(r *Rules) (access.Role, error) {
	pr := &r.Provisioning
	var claims wiring.OIDCClaims
	if pr.RoleClaim != "" {
		var ok bool
		if claims, ok = p.claimFor(pr.RoleClaim, p.Narrowed.roleFor(), rolePrint(pr)); !ok {
			return "", ErrConfirmRequired
		}
	}
	return pr.role(claims), nil
}

// pendingSession is what a pending link seals of presented, the hash of
// the session cookie a request carried: a digest of it, nil for none.
func pendingSession(presented access.Hash) []byte {
	if presented.IsZero() {
		return nil
	}
	return sessionDigest(presented)
}

// pendingCookie is the pending cookie's config, derived from the session
// cookie's.
func (s *Service) pendingCookie() access.CookieConfig {
	return s.authn.Cookie().Derive("oidc_pending", http.SameSiteLaxMode)
}

// issuePending seals p into the pending cookie on w, bound to binding and
// to presented, the session cookie the callback's request carried, under r,
// the Rules of the callback that named its claims, with a new attempt
// unless p keeps one. A link too large for the cookie carries its claims
// narrowed for r; one that still does not fit sets no cookie and is
// ErrPendingTooLarge.
func (s *Service) issuePending(ctx context.Context, w http.ResponseWriter, binding []byte, presented access.Hash, p *pendingLink, r *Rules) error {
	cfg := s.pendingCookie()
	p.Binding, p.Session, p.Expires = binding, pendingSession(presented), s.now().Add(pendingLinkLifetime).Unix()
	if p.Attempt == "" {
		p.Attempt = newAttempt()
	}
	value, size, err := s.sealPending(cfg, p)
	if errors.Is(err, ErrPendingTooLarge) && p.Claims != nil && p.Narrowed == nil {
		p.narrow(r)
		value, size, err = s.sealPending(cfg, p)
	}
	switch {
	case errors.Is(err, ErrPendingTooLarge):
		s.logger().WarnContext(ctx, "account: the OIDC pending link does not fit its cookie; none set", "payload_bytes", size)
		return err
	case errors.Is(err, sealed.ErrNoKey):
		return backend(err)
	case err != nil:
		return err
	}
	cfg.SetCookie(w, value, int(pendingLinkLifetime/time.Second))
	return nil
}

// sealPending is p sealed for cfg's cookie for pendingLinkLifetime and the
// payload's size. A link Seal refuses as too large, or whose cookie name and
// value pass maxCookieBytes, is ErrPendingTooLarge.
func (s *Service) sealPending(cfg access.CookieConfig, p *pendingLink) (value string, size int, err error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return "", 0, err
	}
	value, err = s.pendingLinks.Seal(sealed.Purpose(pendingLinkLabel), payload, pendingLinkLifetime)
	switch {
	case errors.Is(err, sealed.ErrTooLarge), err == nil && len(cfg.CookieName())+len(value) > maxCookieBytes:
		return "", len(payload), ErrPendingTooLarge
	case err != nil:
		return "", len(payload), err
	}
	return value, len(payload), nil
}

// openPending is the pending link r's cookie seals; false when there is
// none, it does not open, or it names no identity or no attempt, as one an
// earlier release sealed does. A keyless sealer is a backend error.
func (s *Service) openPending(r *http.Request) (pendingLink, bool, error) {
	cfg := s.pendingCookie()
	value := cfg.ReadCookie(r)
	if value == "" {
		return pendingLink{}, false, nil
	}
	payload, _, err := s.pendingLinks.Open(sealed.Purpose(pendingLinkLabel), value)
	switch {
	case errors.Is(err, sealed.ErrNoKey):
		return pendingLink{}, false, backend(err)
	case err != nil:
		return pendingLink{}, false, nil
	}
	var p pendingLink
	if err := json.Unmarshal(payload, &p); err != nil || p.Issuer == "" || p.Subject == "" || p.Attempt == "" {
		return pendingLink{}, false, nil
	}
	return p, true, nil
}

// currentPending is the pending link r's cookie seals for set, the
// configured provider, and for presented, the session cookie r carries.
// None that opens is ErrNotFound; so is a link of another issuer or binding,
// or of another browser session (one signed out or in since), whose cookie
// is cleared on w when w is not nil.
func (s *Service) currentPending(w http.ResponseWriter, r *http.Request, set *wiring.OIDCOps, presented access.Hash) (pendingLink, error) {
	p, ok, err := s.openPending(r)
	switch {
	case err != nil:
		return pendingLink{}, err
	case !ok:
		return pendingLink{}, ErrNotFound
	case p.Issuer != set.Issuer || !bytes.Equal(p.Binding, set.Binding),
		subtle.ConstantTimeCompare(p.Session, pendingSession(presented)) != 1:
		if w != nil {
			s.clearPending(w)
		}
		return pendingLink{}, ErrNotFound
	}
	return p, nil
}

// currentAttempt is currentPending's link when attempt names it. Another
// attempt's name, or none, is ErrNotFound with the cookie kept: it holds a
// newer attempt that another page may still show.
func (s *Service) currentAttempt(w http.ResponseWriter, r *http.Request, set *wiring.OIDCOps, presented access.Hash, attempt PendingAttempt) (pendingLink, error) {
	p, err := s.currentPending(w, r, set, presented)
	switch {
	case err != nil:
		return pendingLink{}, err
	case subtle.ConstantTimeCompare([]byte(p.Attempt), []byte(attempt)) != 1:
		return pendingLink{}, ErrNotFound
	}
	return p, nil
}

// errPendingEnded is a pending link that can no longer commit: its cookie
// lapsed, or the provider binding changed, while the write waited.
var errPendingEnded = fmt.Errorf("%w: the pending link ended", ErrNotFound)

// pendingLiveIn is errPendingEnded, inside a write, for a pending link p
// whose cookie has lapsed by now; a nil p, a callback's, is live.
func (s *Service) pendingLiveIn(p *pendingLink) error {
	if p != nil && !time.Unix(p.Expires, 0).After(s.now()) {
		return errPendingEnded
	}
	return nil
}

// endedPending is a submit's err, clearing the pending cookie on w first
// when err says the link ended: errPendingEnded, or ErrNotAdmitted.
func (s *Service) endedPending(w http.ResponseWriter, err error) error {
	if errors.Is(err, errPendingEnded) || errors.Is(err, ErrNotAdmitted) {
		s.clearPending(w)
	}
	return err
}

// admitPending decides p's admission under r before a commit, which
// decides it again (admittedIn): claims that cannot decide it are
// ErrConfirmRequired, and refused ones are journalled as refuseIdentity
// says and answer ErrNotAdmitted.
func (s *Service) admitPending(ctx context.Context, c Client, p *pendingLink, r *Rules) error { //nolint:gocritic // hugeParam: the request's Client, read once
	admitted, err := p.admittedUnder(r)
	switch {
	case err != nil:
		return err
	case !admitted:
		return s.refuseIdentity(ctx, c, p.identity())
	}
	return nil
}

// clearPending clears the pending cookie on w (clearOnce).
func (s *Service) clearPending(w http.ResponseWriter) { clearOnce(w, s.pendingCookie()) }

// clearOnce clears cfg's cookie on w in place of any Set-Cookie of it w
// already holds, so a response that clears it twice (a submit or a
// callback, then EndPendingOIDC) sets it once.
func clearOnce(w http.ResponseWriter, cfg access.CookieConfig) {
	h, name := w.Header(), cfg.CookieName()+"="
	h["Set-Cookie"] = slices.DeleteFunc(h["Set-Cookie"], func(line string) bool { return strings.HasPrefix(line, name) })
	cfg.ClearCookie(w)
}

// EndPendingOIDC ends the browser's pending single sign-on when single
// sign-on is wired: it clears on w the pending identity's cookie and the
// cookie of a flow begun and not finished. An app that writes the session
// cookie itself calls it on every response that sets or clears that cookie,
// as accesshttp does, so neither outlives a sign-in or a sign-out in its
// browser.
func (s *Service) EndPendingOIDC(w http.ResponseWriter) {
	if wiring.OIDCWired(s.oidc) {
		s.clearPending(w)
		clearOnce(w, s.authn.Cookie().Derive("oidc", http.SameSiteLaxMode))
	}
}

// PendingOIDC answers the pending link r's cookie holds, admitted as
// OIDCStart is before the cookie is read; a cookie that is absent, lapsed,
// does not open, or names another provider's identity or browser session is
// ErrNotFound. It writes nothing.
func (s *Service) PendingOIDC(c Client, r *http.Request) (PendingLinkView, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return PendingLinkView{}, err
	}
	p, err := s.currentPending(nil, r, &set, c.Presented)
	if err != nil {
		return PendingLinkView{}, err
	}
	v := PendingLinkView{
		Attempt: p.Attempt, Issuer: p.Issuer, UsernameHint: p.UsernameHint, Email: p.Email,
		CanCreate: p.canCreate(&rules.Rules), Fresh: p.fresh(s.now(), rules.RecentAuth),
	}
	if v.CanCreate {
		v.SuggestedUsername = p.Suggested
	}
	return v, nil
}

// requireFresh refuses, with ErrConfirmRequired, a link of p whose proof
// is not fresh under r.
func (s *Service) requireFresh(p *pendingLink, r *Rules) error {
	if !p.fresh(s.now(), r.RecentAuth) {
		return ErrConfirmRequired
	}
	return nil
}

// OIDCStartConfirm begins renewing the proof of attempt, the identity in
// r's pending cookie, admitted as OIDCStart is; no cookie that opens,
// another provider's or browser session's (cleared on w), or another
// attempt is ErrNotFound. The provider is asked to sign the person in
// again, and oidcConfirm answers the callback. It signs no one in.
func (s *Service) OIDCStartConfirm(c Client, w http.ResponseWriter, r *http.Request, attempt PendingAttempt) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	held, err := s.currentAttempt(w, r, &set, c.Presented, attempt)
	if err != nil {
		return "", err
	}
	return s.beginFlow(&set, w, r, wiring.OIDCBegin{Intent: wiring.OIDCConfirm, Subject: held.Subject, Attempt: string(held.Attempt)})
}

// oidcConfirm is a confirm callback for claims under r. The pending cookie
// must hold flow.Attempt, else ErrNotFound with the cookie kept, since a
// newer attempt replaced the one the confirm began for; and flow.Subject and
// claims' identity, else ErrInvalidCredentials with the cookie kept. An
// identity OIDCAdmission no longer admits is ErrNotAdmitted with the cookie
// cleared. Else the link is sealed again with claims' proof, hints and the
// claims r names, keeping its attempt, offer and suggested name.
func (s *Service) oidcConfirm(ctx context.Context, r *opRules, c Client, w http.ResponseWriter, req *http.Request, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the callback's Client
	held, err := s.currentPending(w, req, &r.oidc, c.Presented)
	switch {
	case err != nil:
		return oidcResult{}, err
	case subtle.ConstantTimeCompare([]byte(held.Attempt), []byte(flow.Attempt)) != 1:
		return oidcResult{}, ErrNotFound
	case held.Subject != flow.Subject || held.identity() != claims.Identity:
		return oidcResult{}, ErrInvalidCredentials
	case !admitted:
		s.clearPending(w)
		return oidcResult{}, s.refuseIdentity(ctx, c, held.identity())
	}
	p := pendingFor(*claims, &r.Rules, s.now())
	p.Attempt, p.Offer, p.Suggested, p.Forced = held.Attempt, held.Offer, held.Suggested, true
	return oidcResult{out: OIDCOutcome{Kind: OutcomeConfirmed}, pending: p}, nil
}
