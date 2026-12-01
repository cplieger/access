package account

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// The pending cookie: its seal purpose and lifetime, and the bound on its
// name plus value, past which a user agent drops it (RFC 6265bis §5.6).
const (
	pendingLinkPurpose  = "oidc-pending"
	pendingLinkLifetime = 10 * time.Minute
	maxCookieBytes      = 4096
)

// pendingLink is a single sign-on identity no account is linked to yet, as
// the pending cookie seals it.
type pendingLink struct {
	// Claims are the verified values, at the callback, of the claims the
	// Rules then named (OIDCAdmission.Claim, Provisioning.RoleClaim); a nil
	// value records a claim absent or of another shape. They never reach a
	// log line, an error or an event.
	Claims map[string][]string `json:"claims,omitempty"`
	// Narrowed is set when Claims keep only the values the callback's Rules
	// list, the whole claims not fitting the cookie: those Rules' prints.
	// A narrowed claim decides only a rule of the same print.
	Narrowed *narrowing `json:"narrowed,omitempty"`
	// Invite is the stored hash of the invite CreatePendingOIDC accepts, set
	// instead when an invite's callback found its name taken.
	Invite       string `json:"invite,omitempty"`
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	UsernameHint string `json:"hint,omitempty"`  // preferred_username as sent, display only
	Email        string `json:"email,omitempty"` // only when email_verified
	// Suggested is the default name for CreatePendingOIDC, set only when it
	// may create one; it may be taken too.
	Suggested string `json:"suggested,omitempty"`
	// AuthTime is the callback's verified auth_time in Unix seconds, zero
	// when the provider stated none: the sign-in time of a session made
	// from the link.
	AuthTime int64 `json:"auth_time,omitempty"`
	// Offer is set when provisioning admitted the identity at the callback
	// but its name was taken.
	Offer bool `json:"offer,omitempty"`
	// Forced is set when the callback's flow made the provider sign the
	// person in again (prompt=login, max_age=0): a confirm, or an invite.
	Forced bool `json:"forced,omitempty"`
}

func (p *pendingLink) identity() access.OIDCIdentity {
	return access.OIDCIdentity{Issuer: p.Issuer, Subject: p.Subject}
}

func (p *pendingLink) invite() access.Hash { return access.NewHash(p.Invite) }

// authTime is p.AuthTime as a time, zero when the provider stated none.
func (p *pendingLink) authTime() time.Time {
	if p.AuthTime == 0 {
		return time.Time{}
	}
	return time.Unix(p.AuthTime, 0)
}

// canCreate reports whether CreatePendingOIDC may create an account for p
// under r, as its first check decides.
func (p *pendingLink) canCreate(r *Rules) bool {
	return p.Invite != "" || p.Offer && r.Provisioning.Enabled
}

// pendingAuthSkew is how far ahead of now a fresh proof's auth_time may be:
// the ID token's clock skew, which the callback already bounds it by.
const pendingAuthSkew = 5 * time.Minute

// fresh reports whether p's proof links now under recentAuth: a forced
// provider sign-in whose auth_time is within recentAuth before now and not
// past pendingAuthSkew ahead (OpenID Connect Core 1.0 §2). The zero time of
// a provider that stated none is before every window.
func (p *pendingLink) fresh(now time.Time, recentAuth time.Duration) bool {
	at := p.authTime()
	return p.Forced && !at.Before(now.Add(-recentAuth)) && !at.After(now.Add(pendingAuthSkew))
}

// pendingClaimNames are the claims r's OIDCAdmission and Provisioning
// read, each once.
func pendingClaimNames(r *Rules) []string {
	var names []string
	for _, name := range []string{r.OIDCAdmission.Claim, r.Provisioning.RoleClaim} {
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
	Admit []byte `json:"admit"`
	Role  []byte `json:"role"`
}

// admitFor is n's admission print, nil when n is nil: nothing narrowed.
func (n *narrowing) admitFor() []byte {
	if n == nil {
		return nil
	}
	return n.Admit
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

func admitPrint(a *OIDCAdmission) []byte { return valuesPrint(a.Claim, a.AllowedValues) }

func rolePrint(p *Provisioning) []byte { return valuesPrint(p.RoleClaim, p.AdminValues) }

// narrow keeps in p.Claims only the values r lists for each claim, which
// decide r's admission and role mapping as the whole claims do, and records
// r's prints in p.Narrowed.
func (p *pendingLink) narrow(r *Rules) {
	for name, values := range p.Claims {
		if values == nil {
			continue
		}
		p.Claims[name] = slices.DeleteFunc(slices.Clone(values), func(v string) bool {
			admits := name == r.OIDCAdmission.Claim && slices.Contains(r.OIDCAdmission.AllowedValues, v)
			maps := name == r.Provisioning.RoleClaim && slices.Contains(r.Provisioning.AdminValues, v)
			return !admits && !maps
		})
	}
	p.Narrowed = &narrowing{Admit: admitPrint(&r.OIDCAdmission), Role: rolePrint(&r.Provisioning)}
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
// claims; ErrConfirmRequired when they cannot decide it.
func (p *pendingLink) admittedUnder(r *Rules) (bool, error) {
	a := &r.OIDCAdmission
	if a.Claim == "" {
		return true, nil
	}
	claims, ok := p.claimFor(a.Claim, p.Narrowed.admitFor(), admitPrint(a))
	if !ok {
		return false, ErrConfirmRequired
	}
	return a.admit(claims) == nil, nil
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
	role, _ := pr.role(claims)
	return role, nil
}

// pendingCookie is the pending cookie's config, derived from the session
// cookie's.
func (s *Service) pendingCookie() access.CookieConfig {
	return s.authn.Cookie().Derive("oidc_pending", http.SameSiteLaxMode)
}

// setPending seals p into the pending cookie on w for a request secure as
// secure, under r, the Rules of the callback that named p's claims. A link
// too large for the cookie carries its claims narrowed for r; one that
// still does not fit sets no cookie and is ErrPendingTooLarge.
func (s *Service) setPending(ctx context.Context, w http.ResponseWriter, secure bool, p *pendingLink, r *Rules) error {
	cfg := s.pendingCookie()
	sealed, size, err := s.sealPending(cfg, secure, p)
	if errors.Is(err, ErrPendingTooLarge) && p.Claims != nil && p.Narrowed == nil {
		p.narrow(r)
		sealed, size, err = s.sealPending(cfg, secure, p)
	}
	switch {
	case errors.Is(err, ErrPendingTooLarge):
		s.logger().WarnContext(ctx, "account: the OIDC pending link does not fit its cookie; none set", "payload_bytes", size)
		return err
	case err != nil:
		return err
	}
	cfg.SetCookie(w, secure, sealed, int(pendingLinkLifetime/time.Second))
	return nil
}

// sealPending is p sealed for cfg's cookie and the payload's size. A link
// Seal refuses as too large, or whose cookie name and value pass
// maxCookieBytes, is ErrPendingTooLarge.
func (s *Service) sealPending(cfg access.CookieConfig, secure bool, p *pendingLink) (sealed string, size int, err error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return "", 0, err
	}
	sealed, err = s.pendingSealer.Seal(pendingLinkPurpose, payload, s.now().Add(pendingLinkLifetime))
	switch {
	case errors.Is(err, access.ErrSealTooLarge), err == nil && len(cfg.CookieName(secure))+len(sealed) > maxCookieBytes:
		return "", len(payload), ErrPendingTooLarge
	case err != nil:
		return "", len(payload), err
	}
	return sealed, len(payload), nil
}

// openPending is the pending link r's cookie seals; false when there is
// none, it does not open, or it names no identity.
func (s *Service) openPending(r *http.Request, secure bool) (pendingLink, bool) {
	cfg := s.pendingCookie()
	sealed := cfg.ReadCookie(r, secure)
	if sealed == "" {
		return pendingLink{}, false
	}
	payload, err := s.pendingSealer.Open(pendingLinkPurpose, sealed, s.now())
	if err != nil {
		return pendingLink{}, false
	}
	var p pendingLink
	if err := json.Unmarshal(payload, &p); err != nil || p.Issuer == "" || p.Subject == "" {
		return pendingLink{}, false
	}
	return p, true
}

// currentPending is the pending link r's cookie seals for the provider of
// issuer. None that opens is ErrNotFound; so is a link of another issuer,
// whose cookie is cleared on w when w is not nil.
func (s *Service) currentPending(w http.ResponseWriter, r *http.Request, secure bool, issuer string) (pendingLink, error) {
	p, ok := s.openPending(r, secure)
	switch {
	case !ok:
		return pendingLink{}, ErrNotFound
	case p.Issuer != issuer:
		if w != nil {
			s.clearPending(w, secure)
		}
		return pendingLink{}, ErrNotFound
	}
	return p, nil
}

// admitPending decides p's admission under r before a commit: claims that
// cannot decide it are ErrConfirmRequired, and refused ones are journalled
// from c as refuseIdentity says and answer ErrNotAdmitted.
func (s *Service) admitPending(ctx context.Context, c Client, p *pendingLink, r *Rules) error { //nolint:gocritic // hugeParam: the request's Client, read once
	admitted, err := p.admittedUnder(r)
	switch {
	case err != nil:
		return err
	case !admitted:
		return s.refuseIdentity(ctx, c)
	}
	return nil
}

// clearPending clears the pending cookie on w.
func (s *Service) clearPending(w http.ResponseWriter, secure bool) {
	cfg := s.pendingCookie()
	cfg.ClearCookie(w, secure)
}

// PendingOIDC answers the pending link r's cookie holds, admitted as
// OIDCStart is before the cookie is read; a cookie that is absent, lapsed,
// does not open or names another provider's identity is ErrNotFound. It
// writes nothing.
func (s *Service) PendingOIDC(c Client, r *http.Request) (PendingLinkView, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return PendingLinkView{}, err
	}
	p, err := s.currentPending(nil, r, c.Secure, set.Issuer)
	if err != nil {
		return PendingLinkView{}, err
	}
	return PendingLinkView{
		Issuer: p.Issuer, UsernameHint: p.UsernameHint, Email: p.Email,
		SuggestedUsername: p.Suggested, CanCreate: p.canCreate(&rules.Rules),
		Fresh: p.fresh(s.now(), rules.RecentAuth),
	}, nil
}

// requireFresh refuses, with ErrConfirmRequired, a link of p whose proof
// is not fresh under r.
func (s *Service) requireFresh(p *pendingLink, r *Rules) error {
	if !p.fresh(s.now(), r.RecentAuth) {
		return ErrConfirmRequired
	}
	return nil
}

// OIDCStartConfirm begins renewing the proof of the identity in r's pending
// cookie, admitted as OIDCStart is; no cookie that opens, or another
// provider's (cleared on w), is ErrNotFound. The provider is asked to sign
// the person in again, and the callback rewrites the pending cookie with the
// fresh proof when the provider proves the same identity, answering
// OutcomeConfirmed; another identity is ErrInvalidCredentials with the
// cookie kept, and one OIDCAdmission no longer admits ErrNotAdmitted with
// the cookie cleared. It signs no one in.
func (s *Service) OIDCStartConfirm(c Client, w http.ResponseWriter, r *http.Request) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	p, err := s.currentPending(w, r, c.Secure, set.Issuer)
	if err != nil {
		return "", err
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCConfirm, Subject: p.Subject})
}

// oidcConfirm is a confirm callback for claims under r: the pending link
// req's cookie holds, of flow.Subject and claims' identity, is sealed again
// with claims' proof, its hints and the claims r names, keeping its invite,
// offer and suggested name.
func (s *Service) oidcConfirm(ctx context.Context, r *Rules, c Client, w http.ResponseWriter, req *http.Request, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the callback's Client
	held, err := s.currentPending(w, req, c.Secure, claims.Identity.Issuer)
	switch {
	case err != nil:
		return oidcResult{}, err
	case held.Subject != flow.Subject || held.identity() != claims.Identity:
		return oidcResult{}, ErrInvalidCredentials
	case !admitted:
		s.clearPending(w, c.Secure)
		return oidcResult{}, s.refuseIdentity(ctx, c)
	}
	p := pendingFor(*claims, r)
	p.Invite, p.Offer, p.Suggested, p.Forced = held.Invite, held.Offer, held.Suggested, true
	return oidcResult{out: OIDCOutcome{Kind: OutcomeConfirmed}, pending: p}, nil
}
