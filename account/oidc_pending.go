package account

import (
	"bytes"
	"context"
	"crypto/rand"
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
	// AuthTime is proofTime of the callback's verified auth_time
	// in Unix seconds, nil when the provider stated none: the sign-in time
	// of a session made from the link. The epoch is a stated 0.
	AuthTime *int64 `json:"auth_time,omitempty"`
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
	// Attempt is the attempt's ID, live while the store holds its hash
	// under the identity's key (rule 27).
	Attempt string `json:"attempt"`
	// Binding is the provider binding (wiring.OIDCOps.Binding) of the
	// callback that set the cookie.
	Binding []byte `json:"binding"`
	// Intent is what the confirm that renewed the proof was for, empty for
	// a proof no confirm renewed; Bound is its boundDigest.
	Intent ConfirmIntent `json:"intent,omitempty"`
	Bound  []byte        `json:"bound,omitempty"`
	// digest is the SHA-256 of the sealed cookie openPending read.
	digest []byte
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
	if p.AuthTime == nil {
		return time.Time{}
	}
	return time.Unix(*p.AuthTime, 0)
}

// canCreate reports whether CreatePendingOIDC may create an account for p
// under r, as its first check decides.
func (p *pendingLink) canCreate(r *Rules) bool {
	return p.Invite != "" || p.Offer && r.Provisioning.Enabled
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

// issuePending gives done's pending link a new attempt at binding and
// seals it into the pending cookie on w for a request secure as secure,
// under r, the Rules of the callback that named its claims. A link too
// large for the cookie carries its claims narrowed for r; one that still
// does not fit is ErrPendingTooLarge. The cookie is set only once
// writeAttempt commits, so a refusal leaves the browser's cookie as it was.
func (s *Service) issuePending(ctx context.Context, w http.ResponseWriter, secure bool, binding []byte, done *oidcResult, r *Rules) error {
	p := &done.pending
	p.Binding, p.Attempt = binding, rand.Text()
	cfg, exp := s.pendingCookie(), s.now().Add(pendingLinkLifetime)
	sealed, size, err := s.sealPending(cfg, secure, p, exp)
	if errors.Is(err, ErrPendingTooLarge) && p.Claims != nil && p.Narrowed == nil {
		p.narrow(r)
		sealed, size, err = s.sealPending(cfg, secure, p, exp)
	}
	switch {
	case errors.Is(err, ErrPendingTooLarge):
		s.logger().WarnContext(ctx, "account: the OIDC pending link does not fit its cookie; none set", "payload_bytes", size)
		return err
	case err != nil:
		return err
	}
	if err := s.writeAttempt(ctx, p, done.held, exp); err != nil {
		return err
	}
	cfg.SetCookie(w, secure, sealed, int(pendingLinkLifetime/time.Second))
	return nil
}

// sealPending is p sealed for cfg's cookie until exp and the payload's
// size. A link Seal refuses as too large, or whose cookie name and value
// pass maxCookieBytes, is ErrPendingTooLarge.
func (s *Service) sealPending(cfg access.CookieConfig, secure bool, p *pendingLink, exp time.Time) (sealed string, size int, err error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return "", 0, err
	}
	sealed, err = s.pendingSealer.Seal(pendingLinkPurpose, payload, exp)
	switch {
	case errors.Is(err, access.ErrSealTooLarge), err == nil && len(cfg.CookieName(secure))+len(sealed) > maxCookieBytes:
		return "", len(payload), ErrPendingTooLarge
	case err != nil:
		return "", len(payload), err
	}
	return sealed, len(payload), nil
}

// openPending is the pending link r's cookie seals, with its digest; false
// when there is none, it does not open, or it names no identity.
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
	digest := sha256.Sum256([]byte(sealed))
	p.digest = digest[:]
	return p, true
}

// currentPending is the pending link r's cookie seals for set, the
// configured provider. None that opens is ErrNotFound; so is a link of
// another issuer or another binding, whose cookie is cleared on w when w is
// not nil.
func (s *Service) currentPending(w http.ResponseWriter, r *http.Request, secure bool, set *wiring.OIDCOps) (pendingLink, error) {
	p, ok := s.openPending(r, secure)
	switch {
	case !ok:
		return pendingLink{}, ErrNotFound
	case p.Issuer != set.Issuer || !bytes.Equal(p.Binding, set.Binding):
		if w != nil {
			s.clearPending(w, secure)
		}
		return pendingLink{}, ErrNotFound
	}
	return p, nil
}

// endedPending is a submit's err, clearing the pending cookie on w first
// when err says its attempt ended: errAttemptEnded, or ErrNotAdmitted,
// whose refusal ended it.
func (s *Service) endedPending(w http.ResponseWriter, secure bool, err error) error {
	if errors.Is(err, errAttemptEnded) || errors.Is(err, ErrNotAdmitted) {
		s.clearPending(w, secure)
	}
	return err
}

// admitPending decides p's admission under r before a commit, which
// decides it again (admittedIn): claims that cannot decide it are
// ErrConfirmRequired, and refused ones end p's attempt as refuseIdentity
// says and answer ErrNotAdmitted.
func (s *Service) admitPending(ctx context.Context, c Client, p *pendingLink, r *Rules) error { //nolint:gocritic // hugeParam: the request's Client, read once
	admitted, err := p.admittedUnder(r)
	switch {
	case err != nil:
		return err
	case !admitted:
		return s.refuseIdentity(ctx, c, p.identity(), p.attempt())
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
// does not open, names another provider's identity or holds an attempt that
// ended is ErrNotFound. It writes nothing.
func (s *Service) PendingOIDC(c Client, r *http.Request) (PendingLinkView, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return PendingLinkView{}, err
	}
	p, err := s.currentPending(nil, r, c.Secure, &set)
	if err != nil {
		return PendingLinkView{}, err
	}
	if err := s.requireLive(r.Context(), &p); err != nil {
		return PendingLinkView{}, err
	}
	v := PendingLinkView{
		Issuer: p.Issuer, UsernameHint: p.UsernameHint, Email: p.Email,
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

// requireLive refuses p, with errAttemptEnded, once the store no longer
// holds its attempt live.
func (s *Service) requireLive(ctx context.Context, p *pendingLink) error {
	live, err := p.attempt().live(ctx, s.store, s.now())
	switch {
	case err != nil:
		return storeErr(err)
	case !live:
		return errAttemptEnded
	}
	return nil
}

// OIDCStartConfirm begins renewing the proof of the identity in r's pending
// cookie for in, admitted as OIDCStart is; an in that check refuses is
// ErrConfirmIntentInvalid, and no cookie that opens, another provider's or
// one whose attempt ended (cleared on w) is ErrNotFound. ConfirmLink needs
// p's session (ErrSessionRequired) and binds its user and session ID;
// ConfirmAdminLink binds what adminLinkBound reads. The provider is asked to
// sign the person in again, and oidcConfirm answers the callback.
func (s *Service) OIDCStartConfirm(ctx context.Context, c Client, p access.Principal, w http.ResponseWriter, r *http.Request, in PendingConfirm) (string, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	if checkErr := in.check(); checkErr != nil {
		return "", checkErr
	}
	held, err := s.currentPending(w, r, c.Secure, &set)
	if err != nil {
		return "", err
	}
	if liveErr := s.requireLive(ctx, &held); liveErr != nil {
		return "", s.endedPending(w, c.Secure, liveErr)
	}
	frame := confirmFrame{intent: in.Intent, cookie: held.digest}
	switch in.Intent {
	case ConfirmLink:
		if sessErr := requireSession(p); sessErr != nil {
			return "", sessErr
		}
		frame.bound = boundDigest(ConfirmLink, p.User.ID, p.SessionID)
	case ConfirmAdminLink:
		if frame.bound, err = s.adminLinkBound(ctx, in.Username); err != nil {
			return "", err
		}
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCConfirm, Subject: held.Subject, Confirm: frame.encode()})
}

// adminLinkBound is the digest a ConfirmAdminLink of username binds: its
// user and the stored hash of its temporary password, from adminLinkHash's
// two reads. A name that cannot link binds a random value of the same
// form, which no record matches.
func (s *Service) adminLinkBound(ctx context.Context, username string) ([]byte, error) {
	canonical, _ := canonicalUsername(username)
	var v adminLinkVerify
	hash, err := s.adminLinkHash(ctx, canonical, &v)
	if err != nil {
		return nil, err
	}
	value := rand.Text()
	if !hash.IsZero() {
		value = hash.Reveal()
	}
	return boundDigest(ConfirmAdminLink, v.userID, value), nil
}

// oidcConfirm is a confirm callback for claims under r. The pending cookie
// must be the one the confirm began from, of flow.Subject and claims'
// identity, else ErrInvalidCredentials with the cookie kept; an identity
// OIDCAdmission no longer admits ends its attempt and is ErrNotAdmitted with
// the cookie cleared. Else the link is sealed again with claims' proof, hints
// and the claims r names, the confirm's intent and bound digest, and its
// invite, offer and suggested name; issuePending writes its new attempt while
// the held one is live.
func (s *Service) oidcConfirm(ctx context.Context, r *opRules, c Client, w http.ResponseWriter, req *http.Request, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the callback's Client
	frame, ok := decodeConfirmFrame(flow.Confirm)
	if !ok {
		return oidcResult{}, fmt.Errorf("%w: a confirm flow with no binding", access.ErrOIDCFlowInvalid)
	}
	held, err := s.currentPending(w, req, c.Secure, &r.oidc)
	switch {
	case err != nil:
		return oidcResult{}, err
	case !bytes.Equal(held.digest, frame.cookie), held.Subject != flow.Subject || held.identity() != claims.Identity:
		return oidcResult{}, ErrInvalidCredentials
	case !admitted:
		s.clearPending(w, c.Secure)
		return oidcResult{}, s.refuseIdentity(ctx, c, held.identity(), &attemptRef{key: held.attempt().key})
	}
	p := pendingFor(*claims, &r.Rules, s.now())
	p.Invite, p.Offer, p.Suggested, p.Forced = held.Invite, held.Offer, held.Suggested, true
	p.Intent, p.Bound = frame.intent, frame.bound
	return oidcResult{out: OIDCOutcome{Kind: OutcomeConfirmed}, pending: p, held: held.attempt()}, nil
}
