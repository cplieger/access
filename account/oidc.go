package account

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// admitOIDC is an anonymous single sign-on operation's head, as OIDCStart
// says, answering the operation's Rules and the one provider it runs on.
func (s *Service) admitOIDC(c Client) (opRules, wiring.OIDCOps, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return opRules{}, wiring.OIDCOps{}, err
	}
	set, err := r.oidcOps()
	if err != nil {
		return opRules{}, wiring.OIDCOps{}, err
	}
	if err := s.limiter.Request(ratelimit.IPKey(c.IP())); err != nil {
		return opRules{}, wiring.OIDCOps{}, err
	}
	return r, set, nil
}

// OIDCStart begins a single sign-on sign-in from c, which sets the flow
// cookie on w and answers the provider's authorization URL; the callback
// returns to redirect. It answers ErrServiceClosed, then
// access.ErrHTTPSRequired for a plain c, then ErrOIDCUnavailable while
// single sign-on is unwired or off, each charging nothing, then
// Limiter.Request on c's IP (*ratelimit.RefusedError). A redirect over
// access.MaxOIDCRedirectBytes is access.ErrOIDCRedirectTooLong.
func (s *Service) OIDCStart(c Client, w http.ResponseWriter, r *http.Request, redirect string) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCSignIn, Redirect: redirect})
}

// OIDCStartRecover begins a recovery from c, admitted as OIDCStart is: the
// provider signs the person in again, and the callback holds the identity
// as the pending one for LinkPendingOIDCByAdmin, never provisioning an
// account or signing anyone in, whatever Rules.Provisioning says. An
// identity linked to an account is ErrOIDCIdentityTaken there.
func (s *Service) OIDCStartRecover(c Client, w http.ResponseWriter, r *http.Request) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCRecover})
}

// OIDCStartLink begins linking a single sign-on identity to p's user from
// p's session, which sets the flow cookie on w and answers the authorization
// URL. It answers ErrServiceClosed, then access.ErrHTTPSRequired unless c and
// p are both secure, then ErrSessionRequired unless p is a session, then
// access.ErrRecentAuthRequired unless it signed in within RecentAuth, then
// ErrOIDCUnavailable, and charges no limiter. The callback links the
// identity the provider proves to that user under that session, and returns
// to redirect.
func (s *Service) OIDCStartLink(c Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, _, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return "", err
	}
	return s.startSession(rules, p, w, r, wiring.OIDCBegin{Intent: wiring.OIDCLink, Redirect: redirect})
}

// OIDCStartStepUp begins re-proving p's session by its user's linked
// identity, which sets the flow cookie on w and answers the authorization
// URL; the callback returns to redirect. It reads the store under r's
// context. It answers ErrServiceClosed, then
// access.ErrHTTPSRequired unless c and p are both secure, then
// ErrSessionRequired unless p is a session, then ErrSessionGone for a user
// deleted since, then oidcStepUp's refusals, and charges no limiter.
func (s *Service) OIDCStartStepUp(c Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return "", err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return "", sessErr
	}
	u, err := s.ownUser(r.Context(), p)
	if err != nil {
		return "", err
	}
	if err := answer(oidcStepUp(&rules, u)); err != nil {
		return "", err
	}
	return s.startSession(rules, p, w, r, wiring.OIDCBegin{Intent: wiring.OIDCStepUp, Redirect: redirect})
}

// oidcStepUp is single sign-on's step-up admission of u under r, which
// OIDCStartStepUp and Methods.StepUp both ask: single sign-on wired and on
// (ErrOIDCUnavailable) and u linked at its provider's issuer, the identity
// the callback proves (ErrNotFound). It answers a refusal.
func oidcStepUp(r *opRules, u *access.User) error {
	set, err := r.oidcOps()
	if err != nil {
		return refuse(err)
	}
	if u.OIDC.IsZero() || u.OIDC.Issuer != set.Issuer {
		return refuse(ErrNotFound)
	}
	return nil
}

// startSession begins req bound to p's session, its token and its user
// once the start admitted p under rules.
func (s *Service) startSession(rules opRules, p access.Principal, w http.ResponseWriter, r *http.Request, req wiring.OIDCBegin) (string, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, the admitted Principal and the begin request, read once
	set, err := rules.oidcOps()
	if err != nil {
		return "", err
	}
	req.SessionID, req.UserID, req.SessionDigest = p.SessionID, p.User.ID, sessionDigest(p.SessionTokenHash())
	return set.Begin(w, r, s.authn.Cookie(), req)
}

// AcceptInviteOIDCBegin begins an invite's acceptance by single sign-on
// from c, admitted as OIDCStart is and writing nothing to the store: the
// flow cookie it sets on w seals token's stored hash. The invite is read
// (inviteAuthorized: access.ErrTokenInvalid for one that cannot create its
// account) and the Policy asked before the flow begins. The callback asks
// both again, then creates the account the invite names, linked, with its
// role.
func (s *Service) AcceptInviteOIDCBegin(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, token access.Secret) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	if err := s.inviteAuthorized(ctx, tokenHash(token)); err != nil {
		return "", err
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCInvite, InviteHash: []byte(tokenHash(token).Reveal())})
}

// OIDCFinish completes the callback cb on r, admitted as OIDCStart is; p is
// what r's credential verified as, zero for none. A sign-in signs in the
// linked or a provisioned user (disabled, or unlinked in a single-user app:
// ErrInvalidCredentials), else answers OutcomeNotLinked, setting the pending
// cookie on w (ErrPendingTooLarge), as a recovery does (OIDCStartRecover); a
// link or step-up commits only on p, the session it began on (another or
// none: ErrSessionRequired); a refused token is ErrNotAdmitted. A failed
// link or step-up whose flow opened answers its redirect, any other "".
func (s *Service) OIDCFinish(ctx context.Context, c Client, p access.Principal, w http.ResponseWriter, r *http.Request, cb access.OIDCCallback) (out OIDCOutcome, failureRedirect string, err error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return OIDCOutcome{}, "", err
	}
	flow, claims, err := set.Finish(w, r, s.authn.Cookie(), cb)
	var done oidcResult
	if err == nil {
		done, err = s.oidcComplete(ctx, rules, c, p, w, r, flow, claims)
	}
	if err == nil && (done.out.Kind == OutcomeNotLinked || done.out.Kind == OutcomeConfirmed) {
		err = s.issuePending(ctx, w, set.Binding, c.Presented, &done.pending, &rules.Rules)
	}
	if err != nil {
		return OIDCOutcome{}, failureTarget(flow), err
	}
	return done.out, "", nil
}

// failureTarget is where a failed callback of flow returns: a link's or a
// step-up's own redirect, a page of the session it began from; "" for a
// sign-in, an invite, a confirm or a recovery, and for the zero flow Finish
// answers before the flow cookie opened.
func failureTarget(flow wiring.OIDCFlow) string { //nolint:gocritic // hugeParam: the flow Finish returned, read once
	if flow.Intent == wiring.OIDCLink || flow.Intent == wiring.OIDCStepUp {
		return flow.Redirect
	}
	return ""
}

// oidcResult is what a callback's completion did: the outcome, and for
// OutcomeNotLinked and OutcomeConfirmed the pending link OIDCFinish seals
// into its cookie.
type oidcResult struct {
	pending pendingLink
	out     OIDCOutcome
}

// oidcComplete runs flow's intent for claims under r, the outcome carrying
// flow.Redirect; p, w and req are the callback's, for the session a link or
// step-up finishes on and the cookies a confirm uses.
func (s *Service) oidcComplete(ctx context.Context, r opRules, c Client, p access.Principal, w http.ResponseWriter, req *http.Request, flow wiring.OIDCFlow, claims wiring.OIDCClaims) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, the callback's Client, Principal, flow and claims
	admitted := r.OIDCAdmission.admit(claims) == nil
	var (
		done oidcResult
		err  error
	)
	switch flow.Intent {
	case wiring.OIDCSignIn:
		done, err = s.oidcSignIn(ctx, r, c, claims, admitted)
	case wiring.OIDCLink, wiring.OIDCStepUp:
		done.out, err = s.sessionCallback(ctx, &r, c, p, req, &flow, &claims, admitted)
	case wiring.OIDCInvite:
		done, err = s.oidcInvite(ctx, r, c, access.NewHash(string(flow.InviteHash)), claims, admitted)
	case wiring.OIDCConfirm:
		done, err = s.oidcConfirm(ctx, &r, c, w, req, &flow, &claims, admitted)
	case wiring.OIDCRecover:
		done, err = s.oidcRecover(ctx, r, c, claims, admitted)
	default:
		return oidcResult{}, fmt.Errorf("%w: unknown intent %q", access.ErrOIDCFlowInvalid, flow.Intent)
	}
	if err != nil {
		return oidcResult{}, err
	}
	done.out.Redirect = flow.Redirect
	return done, nil
}

// oidcRecover is a recovery callback for claims under r: a refused identity
// is ErrNotAdmitted, one linked to an account ErrOIDCIdentityTaken, and any
// other the pending identity, its proof forced by the flow and no creation
// offered.
func (s *Service) oidcRecover(ctx context.Context, r opRules, c Client, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and claims
	if !admitted {
		return oidcResult{}, s.refuseIdentity(ctx, c, claims.Identity)
	}
	_, linked, err := userByOIDC(ctx, s.store, claims.Identity)
	switch {
	case err != nil:
		return oidcResult{}, storeErr(err)
	case linked:
		return oidcResult{}, ErrOIDCIdentityTaken
	}
	link := pendingFor(claims, &r.Rules, s.now())
	link.Forced = true
	return oidcResult{out: OIDCOutcome{Kind: OutcomeNotLinked}, pending: link}, nil
}

// notAdmitted is the EventOIDCNotAdmitted entry of a refused token about
// userID, zero for an identity no account is linked to.
func (s *Service) notAdmitted(j *journal, userID int64, actor EventActor) {
	j.add(Event{Kind: EventOIDCNotAdmitted, At: s.now(), UserID: userID, Method: access.MethodOIDC, Actor: actor})
}

// signInResult is what one run of a sign-in's Update decided besides the
// user it signs in.
type signInResult struct {
	sync        []Event // syncRoleTo's
	pending     pendingLink
	created     bool
	multiFactor bool // Rules.proves under the Rules of the Update
}

// oidcSignIn signs in the user linked to claims.Identity, or provisions one,
// in one Update. With neither, the outcome is OutcomeNotLinked with the
// identity's pending link, offering a creation only when provisioning admits
// the identity but its name is taken.
func (s *Service) oidcSignIn(ctx context.Context, r opRules, c Client, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and claims
	if !admitted {
		return oidcResult{}, s.refuseIdentity(ctx, c, claims.Identity)
	}
	var res signInResult
	in, err := s.createSession(ctx, r, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: claims.AuthTime,
		in: func(tx Tx) (*access.User, error) {
			res = signInResult{}
			return s.oidcUserIn(ctx, tx, r, claims, &res)
		},
		fill: func(sess *access.Session) { sess.MultiFactor = res.multiFactor },
		announce: func(j *journal, u *access.User, sess *access.Session) {
			if res.created {
				announceCreated(j, u, sess)
			}
			j.add(res.sync...)
		},
	})
	switch {
	case err != nil:
		return oidcResult{}, s.deniedAtCommit(ctx, c, claims.Identity, err)
	case in.User == nil:
		return oidcResult{out: OIDCOutcome{Kind: OutcomeNotLinked}, pending: res.pending}, nil
	}
	return oidcResult{out: OIDCOutcome{Kind: OutcomeSignedIn, SignedIn: in}}, nil
}

// oidcUserIn is the user a sign-in signs in, read or created inside tx
// under the Rules read there (admittedIn): the user linked to the identity
// (disabled: ErrInvalidCredentials) with its role synced, else in a
// single-user app ErrInvalidCredentials, else a provisioned user, else nil
// with res.pending set from begun, the callback's Rules.
func (s *Service) oidcUserIn(ctx context.Context, tx Tx, begun opRules, claims wiring.OIDCClaims, res *signInResult) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and claims
	r, err := s.admittedIn(begun.oidc.Binding, admitsClaims(&claims))
	if err != nil {
		return nil, err
	}
	res.multiFactor = r.proves(claims)
	u, found, err := userByOIDC(ctx, tx, claims.Identity)
	switch {
	case err != nil:
		return nil, err
	case found && !u.Enabled:
		return nil, refuse(ErrInvalidCredentials)
	case found:
		return u, s.syncRoleIn(ctx, tx, r, u, claims, res)
	case s.singleUser:
		return nil, refuse(ErrInvalidCredentials)
	}
	res.pending = pendingFor(claims, &begun.Rules, s.now())
	if !r.Provisioning.Enabled {
		return nil, nil
	}
	role := r.Provisioning.role(claims)
	if refusal, err := s.provisionGate(ctx, tx, role); err != nil || refusal != nil {
		return nil, err
	}
	name, named := provisionName(claims)
	if named {
		fresh, createErr := s.provisionNamedIn(ctx, tx, &claims, name, role)
		switch {
		case createErr != nil:
			return nil, createErr
		case fresh != nil:
			res.created = true
			return fresh, nil
		}
		res.pending.Suggested = suggestedName(name)
	}
	res.pending.Offer = true
	return nil, nil
}

// provisionNamedIn creates, inside tx, the account provisioning gives claims
// under name; nil when name is taken.
func (s *Service) provisionNamedIn(ctx context.Context, tx Tx, claims *wiring.OIDCClaims, name string, role access.Role) (*access.User, error) {
	_, taken, err := userByName(ctx, tx, name)
	if err != nil || taken {
		return nil, err
	}
	fresh := s.newOIDCUser(name, role, claims.Identity)
	if createErr := tx.CreateUser(ctx, fresh); createErr != nil {
		return nil, createErr
	}
	return fresh, nil
}

// syncRoleIn re-applies Rules.Provisioning's role mapping to u inside tx
// when SyncRole applies to u, before the sign-in's own session is stored,
// keeping syncRoleTo's events in res.
func (s *Service) syncRoleIn(ctx context.Context, tx Tx, r opRules, u *access.User, claims wiring.OIDCClaims, res *signInResult) error { //nolint:gocritic // hugeParam: the operation's one Rules value and claims
	if !r.Provisioning.syncs(u) {
		return nil
	}
	var err error
	res.sync, err = s.syncRoleTo(ctx, tx, u, r.Provisioning.role(claims), "")
	return err
}

// syncRoleTo writes role to u inside tx when it differs, deleting every
// session of u but except, and answers EventRoleSynced naming them, then the
// invites withdrawInvites took back from a u above RoleUser; none when u
// already holds role.
func (s *Service) syncRoleTo(ctx context.Context, tx Tx, u *access.User, role access.Role, except string) ([]Event, error) {
	if role == u.Role {
		return nil, nil
	}
	was := u.Role
	u.Role, u.UpdatedAt = role, s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	ended, err := tx.DeleteUserSessions(ctx, u.ID, except)
	if err != nil {
		return nil, err
	}
	slices.Sort(ended)
	withdrawn, err := s.withdrawInvites(ctx, tx, was, EventActor{})
	if err != nil {
		return nil, err
	}
	return append([]Event{{Kind: EventRoleSynced, At: s.now(), UserID: u.ID, Role: role, SessionIDs: ended}}, withdrawn...), nil
}

// provisionName is the username provisioning gives claims, and false when
// usernameCandidate gives none or the username rule refuses it.
func provisionName(claims wiring.OIDCClaims) (string, bool) { //nolint:gocritic // hugeParam: the claims are plain data, passed as the caller holds them
	name, ok := usernameCandidate(claims)
	if !ok {
		return "", false
	}
	username, err := canonicalUsername(name)
	return username, err == nil
}

// usernameCandidate is the claim provisioning names an account after:
// preferred_username when present, else the email only when email_verified
// (OpenID Connect Core 1.0 §5.1). A refused preferred_username therefore
// never falls back to the email.
func usernameCandidate(claims wiring.OIDCClaims) (string, bool) { //nolint:gocritic // hugeParam: the claims are plain data, passed as the caller holds them
	switch {
	case claims.PreferredUsername != "":
		return claims.PreferredUsername, true
	case claims.EmailVerified && claims.Email != "":
		return claims.Email, true
	}
	return "", false
}

// suggestedName is name with the suffix "_2", trimmed to fit
// MaxUsernameLength; empty when that is no valid name. It reads no user,
// so the pending answer names nothing the store holds.
func suggestedName(name string) string {
	const suffix = "_2"
	base := []rune(name)
	base = base[:min(len(base), MaxUsernameLength-len(suffix))]
	candidate, err := canonicalUsername(string(base) + suffix)
	if err != nil {
		return ""
	}
	return candidate
}

// newOIDCUser is the account provisioning or an invite creates for id.
func (s *Service) newOIDCUser(username string, role access.Role, id access.OIDCIdentity) *access.User {
	now := s.now()
	return &access.User{
		Username: username, Role: role, OIDC: id, Enabled: true,
		WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now,
	}
}

// provisionGate is provisioning's checks on the rows tx reads, as a
// refusal: some user exists, so the first account always comes through
// setup (else ErrProvisioningDisabled), then the Policy allows OpCreateUser
// of role from the zero Actor with ViaProvisioning. err is a store error.
func (s *Service) provisionGate(ctx context.Context, tx Tx, role access.Role) (refusal, err error) {
	users, err := tx.ListUsers(ctx)
	switch {
	case err != nil:
		return nil, err
	case len(users) == 0:
		return ErrProvisioningDisabled, nil
	}
	return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaProvisioning, Role: role, Users: users}), nil
}

// pendingFor is claims' identity with the sign-in time its verified
// auth_time gives at now (proofTime), the claims r names and its
// display hints: the preferred_username as sent, and the email only when
// verified.
func pendingFor(claims wiring.OIDCClaims, r *Rules, now time.Time) pendingLink { //nolint:gocritic // hugeParam: the claims are plain data, passed as the caller holds them
	p := pendingLink{
		Issuer: claims.Identity.Issuer, Subject: claims.Identity.Subject, UsernameHint: claims.PreferredUsername,
		Claims: pendingClaimsOf(claims, r),
	}
	if claims.HasAuthTime {
		at := proofTime(claims.AuthTime, now).Unix()
		p.AuthTime = &at
	}
	if claims.EmailVerified {
		p.Email = claims.Email
	}
	return p
}

// CreatePendingOIDC creates an account named username for attempt, the
// identity in r's pending cookie, signs it in and clears the cookie on w,
// admitted as OIDCStart is, under the Rules at its commit. No cookie, one of
// another provider or browser session, or one lapsed by the commit is
// ErrNotFound, and claims OIDCAdmission refuses ErrNotAdmitted, both
// clearing it; another attempt is ErrNotFound with it kept. Undecidable
// claims are ErrConfirmRequired. It needs the callback's offer, Provisioning
// now and a stored user (ErrProvisioningDisabled), and asks the Policy.
func (s *Service) CreatePendingOIDC(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, attempt PendingAttempt, username string) (SignedIn, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return SignedIn{}, err
	}
	link, err := s.currentAttempt(w, r, &set, c.Presented, attempt)
	switch {
	case err != nil:
		return SignedIn{}, err
	case !link.canCreate(&rules.Rules):
		return SignedIn{}, ErrProvisioningDisabled
	}
	if admitErr := s.admitPending(ctx, c, &link, &rules.Rules); admitErr != nil {
		return SignedIn{}, s.endedPending(w, admitErr)
	}
	if _, roleErr := link.roleUnder(&rules.Rules); roleErr != nil {
		return SignedIn{}, roleErr
	}
	name, err := canonicalUsername(username)
	if err != nil {
		return SignedIn{}, err
	}
	var multiFactor bool
	in, err := s.createSession(ctx, rules, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: link.authTime(),
		in: func(tx Tx) (*access.User, error) {
			u, proven, inErr := s.createPendingIn(ctx, tx, rules.oidc.Binding, name, &link)
			multiFactor = proven
			return u, inErr
		},
		fill:     func(sess *access.Session) { sess.MultiFactor = multiFactor },
		announce: announceCreated,
	})
	if err = s.deniedAtCommit(ctx, c, link.identity(), err); err != nil {
		return SignedIn{}, s.endedPending(w, err)
	}
	s.clearPending(w)
	return in, nil
}

// createPendingIn is CreatePendingOIDC's offer inside tx: link's cookie
// unlapsed, the Rules at binding read there (admittedIn) deciding
// Provisioning, admission and the role, then the gates and the creation,
// answered with whether link's claims prove two factors under them.
func (s *Service) createPendingIn(ctx context.Context, tx Tx, binding []byte, name string, link *pendingLink) (*access.User, bool, error) {
	r, err := s.admittedIn(binding, link.admittedUnder)
	switch {
	case err != nil:
		return nil, false, err
	case !r.Provisioning.Enabled:
		return nil, false, refuse(ErrProvisioningDisabled)
	}
	role, err := link.roleUnder(&r.Rules)
	if err != nil {
		return nil, false, refuse(err)
	}
	if liveErr := s.pendingLiveIn(link); liveErr != nil {
		return nil, false, refuse(liveErr)
	}
	id := link.identity()
	refusal, err := s.provisionGate(ctx, tx, role)
	switch {
	case err != nil:
		return nil, false, err
	case refusal != nil:
		return nil, false, refuse(refusal)
	}
	if linkErr := identityFreeIn(ctx, tx, id); linkErr != nil {
		return nil, false, linkErr
	}
	if nameErr := nameFreeIn(ctx, tx, name); nameErr != nil {
		return nil, false, nameErr
	}
	fresh := s.newOIDCUser(name, role, id)
	if err := refusedBy(tx.CreateUser(ctx, fresh), ErrUsernameTaken); err != nil {
		return nil, false, err
	}
	return fresh, link.provesUnder(&r.Rules), nil
}

// flowSession is the session a refused link or step-up token is journalled
// under, inside tx: flow.SessionID must name a full session of flow.UserID
// that access.ValidateSession accepts under the Authenticator's Timeouts(),
// and the user must be enabled; else ErrSessionGone.
func (s *Service) flowSession(ctx context.Context, tx Tx, flow wiring.OIDCFlow) (*access.User, *access.Session, error) { //nolint:gocritic // hugeParam: the callback's flow
	u, found, err := tx.UserByID(ctx, flow.UserID)
	switch {
	case err != nil:
		return nil, nil, err
	case !found || !u.Enabled:
		return nil, nil, refuse(ErrSessionGone)
	}
	sessions, err := tx.SessionsByUserID(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(sessions, func(sess access.Session) bool { return sess.ID == flow.SessionID })
	if i < 0 || access.ValidateSession(&sessions[i], s.authn.Timeouts(), s.now()) != nil {
		return nil, nil, refuse(ErrSessionGone)
	}
	return u, &sessions[i], nil
}

// sessionActor is the actor of a callback's session, which no verifier
// produced: a principal Actor holding the user and session tx read, so a
// Policy sees the user it decides for, and IsSession is false on it.
func sessionActor(u *access.User, sess *access.Session) Actor {
	return As(access.Principal{User: u, Method: sess.AuthMethod, SessionID: sess.ID, AuthTime: sess.AuthTime, StepUpTime: sess.StepUpTime})
}

// LinkPendingOIDC links attempt, the identity in r's pending cookie, to
// p's own user (a secure full session within RecentAuth, no limiter) in one
// Update that decides on the Rules read there (linkPendingIn) and rotates
// p's session into Issued; only a commit clears the cookie on w. It answers
// ErrNotFound as CreatePendingOIDC does, a cookie set under another session
// than p's included, then linkPendingIn's refusals. A dormant link moves
// p's session onto MethodOIDC, AuthTime kept, and ends the user's other
// local sessions and pending sign-ins.
func (s *Service) LinkPendingOIDC(ctx context.Context, c Client, p access.Principal, w http.ResponseWriter, r *http.Request, attempt PendingAttempt) (Issued, Me, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, _, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return Issued{}, Me{}, err
	}
	if rules.oidcOff != nil {
		return Issued{}, Me{}, rules.oidcOff
	}
	link, err := s.currentAttempt(w, r, &rules.oidc, p.SessionTokenHash(), attempt)
	if err != nil {
		return Issued{}, Me{}, err
	}
	var (
		l        linked
		me       Me
		admitted bool
	)
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		var inErr error
		me, admitted, inErr = s.linkPendingIn(ctx, tx, j, rules.oidc.Binding, c, p, &link, &l)
		return inErr
	})
	switch {
	case err != nil:
		return Issued{}, Me{}, s.endedPending(w, err)
	case !admitted:
		return Issued{}, Me{}, s.endedPending(w, ErrNotAdmitted)
	}
	s.clearPending(w)
	s.dropDormant(&l)
	return Issued{Token: l.rot.token, Session: l.rot.session}, me, nil
}

// linkPendingIn is LinkPendingOIDC's Update under the Rules at binding read
// there: link's proof fresh (else ErrConfirmRequired), its cookie unlapsed
// (errPendingEnded) and its claims deciding admission (ErrConfirmRequired),
// p's session (ErrSessionGone) signed in within RecentAuth
// (access.ErrRecentAuthRequired), then, when admitted, the link into l (ErrAlreadyLinked, ErrOIDCIdentityTaken)
// and the view it answers; a refused identity is journalled instead and
// admitted is false.
func (s *Service) linkPendingIn(ctx context.Context, tx Tx, j *journal, binding []byte, c Client, p access.Principal, link *pendingLink, l *linked) (_ Me, admitted bool, _ error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, err := s.commitRules(binding)
	if err != nil {
		return Me{}, false, refuse(err)
	}
	if freshErr := s.requireFresh(link, &rules.Rules); freshErr != nil {
		return Me{}, false, refuse(freshErr)
	}
	if liveErr := s.pendingLiveIn(link); liveErr != nil {
		return Me{}, false, refuse(liveErr)
	}
	if admitted, err = link.admittedUnder(&rules.Rules); err != nil {
		return Me{}, false, refuse(err)
	}
	u, sess, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return Me{}, false, err
	}
	if !sessionRecent(sess, rules.RecentAuth, s.now()) {
		return Me{}, false, refuse(access.ErrRecentAuthRequired)
	}
	if !admitted {
		s.notAdmitted(j, u.ID, eventActor(As(p)))
		return Me{}, false, nil
	}
	if linkErr := s.linkIn(ctx, tx, As(p), u, linkSession{sess: sess, expect: p.SessionTokenHash()}, link.identity(), l); linkErr != nil {
		return Me{}, false, linkErr
	}
	me, err := s.meIn(ctx, tx, rules, c, u, p)
	if err != nil {
		return Me{}, false, err
	}
	s.addLinked(j, l)
	return me, true, nil
}

// linked is what a link's Update wrote besides the link: the rotated
// session and the sessions the stored mode then forbids, ended. dormant
// reports the link left the user's local methods dormant, so the caller
// drops the user's pending sign-ins once the Update commits.
type linked struct {
	actor    EventActor
	sessions []string
	rot      rotated
	userID   int64
	dormant  bool
}

// linkSession is the session a link rotates, as tx read it. expect is the
// RotateSession compare-and-swap (zero: by UserID and ID). at is the
// verified sign-in time of a link whose provider round trip forced a
// sign-in, so a rotation onto MethodOIDC moves AuthTime and StepUpTime to
// it; zero keeps both.
type linkSession struct {
	at     time.Time
	sess   *access.Session
	expect access.Hash
}

// linkIn links id to u inside tx and rotates ls's session. A user already
// linked is ErrAlreadyLinked, then an identity linked to another user
// ErrOIDCIdentityTaken. When the link leaves u's local methods dormant
// under the stored mode, the rotation moves the session onto MethodOIDC and
// endForbiddenSessions ends u's others.
func (s *Service) linkIn(ctx context.Context, tx Tx, actor Actor, u *access.User, ls linkSession, id access.OIDCIdentity, l *linked) error { //nolint:gocritic // hugeParam: the operation's Actor
	*l = linked{userID: u.ID, actor: eventActor(actor)}
	if !u.OIDC.IsZero() {
		return refuse(ErrAlreadyLinked)
	}
	_, taken, err := userByOIDC(ctx, tx, id)
	switch {
	case err != nil:
		return err
	case taken:
		return refuse(ErrOIDCIdentityTaken)
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return err
	}
	u.OIDC, u.UpdatedAt = id, s.now()
	if writeErr := tx.UpdateUser(ctx, u); writeErr != nil {
		return writeErr
	}
	if !mode.dormantFor(u) {
		l.rot, err = rotateSession(ctx, tx, ls.sess, ls.expect, "", time.Time{})
		return err
	}
	if l.rot, err = rotateSession(ctx, tx, ls.sess, ls.expect, access.MethodOIDC, ls.at); err != nil {
		return err
	}
	l.dormant = true
	l.sessions, err = endForbiddenSessions(ctx, tx, u)
	return err
}

// dropDormant drops the pending sign-ins of a user the committed link l
// left dormant.
func (s *Service) dropDormant(l *linked) {
	if l.dormant {
		s.pending.dropUser(l.userID)
	}
}

// addLinked adds a link's entries: EventOIDCLinked, then
// EventUserSessionsRevoked for the sessions it ended.
func (s *Service) addLinked(j *journal, l *linked) {
	j.add(Event{Kind: EventOIDCLinked, At: s.now(), UserID: l.userID, Actor: l.actor})
	s.addRevoked(j, l.userID, l.sessions, l.actor)
}

// UnlinkOIDC removes p's own user's OIDC link, for a full session within
// RecentAuth, in one Update: a user with no link is ErrNotFound, and a
// removal that leaves no method able to sign the user in now ErrLastMethod,
// both with nothing written.
func (s *Service) UnlinkOIDC(ctx context.Context, p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, _, err := s.beginRecentSession(p.Secure, p)
	if err != nil {
		return err
	}
	gone := credential{method: access.MethodOIDC}
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		u, userErr := ownUserIn(ctx, tx, p)
		if userErr != nil {
			return userErr
		}
		if heldErr := requireHeld(ctx, tx, u, gone); heldErr != nil {
			return heldErr
		}
		if guardErr := s.guardLastMethod(ctx, tx, r, u, gone); guardErr != nil {
			return guardErr
		}
		u.OIDC, u.UpdatedAt = access.OIDCIdentity{}, s.now()
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
		j.add(Event{Kind: EventOIDCUnlinked, At: s.now(), UserID: p.User.ID, Actor: eventActor(As(p))})
		return nil
	})
}

// AdminUnlinkOIDC removes userID's OIDC link for an admin principal, a
// ManageUsersScope key presenting its current secret (key_retiring) or an
// out-of-band actor, under Policy (OpUnlinkOIDC) and the owner protections,
// in one Update that also ends every session of the user. A key unlinks
// RoleUser targets only (admin_target). A refusal answers before existence;
// a missing or unlinked user is ErrNotFound, and an unlink that leaves the
// user no method able to sign in now ErrLastMethod, for every actor, both
// with nothing written. AdminRelinkOIDC replaces such a link.
func (s *Service) AdminUnlinkOIDC(ctx context.Context, a Actor, userID int64) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	if err != nil {
		return err
	}
	if admitErr := s.admitUserAdmin(r, a); admitErr != nil {
		return admitErr
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		target, targetErr := s.unlinkTargetIn(ctx, tx, j, r, a, userID)
		if targetErr != nil {
			return targetErr
		}
		if guardErr := s.guardLastMethod(ctx, tx, r, target, credential{method: access.MethodOIDC}); guardErr != nil {
			return guardErr
		}
		return s.unlinkWriteIn(ctx, tx, j, a, target)
	})
	if err == nil {
		s.pending.dropUser(userID)
	}
	return err
}

// unlinkWriteIn removes target's link and ends every session of it, each
// journalled.
func (s *Service) unlinkWriteIn(ctx context.Context, tx Tx, j *journal, a Actor, target *access.User) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	target.OIDC, target.UpdatedAt = access.OIDCIdentity{}, s.now()
	if err := tx.UpdateUser(ctx, target); err != nil {
		return err
	}
	sessions, err := tx.DeleteUserSessions(ctx, target.ID, "")
	if err != nil {
		return err
	}
	slices.Sort(sessions)
	actor := eventActor(a)
	j.add(Event{Kind: EventOIDCUnlinked, At: s.now(), UserID: target.ID, Actor: actor})
	s.addRevoked(j, target.ID, sessions, actor)
	return nil
}

// unlinkTargetIn is AdminUnlinkOIDC's authority inside tx: a key's current
// secret, since an unlink under SSOForLinked restores dormant methods, the
// Policy and the owner protections, then existence, the key's admin_target
// rule and a link to remove, returning the target.
func (s *Service) unlinkTargetIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	ua, err := s.userAdminIn(ctx, tx, j, r, OpUnlinkOIDC, a)
	if err != nil {
		return nil, err
	}
	p, _ := a.Principal()
	if keyErr := requireCurrentSecret(OpUnlinkOIDC, ua.key, p); keyErr != nil {
		return nil, keyErr
	}
	target, found, users, err := targetIn(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	if polErr := s.authorizeOwned(ctx, &Decision{Op: OpUnlinkOIDC, Actor: ua.actor, Target: target, Users: users}); polErr != nil {
		return nil, refuse(polErr)
	}
	if !found {
		return nil, refuse(ErrNotFound)
	}
	if ruleErr := ua.target(OpUnlinkOIDC, target.Role); ruleErr != nil {
		return nil, ruleErr
	}
	if target.OIDC.IsZero() {
		return nil, refuse(ErrNotFound)
	}
	return target, nil
}
