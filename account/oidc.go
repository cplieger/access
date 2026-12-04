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
	r, err := s.beginOver(plainRefused, c.Secure)
	if err != nil {
		return opRules{}, wiring.OIDCOps{}, err
	}
	set, on := r.oidcOps()
	if !on {
		return opRules{}, wiring.OIDCOps{}, ErrOIDCUnavailable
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

// OIDCStartLink begins linking a single sign-on identity to p's user from
// p's session, admitted as OIDCStartStepUp is and with p's session also
// signed in within RecentAuth (else access.ErrRecentAuthRequired) before
// ErrOIDCUnavailable. The callback links the identity the provider proves
// to that user while that session lives, and returns to redirect.
func (s *Service) OIDCStartLink(c Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, err := s.beginRecentSession(plainRefused, c.Secure && p.Secure, p)
	if err != nil {
		return "", err
	}
	return s.startSession(rules, p, w, r, wiring.OIDCBegin{Intent: wiring.OIDCLink, Redirect: redirect})
}

// OIDCStartStepUp begins re-proving p's session by its user's linked
// identity, which sets the flow cookie on w and answers the authorization
// URL; the callback returns to redirect. It answers ErrServiceClosed, then
// access.ErrHTTPSRequired unless c and p are both secure, then
// ErrSessionRequired unless p is a session, then ErrOIDCUnavailable while
// single sign-on is unwired or off, and charges no limiter.
func (s *Service) OIDCStartStepUp(c Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, err := s.beginOver(plainRefused, c.Secure && p.Secure)
	if err != nil {
		return "", err
	}
	if err := requireSession(p); err != nil {
		return "", err
	}
	return s.startSession(rules, p, w, r, wiring.OIDCBegin{Intent: wiring.OIDCStepUp, Redirect: redirect})
}

// startSession begins req bound to p's session and user once the start
// admitted p under rules.
func (s *Service) startSession(rules opRules, p access.Principal, w http.ResponseWriter, r *http.Request, req wiring.OIDCBegin) (string, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, the admitted Principal and the begin request, read once
	set, on := rules.oidcOps()
	if !on {
		return "", ErrOIDCUnavailable
	}
	req.SessionID, req.UserID = p.SessionID, p.User.ID
	return set.Begin(w, r, s.authn.Cookie(), req)
}

// AcceptInviteOIDCBegin begins an invite's acceptance by single sign-on
// from c, admitted as OIDCStart is and writing nothing to the store: the
// flow cookie it sets on w seals token's stored hash. An absent, unknown,
// expired, used or other-purpose token is access.ErrTokenInvalid before the
// Policy (OpCreateUser, ViaInvite, its Role). The callback asks both again,
// then creates the account linked, with the invite's role; a taken name
// commits nothing and gives OutcomeNotLinked holding the invite.
func (s *Service) AcceptInviteOIDCBegin(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, token access.Secret) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	_, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	invite, err := s.peekToken(ctx, token, access.PurposeInvite)
	if err != nil {
		return "", err
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Role: invite.Role}); err != nil {
		return "", err
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCInvite, InviteHash: []byte(tokenHash(token).Reveal())})
}

// OIDCFinish completes the callback cb on r, admitted as OIDCStart is: a
// sign-in signs in the linked or a provisioned user (disabled, or unlinked in
// a single-user app: ErrInvalidCredentials), else answers OutcomeNotLinked
// with the pending cookie set on w (ErrPendingTooLarge when it does not fit);
// a link within RecentAuth or a step-up needs the flow's live session
// (ErrSessionGone); an invite and a confirm answer as their begins say; a
// refused token is ErrNotAdmitted. A failed link or step-up whose flow opened
// answers its redirect, any other failure "".
func (s *Service) OIDCFinish(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, cb access.OIDCCallback) (out OIDCOutcome, failureRedirect string, err error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return OIDCOutcome{}, "", err
	}
	flow, claims, err := set.Finish(w, r, s.authn.Cookie(), cb)
	var done oidcResult
	if err == nil {
		done, err = s.oidcComplete(ctx, rules, c, w, r, flow, claims)
	}
	if err == nil && (done.out.Kind == OutcomeNotLinked || done.out.Kind == OutcomeConfirmed) {
		err = s.issuePending(ctx, w, c.Secure, set.Binding, &done, &rules.Rules)
	}
	if err != nil {
		return OIDCOutcome{}, failureTarget(flow), err
	}
	return done.out, "", nil
}

// failureTarget is where a failed callback of flow returns: a link's or a
// step-up's own redirect, a page of the session it began from; "" for a
// sign-in, an invite or a confirm, and for the zero flow Finish answers
// before the flow cookie opened.
func failureTarget(flow wiring.OIDCFlow) string { //nolint:gocritic // hugeParam: the flow Finish returned, read once
	if flow.Intent == wiring.OIDCLink || flow.Intent == wiring.OIDCStepUp {
		return flow.Redirect
	}
	return ""
}

// oidcResult is what a callback's completion did: the outcome, and for
// OutcomeNotLinked and OutcomeConfirmed the pending link OIDCFinish seals
// into its cookie; held is the attempt a confirm renews.
type oidcResult struct {
	held    *attemptRef
	pending pendingLink
	out     OIDCOutcome
}

// oidcComplete runs flow's intent for claims under r, the outcome carrying
// flow.Redirect; w and req are the callback's, for the pending cookie a
// confirm reads.
func (s *Service) oidcComplete(ctx context.Context, r opRules, c Client, w http.ResponseWriter, req *http.Request, flow wiring.OIDCFlow, claims wiring.OIDCClaims) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, the callback's Client, flow and claims
	admitted := r.OIDCAdmission.admit(claims) == nil
	var (
		done oidcResult
		err  error
	)
	switch flow.Intent {
	case wiring.OIDCSignIn:
		done, err = s.oidcSignIn(ctx, r, c, claims, admitted)
	case wiring.OIDCLink:
		done.out, err = s.oidcLink(ctx, r, c, flow, claims, admitted)
	case wiring.OIDCStepUp:
		done.out, err = s.oidcStepUp(ctx, c, flow, claims, admitted)
	case wiring.OIDCInvite:
		done, err = s.oidcInvite(ctx, r, c, access.NewHash(string(flow.InviteHash)), claims, admitted)
	case wiring.OIDCConfirm:
		done, err = s.oidcConfirm(ctx, &r, c, w, req, &flow, &claims, admitted)
	default:
		return oidcResult{}, fmt.Errorf("%w: unknown intent %q", access.ErrOIDCFlowInvalid, flow.Intent)
	}
	if err != nil {
		return oidcResult{}, err
	}
	done.out.Redirect = flow.Redirect
	return done, nil
}

// notAdmitted is the EventOIDCNotAdmitted entry of a refused token about
// userID, zero for an identity no account is linked to.
func (s *Service) notAdmitted(j *journal, userID int64, actor EventActor) {
	j.add(Event{Kind: EventOIDCNotAdmitted, At: s.now(), UserID: userID, Method: access.MethodOIDC, Actor: actor})
}

// signInResult is what one run of a sign-in's Update decided besides the
// user it signs in.
type signInResult struct {
	sync    *Event // EventRoleSynced or EventRoleSyncSkipped
	pending pendingLink
	created bool
}

// oidcSignIn signs in the user linked to claims.Identity, or provisions one,
// in one Update. With neither, the outcome is OutcomeNotLinked with the
// identity's pending link, offering a creation only when provisioning admits
// the identity but its name is taken.
func (s *Service) oidcSignIn(ctx context.Context, r opRules, c Client, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and claims
	if !admitted {
		return oidcResult{}, s.refuseSignIn(ctx, c, claims.Identity, &attemptRef{key: attemptKey(r.oidc.Binding, claims.Identity.Subject)})
	}
	var res signInResult
	in, err := s.createSession(ctx, r, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: claims.AuthTime,
		in: func(tx Tx) (*access.User, error) {
			res = signInResult{}
			return s.oidcUserIn(ctx, tx, r, claims, &res)
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			if res.created {
				announceCreated(j, u, sess)
			}
			if res.sync != nil {
				j.add(*res.sync)
			}
		},
	})
	switch {
	case err != nil:
		return oidcResult{}, err
	case in.User == nil:
		return oidcResult{out: OIDCOutcome{Kind: OutcomeNotLinked}, pending: res.pending}, nil
	}
	return oidcResult{out: OIDCOutcome{Kind: OutcomeSignedIn, SignedIn: in}}, nil
}

// refuseSignIn answers a sign-in token OIDCAdmission refused: the answers
// that come before admission (a disabled linked user, an unlinked identity
// in a single-user app: ErrInvalidCredentials), else ErrNotAdmitted after
// ending the identity's attempt a and journalling it.
func (s *Service) refuseSignIn(ctx context.Context, c Client, id access.OIDCIdentity, a *attemptRef) error { //nolint:gocritic // hugeParam: the callback's Client
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		u, found, err := userByOIDC(ctx, tx, id)
		switch {
		case err != nil:
			return err
		case found && !u.Enabled, !found && s.singleUser:
			return refuse(ErrInvalidCredentials)
		}
		if err := a.endIn(ctx, tx); err != nil {
			return err
		}
		switch {
		case found:
			s.notAdmitted(j, u.ID, EventActor{})
		default:
			s.notAdmitted(j, 0, EventActor{})
		}
		return nil
	})
	if err != nil {
		return err
	}
	return ErrNotAdmitted
}

// oidcUserIn is the user a sign-in signs in, read or created inside tx: the
// user linked to the identity (disabled: ErrInvalidCredentials) with its
// role synced, else in a single-user app ErrInvalidCredentials, else a
// provisioned user, else nil with res.pending set.
func (s *Service) oidcUserIn(ctx context.Context, tx Tx, r opRules, claims wiring.OIDCClaims, res *signInResult) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and claims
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
	res.pending = pendingFor(claims, &r.Rules, s.now())
	if !r.Provisioning.Enabled {
		return nil, nil
	}
	role, _ := r.Provisioning.role(claims)
	if refusal, err := s.provisionGate(ctx, tx, role); err != nil || refusal != nil {
		return nil, err
	}
	name, named := provisionName(claims)
	if named {
		fresh, createErr := s.provisionNamedIn(ctx, tx, &r, &claims, name, role)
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
// under name, ending the identity's pending attempt; nil when name is taken.
func (s *Service) provisionNamedIn(ctx context.Context, tx Tx, r *opRules, claims *wiring.OIDCClaims, name string, role access.Role) (*access.User, error) {
	_, taken, err := tx.UserByUsername(ctx, name)
	if err != nil || taken {
		return nil, err
	}
	fresh := s.newOIDCUser(name, role, claims.Identity)
	if createErr := s.createUser(ctx, tx, fresh, tx.CreateUser); createErr != nil {
		return nil, createErr
	}
	return fresh, tx.DeletePendingAttempt(ctx, attemptKey(r.oidc.Binding, claims.Identity.Subject))
}

// syncRoleIn re-applies Rules.Provisioning's role mapping to u inside tx
// when SyncRole applies to u: a changed role is written, every session of u
// is deleted before the sign-in's own is stored, and EventRoleSynced naming
// them is kept in res; an unreadable RoleClaim changes nothing and keeps
// EventRoleSyncSkipped.
func (s *Service) syncRoleIn(ctx context.Context, tx Tx, r opRules, u *access.User, claims wiring.OIDCClaims, res *signInResult) error { //nolint:gocritic // hugeParam: the operation's one Rules value and claims
	if !r.Provisioning.syncs(u) {
		return nil
	}
	role, readable := r.Provisioning.role(claims)
	switch {
	case !readable:
		res.sync = &Event{Kind: EventRoleSyncSkipped, At: s.now(), UserID: u.ID, Role: u.Role}
		return nil
	case role == u.Role:
		return nil
	}
	u.Role, u.UpdatedAt = role, s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	ended, err := tx.DeleteUserSessions(ctx, u.ID, "")
	if err != nil {
		return err
	}
	slices.Sort(ended)
	res.sync = &Event{Kind: EventRoleSynced, At: s.now(), UserID: u.ID, Role: role, SessionIDs: ended}
	return nil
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
// auth_time gives at now (providerSignInTime), the claims r names and its
// display hints: the preferred_username as sent, and the email only when
// verified.
func pendingFor(claims wiring.OIDCClaims, r *Rules, now time.Time) pendingLink { //nolint:gocritic // hugeParam: the claims are plain data, passed as the caller holds them
	p := pendingLink{
		Issuer: claims.Identity.Issuer, Subject: claims.Identity.Subject, UsernameHint: claims.PreferredUsername,
		Claims: pendingClaimsOf(claims, r),
	}
	if claims.HasAuthTime {
		at := providerSignInTime(claims.AuthTime, now).Unix()
		p.AuthTime = &at
	}
	if claims.EmailVerified {
		p.Email = claims.Email
	}
	return p
}

// CreatePendingOIDC creates an account named username for the identity in
// r's pending cookie and signs it in, admitted as OIDCStart is, under the
// Rules as they stand; only a creation clears the cookie on w. No cookie, or
// another provider's (cleared), is ErrNotFound. OIDCAdmission and the role
// mapping read the carried claims (ErrNotAdmitted, or ErrConfirmRequired
// when they cannot decide). An invite needs its record (access.ErrTokenInvalid)
// and gives its role; an offer needs Provisioning and a stored user
// (ErrProvisioningDisabled). Each asks the Policy; one Update checks the rest.
func (s *Service) CreatePendingOIDC(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, username string) (SignedIn, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return SignedIn{}, err
	}
	link, err := s.currentPending(w, r, c.Secure, &set)
	switch {
	case err != nil:
		return SignedIn{}, err
	case link.Invite == "" && (!link.Offer || !rules.Provisioning.Enabled):
		return SignedIn{}, ErrProvisioningDisabled
	}
	if admitErr := s.admitPending(ctx, c, &link, &rules.Rules); admitErr != nil {
		return SignedIn{}, s.endedPending(w, c.Secure, admitErr)
	}
	var role access.Role
	if link.Invite == "" {
		if role, err = link.roleUnder(&rules.Rules); err != nil {
			return SignedIn{}, err
		}
	}
	name, err := canonicalUsername(username)
	if err != nil {
		return SignedIn{}, err
	}
	var in SignedIn
	if link.Invite != "" {
		in, err = s.createPendingInvite(ctx, rules, c, &link, name)
	} else {
		in, err = s.createSession(ctx, rules, c, &sessionOp{
			method:   access.MethodOIDC,
			authTime: link.authTime(),
			in: func(tx Tx) (*access.User, error) {
				return s.createPendingIn(ctx, tx, name, role, &link)
			},
			announce: announceCreated,
		})
	}
	if err != nil {
		return SignedIn{}, s.endedPending(w, c.Secure, err)
	}
	s.clearPending(w, c.Secure)
	return in, nil
}

// createPendingIn is CreatePendingOIDC's gates and creation inside tx,
// which consumes link's attempt.
func (s *Service) createPendingIn(ctx context.Context, tx Tx, name string, role access.Role, link *pendingLink) (*access.User, error) {
	a, id := link.attempt(), link.identity()
	if err := a.liveIn(ctx, tx); err != nil {
		return nil, err
	}
	refusal, err := s.provisionGate(ctx, tx, role)
	switch {
	case err != nil:
		return nil, err
	case refusal != nil:
		return nil, refuse(refusal)
	}
	if linkErr := identityFreeIn(ctx, tx, id); linkErr != nil {
		return nil, linkErr
	}
	_, taken, err := tx.UserByUsername(ctx, name)
	switch {
	case err != nil:
		return nil, err
	case taken:
		return nil, refuse(ErrUsernameTaken)
	}
	fresh := s.newOIDCUser(name, role, id)
	if err := s.createUser(ctx, tx, fresh, tx.CreateUser, ErrUsernameTaken); err != nil {
		return nil, err
	}
	return fresh, a.endIn(ctx, tx)
}

// oidcLink links claims' identity to flow's user in one Update: the session
// check, then flow.BeganAt within r.RecentAuth (else
// access.ErrRecentAuthRequired), then admission, then linkIn, rotating the
// session by (UserID, ID) to the verified auth_time, from c's address.
func (s *Service) oidcLink(ctx context.Context, r opRules, c Client, flow wiring.OIDCFlow, claims wiring.OIDCClaims, admitted bool) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client, flow and claims
	var l linked
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		u, sess, err := s.flowSession(ctx, tx, flow)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		now := s.now()
		if flow.BeganAt.Before(now.Add(-r.RecentAuth)) || flow.BeganAt.After(now) {
			return refuse(access.ErrRecentAuthRequired)
		}
		if !admitted {
			s.notAdmitted(j, u.ID, eventActor(sessionActor(u, sess)))
			return nil
		}
		ls := linkSession{sess: sess, at: providerSignInTime(claims.AuthTime, now)}
		if err := s.linkIn(ctx, tx, sessionActor(u, sess), u, ls, claims.Identity, &l); err != nil {
			return err
		}
		if err := tx.DeletePendingAttempt(ctx, attemptKey(r.oidc.Binding, claims.Identity.Subject)); err != nil {
			return err
		}
		s.addLinked(j, &l)
		return nil
	})
	switch {
	case err != nil:
		return OIDCOutcome{}, err
	case !admitted:
		return OIDCOutcome{}, ErrNotAdmitted
	}
	s.dropDormant(&l)
	return OIDCOutcome{Kind: OutcomeLinked, Issued: Issued{Token: l.rot.token, Session: l.rot.session}}, nil
}

// oidcStepUp re-proves flow's user by its linked identity in one Update:
// the session check, claims' identity equal to the user's non-zero link
// (else ErrInvalidCredentials), admission, then a rotation by (UserID, ID)
// to MethodOIDC and the verified auth_time, with a device cookie that keeps
// the ID of c.Device when that is valid for the user.
func (s *Service) oidcStepUp(ctx context.Context, c Client, flow wiring.OIDCFlow, claims wiring.OIDCClaims, admitted bool) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the callback's Client, flow and claims
	var (
		user *access.User
		rot  rotated
	)
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		u, sess, err := s.flowSession(ctx, tx, flow)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		if u.OIDC.IsZero() || u.OIDC != claims.Identity {
			return refuse(ErrInvalidCredentials)
		}
		if !admitted {
			s.notAdmitted(j, u.ID, eventActor(sessionActor(u, sess)))
			return nil
		}
		user = u
		now := s.now()
		if rot, err = rotateSession(ctx, tx, sess, access.Hash{}, access.MethodOIDC, providerSignInTime(claims.AuthTime, now)); err != nil {
			return err
		}
		actor := EventActor{SessionID: rot.session.ID, UserID: u.ID}
		j.add(Event{Kind: EventSteppedUp, At: now, UserID: u.ID, Method: access.MethodOIDC, SessionIDs: []string{rot.session.ID}, Actor: actor})
		return nil
	})
	switch {
	case err != nil:
		return OIDCOutcome{}, err
	case !admitted:
		return OIDCOutcome{}, ErrNotAdmitted
	}
	device := s.deviceCookie(user.Username, c)
	return OIDCOutcome{Kind: OutcomeSteppedUp, Issued: Issued{Token: rot.token, DeviceCookie: device, Session: rot.session}}, nil
}

// flowSession is the session check of a link or step-up callback, inside
// tx: flow.SessionID must name a full session of flow.UserID that
// access.ValidateSession accepts under the Authenticator's Timeouts(), which
// its verifier enforces, and the user must be enabled; else ErrSessionGone.
// SessionsByUserID returns idle-expired sessions until the sweep, so
// without ValidateSession a step-up would revive one.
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
	return As(access.Principal{User: u, Method: sess.AuthMethod, SessionID: sess.ID, AuthTime: sess.AuthTime})
}

// LinkPendingOIDC links the identity in r's pending cookie to p's own user
// (a secure full session within RecentAuth, no limiter) in one Update that
// re-reads the user, rotates p's session into Issued and reads Me; only a
// commit clears the cookie on w. It answers ErrNotFound as CreatePendingOIDC
// does, ErrConfirmRequired for a stale proof or claims that cannot decide
// OIDCAdmission, then ErrSessionGone, ErrNotAdmitted, ErrAlreadyLinked,
// ErrOIDCIdentityTaken. A dormant link moves p's session onto MethodOIDC,
// AuthTime kept, and ends the user's other local sessions and pending sign-ins.
func (s *Service) LinkPendingOIDC(ctx context.Context, p access.Principal, w http.ResponseWriter, r *http.Request) (Issued, Me, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	rules, err := s.beginRecentSession(plainRefused, p.Secure, p)
	if err != nil {
		return Issued{}, Me{}, err
	}
	if !rules.oidcOn {
		return Issued{}, Me{}, ErrOIDCUnavailable
	}
	link, err := s.currentPending(w, r, p.Secure, &rules.oidc)
	if err != nil {
		return Issued{}, Me{}, err
	}
	if freshErr := s.requireFresh(&link, &rules.Rules); freshErr != nil {
		return Issued{}, Me{}, freshErr
	}
	if !link.boundTo(ConfirmLink, boundDigest(ConfirmLink, p.User.ID, p.SessionID)) {
		return Issued{}, Me{}, ErrConfirmRequired
	}
	admitted, err := link.admittedUnder(&rules.Rules)
	if err != nil {
		return Issued{}, Me{}, err
	}
	var (
		l  linked
		me Me
	)
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		var inErr error
		me, inErr = s.linkPendingIn(ctx, tx, j, &rules, p, &link, admitted, &l)
		return inErr
	})
	switch {
	case err != nil:
		return Issued{}, Me{}, s.endedPending(w, p.Secure, err)
	case !admitted:
		return Issued{}, Me{}, s.endedPending(w, p.Secure, ErrNotAdmitted)
	}
	s.clearPending(w, p.Secure)
	s.dropDormant(&l)
	return Issued{Token: l.rot.token, Session: l.rot.session}, me, nil
}

// linkPendingIn is LinkPendingOIDC's Update: p's session, link's attempt
// consumed, then, when admitted, the link into l and the view it answers;
// a refused identity is journalled instead.
func (s *Service) linkPendingIn(ctx context.Context, tx Tx, j *journal, rules *opRules, p access.Principal, link *pendingLink, admitted bool, l *linked) (Me, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	u, sess, err := ownSessionIn(ctx, tx, p)
	if err != nil {
		return Me{}, err
	}
	if consumeErr := link.attempt().consumeIn(ctx, tx); consumeErr != nil {
		return Me{}, consumeErr
	}
	if !admitted {
		s.notAdmitted(j, u.ID, eventActor(As(p)))
		return Me{}, nil
	}
	if linkErr := s.linkIn(ctx, tx, As(p), u, linkSession{sess: sess, expect: p.SessionTokenHash()}, link.identity(), l); linkErr != nil {
		return Me{}, linkErr
	}
	me, err := s.meIn(ctx, tx, *rules, u, p)
	if err != nil {
		return Me{}, err
	}
	s.addLinked(j, l)
	return me, nil
}

// ownSessionIn is p's own enabled user and its session, as tx reads them;
// a disabled user is ErrSessionGone.
func ownSessionIn(ctx context.Context, tx Tx, p access.Principal) (*access.User, *access.Session, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	u, err := ownUserIn(ctx, tx, p)
	switch {
	case err != nil:
		return nil, nil, err
	case !u.Enabled:
		return nil, nil, refuse(ErrSessionGone)
	}
	sess, err := principalSession(ctx, tx, p, u.ID)
	if err != nil {
		return nil, nil, err
	}
	return u, sess, nil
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
// sign-in, so a rotation onto MethodOIDC moves AuthTime to it; zero keeps
// AuthTime.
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
	_, taken, err := tx.UserByOIDC(ctx, id)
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
	r, err := s.beginRecentSession(plainAllowed, p.Secure, p)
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
// a missing or unlinked user is ErrNotFound. No last-method guard applies:
// a link to a lost or reassigned provider account goes even when nothing
// else remains.
func (s *Service) AdminUnlinkOIDC(ctx context.Context, a Actor, userID int64) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.begin()
	if err != nil {
		return err
	}
	if admitErr := s.admitUserAdmin(r, a); admitErr != nil {
		return admitErr
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		target, targetErr := s.unlinkTargetIn(ctx, tx, j, a, userID)
		if targetErr != nil {
			return targetErr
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
func (s *Service) unlinkTargetIn(ctx context.Context, tx Tx, j *journal, a Actor, userID int64) (*access.User, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	ua, err := s.userAdminIn(ctx, tx, j, OpUnlinkOIDC, a)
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
