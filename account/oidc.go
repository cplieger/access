package account

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// admitOIDC is an anonymous single sign-on operation's head, as OIDCStart
// says, answering the operation's Rules and the one provider it runs on.
func (s *Service) admitOIDC(c Client) (opRules, wiring.OIDCOps, error) {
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
func (s *Service) OIDCStart(c Client, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	return s.beginOIDC(&rules.Rules, set, w, r, wiring.OIDCBegin{Intent: wiring.OIDCSignIn, Redirect: redirect, TrustedDevice: c.TrustedDevice})
}

// beginOIDC begins req at set, naming the claims rules read, so the provider
// is asked for them.
func (s *Service) beginOIDC(rules *Rules, set wiring.OIDCOps, w http.ResponseWriter, r *http.Request, req wiring.OIDCBegin) (string, error) {
	req.Claims = pendingClaimNames(rules)
	return set.Begin(w, r, s.authn.Cookie(), req)
}

// OIDCStartRecover begins a recovery from c, admitted as OIDCStart is: the
// provider signs the person in again, and the callback holds the identity
// as the pending one for LinkPendingOIDCByAdmin, never provisioning an
// account or signing anyone in, whatever Rules.Provisioning says. An
// identity linked to an account is ErrOIDCIdentityTaken there.
func (s *Service) OIDCStartRecover(c Client, w http.ResponseWriter, r *http.Request) (string, error) {
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	return s.beginOIDC(&rules.Rules, set, w, r, wiring.OIDCBegin{Intent: wiring.OIDCRecover, TrustedDevice: c.TrustedDevice})
}

// OIDCStartLink begins linking a single sign-on identity to p's user from
// p's session, which sets the flow cookie on w and answers the authorization
// URL. It answers ErrServiceClosed, then access.ErrHTTPSRequired unless c and
// p are both secure, then ErrSessionRequired unless p is a session, then
// access.ErrRecentAuthRequired unless it signed in within RecentAuth, then
// ErrOIDCUnavailable, and charges no limiter. The callback holds the
// identity the provider proves as the session's pending one and returns to
// redirect: PendingOIDC shows it, and LinkPendingOIDC links it.
func (s *Service) OIDCStartLink(c Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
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
func (s *Service) OIDCStartStepUp(c Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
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
func (s *Service) startSession(rules opRules, p access.Principal, w http.ResponseWriter, r *http.Request, req wiring.OIDCBegin) (string, error) {
	set, err := rules.oidcOps()
	if err != nil {
		return "", err
	}
	req.SessionID, req.UserID, req.SessionDigest = p.SessionID, p.User.ID, sessionDigest(p.SessionTokenHash())
	return s.beginOIDC(&rules.Rules, set, w, r, req)
}

// AcceptInviteOIDCBegin begins an invite's acceptance by single sign-on
// from c, admitted as OIDCStart is and writing nothing to the store: the
// flow cookie it sets on w seals token's stored hash. The invite is read
// (inviteAuthorized: access.ErrTokenInvalid for one that cannot create its
// account) and the Policy asked before the flow begins. The callback asks
// both again, then creates the account the invite names, linked, with its
// role.
func (s *Service) AcceptInviteOIDCBegin(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, token masked.Secret) (string, error) {
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return "", err
	}
	if err := s.inviteAuthorized(ctx, tokenHash(token)); err != nil {
		return "", err
	}
	return s.beginOIDC(&rules.Rules, set, w, r, wiring.OIDCBegin{Intent: wiring.OIDCInvite, InviteHash: []byte(tokenHash(token).Reveal()), TrustedDevice: c.TrustedDevice})
}

// OIDCFinish completes the callback cb on r, admitted as OIDCStart is; p is
// what r's credential verified as, zero for none. A sign-in signs in the
// linked or a provisioned user (disabled, or unlinked in a single-user app:
// ErrInvalidCredentials), else answers OutcomeNotLinked, setting the pending
// cookie on w (ErrPendingTooLarge), as a recovery does (OIDCStartRecover); a
// link, which sets that cookie too, or a step-up finishes only on p, the
// session it began on (another or none: ErrSessionRequired); a refused token is ErrNotAdmitted. A failed
// link or step-up whose flow opened answers its redirect, any other "".
func (s *Service) OIDCFinish(ctx context.Context, c Client, p access.Principal, w http.ResponseWriter, r *http.Request, cb access.OIDCCallback) (out OIDCOutcome, failureRedirect string, err error) {
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return OIDCOutcome{}, "", err
	}
	flow, claims, err := set.Finish(w, r, s.authn.Cookie(), cb, pendingClaimNames(&rules.Rules))
	c.TrustedDevice = flow.TrustedDevice // the callback is a link the provider sends, with no word of the page's
	var done oidcResult
	if err == nil {
		done, err = s.oidcComplete(ctx, rules, c, p, w, r, flow, claims)
	}
	if err == nil && done.pending.backs() {
		done.pending.TrustedDevice = c.TrustedDevice
		s.asks.hold(claims.Identity, claims.Key, s.now(), s.now().Add(pendingLinkLifetime))
		err = s.issuePending(ctx, w, set.Binding, c.Presented, &done.pending, &rules.Rules)
	}
	if err != nil {
		return OIDCOutcome{}, failureTarget(flow), err
	}
	if set.WantKey != nil && s.keyless(ctx, &done.out) {
		set.WantKey(w, s.authn.Cookie())
	}
	return done.out, "", nil
}

// keyless reports whether out signed somebody in about whom nobody can ask later.
func (s *Service) keyless(ctx context.Context, out *OIDCOutcome) bool {
	id := out.Issued.Session.UserID
	if out.SignedIn.User != nil {
		id = out.SignedIn.User.ID
	}
	if id == 0 {
		return false
	}
	rec, found, err := lookup(ctx, s, func(tx Tx) (ProviderCheck, bool, error) { return tx.ProviderCheckByUserID(ctx, id) })
	return err == nil && found && rec.Key == ""
}

// failureTarget is where a failed callback of flow returns: a link's or a
// step-up's own redirect, a page of the session it began from; "" for a
// sign-in, an invite, a confirm or a recovery, and for the zero flow Finish
// answers before the flow cookie opened.
func failureTarget(flow wiring.OIDCFlow) string {
	if flow.Intent == wiring.OIDCLink || flow.Intent == wiring.OIDCStepUp {
		return flow.Redirect
	}
	return ""
}

// oidcResult is what a callback's completion did: the outcome, and for
// OutcomeNotLinked, OutcomeLink and OutcomeConfirmed the pending link OIDCFinish seals
// into its cookie.
type oidcResult struct {
	pending pendingLink
	out     OIDCOutcome
}

// oidcComplete runs flow's intent for claims under r, the outcome carrying
// flow.Redirect; p, w and req are the callback's, for the session a link or
// step-up finishes on and the cookies a confirm uses.
func (s *Service) oidcComplete(ctx context.Context, r opRules, c Client, p access.Principal, w http.ResponseWriter, req *http.Request, flow wiring.OIDCFlow, claims wiring.OIDCClaims) (oidcResult, error) {
	s.warnMissingClaims(&r.Rules, claims)
	admitted := r.OIDCAdmission.admit(claims) == nil
	var (
		done oidcResult
		err  error
	)
	switch flow.Intent {
	case wiring.OIDCSignIn:
		done, err = s.oidcSignIn(ctx, r, c, claims, admitted)
	case wiring.OIDCLink, wiring.OIDCStepUp:
		done, err = s.sessionCallback(ctx, &r, c, p, req, &flow, &claims, admitted)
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

// warnMissingClaims logs, at most once a minute, the claims that
// decide who may sign in, or as what, and that the provider did not state.
func (s *Service) warnMissingClaims(r *Rules, claims wiring.OIDCClaims) {
	var missing []string
	for _, name := range []string{r.OIDCAdmission.Claim, r.Provisioning.claim()} {
		if _, sent := claims.Strings[name]; name != "" && !sent && !slices.Contains(missing, name) {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		s.sometimes(context.Background(), slog.LevelWarn, "access.oidc.claim_missing", "claims", missing, "detail", "a rule reads a claim that the provider does not state; if it is missing for everybody, check that the app asks for its scope and that the provider allows it to this client")
	}
}

// oidcRecover is a recovery callback for claims under r: a refused identity
// is ErrNotAdmitted, one linked to an account ErrOIDCIdentityTaken, and any
// other the pending identity, its proof forced by the flow and no creation
// offered.
func (s *Service) oidcRecover(ctx context.Context, r opRules, c Client, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) {
	if !admitted {
		return oidcResult{}, s.refuseIdentity(ctx, c, claims.Identity)
	}
	if err := s.view(ctx, func(tx Tx) error { return identityFreeIn(ctx, tx, claims.Identity) }); err != nil {
		return oidcResult{}, err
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
	sync    []Event // syncRightsTo's
	pending pendingLink
	created bool
}

// oidcSignIn signs in the user linked to claims.Identity, or provisions one,
// in one Update. With neither, the outcome is OutcomeNotLinked with the
// identity's pending link, offering a creation only when provisioning admits
// the identity but its name is taken.
func (s *Service) oidcSignIn(ctx context.Context, r opRules, c Client, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) {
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
	s.askSoon(ctx, &r, in.User.ID)
	return oidcResult{out: OIDCOutcome{Kind: OutcomeSignedIn, SignedIn: in}}, nil
}

// oidcUserIn is the user a sign-in signs in, read or created inside tx
// under the Rules read there (admittedIn): the user linked to the identity
// (disabled: ErrInvalidCredentials) with its role synced, else in a
// single-user app ErrInvalidCredentials, else a provisioned user, else nil
// with res.pending set from begun, the callback's Rules.
func (s *Service) oidcUserIn(ctx context.Context, tx Tx, begun opRules, claims wiring.OIDCClaims, res *signInResult) (*access.User, error) {
	r, err := s.admittedIn(ctx, tx, begun.oidc.Binding, admitsClaims(&claims))
	if err != nil {
		return nil, err
	}
	u, found, err := userByOIDC(ctx, tx, claims.Identity)
	switch {
	case err != nil:
		return nil, err
	case found && !u.Enabled:
		return nil, refuse(ErrInvalidCredentials)
	case found:
		if nameErr := s.renameLinkIn(ctx, tx, u, linkName(claims)); nameErr != nil {
			return nil, nameErr
		}
		if seenErr := s.seenIn(ctx, tx, u, claims.Key); seenErr != nil {
			return nil, seenErr
		}
		return u, s.syncRightsIn(ctx, tx, r, u, claims, res)
	case s.singleUser:
		return nil, refuse(ErrInvalidCredentials)
	}
	res.pending = pendingFor(claims, &begun.Rules, s.now())
	if !r.Provisioning.Enabled {
		return nil, nil
	}
	given := r.Provisioning.mapped(claims)
	rights := s.orderPeoplesRights(given)
	if refusal, err := s.provisionGate(ctx, tx, given); err != nil || refusal != nil {
		return nil, err
	}
	name, named := provisionName(claims)
	if named {
		fresh, createErr := s.provisionNamedIn(ctx, tx, &claims, name, rights)
		switch {
		case createErr != nil:
			return nil, createErr
		case fresh != nil:
			res.created = true
			return fresh, s.seenIn(ctx, tx, fresh, claims.Key)
		}
		res.pending.Suggested = suggestedName(name)
	}
	res.pending.Offer = true
	return nil, nil
}

// provisionNamedIn creates, inside tx, the account provisioning gives claims
// under name; nil when name is taken.
func (s *Service) provisionNamedIn(ctx context.Context, tx Tx, claims *wiring.OIDCClaims, name string, rights []string) (*access.User, error) {
	_, taken, err := userByName(ctx, tx, name)
	if err != nil || taken {
		return nil, err
	}
	fresh := s.newOIDCUser(name, rights, claims.Identity, linkName(*claims))
	if createErr := tx.CreateUser(ctx, fresh); createErr != nil {
		return nil, createErr
	}
	return fresh, nil
}

// syncRightsIn applies Rules.Provisioning's mapping again to u inside tx when
// SyncRights applies to u, before the sign-in's own session is stored, keeping
// syncRightsTo's events in res.
func (s *Service) syncRightsIn(ctx context.Context, tx Tx, r opRules, u *access.User, claims wiring.OIDCClaims, res *signInResult) error {
	if !r.Provisioning.syncs(u) {
		return nil
	}
	var err error
	res.sync, err = s.syncRightsTo(ctx, tx, u, s.orderPeoplesRights(r.Provisioning.mapped(claims)), "")
	return err
}

// syncRightsTo writes rights to u inside tx when they differ and answers
// EventRightsSynced. Giving or taking access.RightUsers ends u's recoveries and
// every session of u but except, as an admin's change does, and taking it the
// invites withdrawInvites takes back; the event names the sessions.
func (s *Service) syncRightsTo(ctx context.Context, tx Tx, u *access.User, rights []string, except string) ([]Event, error) {
	added, removed := changedRights(u.Rights, rights)
	if len(added)+len(removed) == 0 {
		return nil, nil
	}
	managed := s.manages(u)
	u.Rights, u.UpdatedAt = rights, s.now()
	moved := managed != s.manages(u)
	if moved {
		endRecoveries(u)
	}
	if err := tx.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	synced := Event{Kind: EventRightsSynced, At: s.now(), UserID: u.ID, Added: added, Removed: removed}
	if !moved {
		return []Event{synced}, nil
	}
	ended, err := tx.DeleteUserSessions(ctx, u.ID, except)
	if err != nil {
		return nil, err
	}
	slices.Sort(ended)
	synced.SessionIDs = ended
	if !managed {
		return []Event{synced}, nil
	}
	withdrawn, err := s.withdrawInvites(ctx, tx, u.ID, EventActor{})
	return append([]Event{synced}, withdrawn...), err
}

// provisionName is the username provisioning gives claims, and false when
// usernameCandidate gives none or its rule refuses it: an email is an
// address, a preferred_username need not be one.
func provisionName(claims wiring.OIDCClaims) (string, bool) {
	name, email := usernameCandidate(claims)
	rule := canonicalUsername
	if email {
		rule = canonicalAddress
	}
	username, err := rule(name)
	return username, err == nil
}

// usernameCandidate is what provisioning names an account after: the email
// when it is verified, else the preferred_username (OpenID Connect Core 1.0
// §5.1), which a person can often edit and proves no address. It
// reports whether it is the email.
func usernameCandidate(claims wiring.OIDCClaims) (name string, email bool) {
	if claims.EmailVerified && claims.Email != "" {
		return claims.Email, true
	}
	return claims.PreferredUsername, false
}

// linkName is what a page shows of claims' identity: usernameCandidate as
// access.NormalizeDisplayName allows it, else empty. It names nobody to the
// app: a person can choose the name another has, so nothing is found, compared
// or allowed by it.
func linkName(claims wiring.OIDCClaims) string {
	name, _ := usernameCandidate(claims)
	shown, err := access.NormalizeDisplayName(name, MaxUsernameLength)
	if err != nil {
		return ""
	}
	return shown
}

// setLink links u to id, called name at the provider, or with the zero
// identity ends its link.
func (s *Service) setLink(u *access.User, id access.OIDCIdentity, name string) {
	u.OIDC, u.OIDCName, u.UpdatedAt, u.Away = id, name, s.now(), ""
}

// renameLinkIn keeps name, what a sign-in's token calls u's identity now. A
// token without one leaves the last.
func (s *Service) renameLinkIn(ctx context.Context, tx Tx, u *access.User, name string) error {
	if name == "" || name == u.OIDCName {
		return nil
	}
	s.setLink(u, u.OIDC, name)
	return tx.UpdateUser(ctx, u)
}

// suggestedName is an address beside name, which is taken: "+2" before its
// "@", which many providers deliver to the same mailbox; empty when name is no
// address or leaves no room. It reads no user, so the pending answer names
// nothing the store holds.
func suggestedName(name string) string {
	local, host, _ := strings.Cut(name, "@")
	candidate, err := canonicalAddress(local + "+2@" + host)
	if err != nil {
		return ""
	}
	return candidate
}

// newOIDCUser is the account provisioning or an invite creates for id, called
// linked at the provider.
func (s *Service) newOIDCUser(username string, rights []string, id access.OIDCIdentity, linked string) *access.User {
	now := s.now()
	return &access.User{
		Username: username, Rights: rights, OIDC: id, OIDCName: linked, Enabled: true,
		WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now,
	}
}

// provisionGate is provisioning's checks on the rows tx reads, as a
// refusal: the app is set up (toSetUp), so the first account always comes
// through setup, and one of given, what the rules give the account, is in the app's
// list (else ErrProvisioningDisabled), then the Policy allows OpCreateUser
// of those from the zero Actor with ViaProvisioning. err is a store error.
func (s *Service) provisionGate(ctx context.Context, tx Tx, given []string) (refusal, err error) {
	open, err := s.toSetUp(ctx, tx)
	if err != nil {
		return nil, err
	}
	if open || s.noneLeft(given) {
		return ErrProvisioningDisabled, nil
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaProvisioning, Rights: s.orderPeoplesRights(given), Users: users}), nil
}

// pendingFor is claims' identity with the sign-in time its verified
// auth_time gives at now (proofTime), the claims r names and, for display,
// its name (linkName).
func pendingFor(claims wiring.OIDCClaims, r *Rules, now time.Time) pendingLink {
	p := pendingLink{
		Issuer: claims.Identity.Issuer, Subject: claims.Identity.Subject, UsernameHint: linkName(claims),
		Claims: pendingClaimsOf(claims, r),
	}
	if claims.HasAuthTime {
		at := proofTime(claims.AuthTime, now).Unix()
		p.AuthTime = &at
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
func (s *Service) CreatePendingOIDC(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, attempt PendingAttempt, username string) (SignedIn, error) {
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
	if _, rightsErr := link.rightsUnder(&rules.Rules); rightsErr != nil {
		return SignedIn{}, rightsErr
	}
	name, err := canonicalAddress(username)
	if err != nil {
		return SignedIn{}, err
	}
	c = link.keepTrust(c)
	in, err := s.createSession(ctx, rules, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: link.authTime(),
		in: func(tx Tx) (*access.User, error) {
			return s.createPendingIn(ctx, tx, rules.oidc.Binding, name, &link)
		},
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
// Provisioning, admission and the rights, then the gates and the creation.
func (s *Service) createPendingIn(ctx context.Context, tx Tx, binding []byte, name string, link *pendingLink) (*access.User, error) {
	r, err := s.admittedIn(ctx, tx, binding, link.admittedUnder)
	switch {
	case err != nil:
		return nil, err
	case !r.Provisioning.Enabled:
		return nil, refuse(ErrProvisioningDisabled)
	}
	mapped, err := link.rightsUnder(&r.Rules)
	if err != nil {
		return nil, refuse(err)
	}
	rights := s.orderPeoplesRights(mapped)
	if liveErr := s.pendingLiveIn(link); liveErr != nil {
		return nil, refuse(liveErr)
	}
	id := link.identity()
	refusal, err := s.provisionGate(ctx, tx, mapped)
	switch {
	case err != nil:
		return nil, err
	case refusal != nil:
		return nil, refuse(refusal)
	}
	if linkErr := identityFreeIn(ctx, tx, id); linkErr != nil {
		return nil, linkErr
	}
	if nameErr := nameFreeIn(ctx, tx, name); nameErr != nil {
		return nil, nameErr
	}
	fresh := s.newOIDCUser(name, rights, id, link.UsernameHint)
	if err := refusedBy(tx.CreateUser(ctx, fresh), ErrUsernameTaken); err != nil {
		return nil, err
	}
	return fresh, s.seenIn(ctx, tx, fresh, wiring.OIDCKey{})
}

// flowSession is the session a refused link or step-up token is journalled
// under, inside tx: flow.SessionID must name a full session of flow.UserID
// that access.ValidateSession accepts under the Authenticator's Timeouts(),
// and the user must be enabled; else ErrSessionGone.
func (s *Service) flowSession(ctx context.Context, tx Tx, flow wiring.OIDCFlow) (*access.User, *access.Session, error) {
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
// p's session into Issued, which Me.Current describes; only a commit clears
// the cookie on w. It answers
// ErrNotFound as CreatePendingOIDC does, a cookie set under another session
// than p's included, then linkPendingIn's refusals. A dormant link moves
// p's session onto MethodOIDC, signed in when the provider signed the person
// in, and ends the user's other local sessions and pending sign-ins.
func (s *Service) LinkPendingOIDC(ctx context.Context, c Client, p access.Principal, w http.ResponseWriter, r *http.Request, attempt PendingAttempt) (Issued, Me, error) {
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
	limits := sessionCaps(ctx, &rules, c, access.MethodOIDC)
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		var inErr error
		me, admitted, inErr = s.linkPendingIn(ctx, tx, j, rules.oidc.Binding, c, p, &link, limits, &l)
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
func (s *Service) linkPendingIn(ctx context.Context, tx Tx, j *journal, binding []byte, c Client, p access.Principal, link *pendingLink, limits caps, l *linked) (_ Me, admitted bool, _ error) {
	rules, err := s.commitRules(ctx, tx, binding)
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
	if linkErr := s.linkIn(ctx, tx, As(p), u, linkSession{sess: sess, expect: p.SessionTokenHash(), proven: link.authTime(), caps: limits}, link, l); linkErr != nil {
		return Me{}, false, linkErr
	}
	me, err := s.meIn(ctx, tx, rules, c, u, p)
	if err != nil {
		return Me{}, false, err
	}
	me.Current = s.currentOf(&l.rot.session)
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
// RotateSession compare-and-swap (zero: by UserID and ID). proven is the
// verified sign-in at the provider behind the link: a rotation onto MethodOIDC
// moves AuthTime and StepUpTime to it. caps are MethodOIDC's, for that
// rotation, and count from it too.
type linkSession struct {
	proven time.Time
	sess   *access.Session
	expect access.Hash
	caps   caps
}

// linkableIn refuses a link of id to u: a user already linked is
// ErrAlreadyLinked, then an identity linked to another user
// ErrOIDCIdentityTaken.
func linkableIn(ctx context.Context, tx Tx, u *access.User, id access.OIDCIdentity) error {
	if !u.OIDC.IsZero() {
		return refuse(ErrAlreadyLinked)
	}
	return identityFreeIn(ctx, tx, id)
}

// linkIn links link's identity to u inside tx and rotates ls's session, after
// linkableIn. When the link leaves u's local methods dormant
// under the stored mode, the rotation moves the session onto MethodOIDC and
// endForbiddenSessions ends u's others.
func (s *Service) linkIn(ctx context.Context, tx Tx, actor Actor, u *access.User, ls linkSession, link *pendingLink, l *linked) error {
	*l = linked{userID: u.ID, actor: eventActor(actor)}
	if err := linkableIn(ctx, tx, u, link.identity()); err != nil {
		return err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return err
	}
	s.setLink(u, link.identity(), link.UsernameHint)
	endGrants(u)
	if writeErr := cmp.Or(tx.UpdateUser(ctx, u), s.seenIn(ctx, tx, u, wiring.OIDCKey{})); writeErr != nil {
		return writeErr
	}
	if !mode.dormantFor(u) {
		l.rot, err = rotateSession(ctx, tx, ls.sess, ls.expect, "", time.Time{})
		return err
	}
	if l.rot, err = rotateSession(ctx, tx, ls.caps.onto(ls.sess, ls.proven), ls.expect, access.MethodOIDC, ls.proven); err != nil {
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
// both with nothing written, as is a p no longer live, ErrSessionGone.
func (s *Service) UnlinkOIDC(ctx context.Context, p access.Principal) error {
	r, _, err := s.beginRecentSession(p.Secure, p)
	if err != nil {
		return err
	}
	gone := credential{method: access.MethodOIDC}
	return s.change(ctx, by(As(p)).within(s.recentAuth, r), func(tx Tx, j *journal) error {
		u, userErr := ownUserIn(ctx, tx, p)
		if userErr != nil {
			return userErr
		}
		if heldErr := requireHeld(ctx, tx, u, gone); heldErr != nil {
			return heldErr
		}
		if guardErr := s.guardUnlinkIn(ctx, tx, u); guardErr != nil {
			return guardErr
		}
		s.setLink(u, access.OIDCIdentity{}, "")
		endGrants(u)
		if err := cmp.Or(tx.UpdateUser(ctx, u), tx.DeleteProviderCheck(ctx, u.ID)); err != nil {
			return err
		}
		j.add(Event{Kind: EventOIDCUnlinked, At: s.now(), UserID: p.User.ID, Actor: eventActor(As(p))})
		return nil
	})
}

// AdminUnlinkOIDC removes userID's OIDC link for an admin principal, a
// key with access.RightUsers presenting its current secret (key_retiring) or an
// out-of-band actor, under Policy (OpUnlinkOIDC) and the owner protections,
// in one Update that also ends every session of the user and the invites they
// issued (endInvitesIn). A key unlinks
// somebody who manages users is an owner's session's to unlink (admin_target).
// A refusal answers before existence;
// a missing or unlinked user is ErrNotFound, and an unlink that leaves the
// user no method able to sign in now ErrLastMethod, for every actor, both
// with nothing written. AdminRelinkOIDC replaces such a link.
func (s *Service) AdminUnlinkOIDC(ctx context.Context, a Actor, userID int64) error {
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
		if guardErr := s.guardUnlinkIn(ctx, tx, target); guardErr != nil {
			return guardErr
		}
		if writeErr := s.unlinkWriteIn(ctx, tx, j, a, target); writeErr != nil {
			return writeErr
		}
		return s.endInvitesIn(ctx, tx, j, target.ID, eventActor(a))
	})
	if err == nil {
		s.pending.dropUser(userID)
	}
	return err
}

// guardUnlinkIn is guardLastMethod for u's link, inside the unlink's Update.
func (s *Service) guardUnlinkIn(ctx context.Context, tx Tx, u *access.User) error {
	r, err := s.rulesNowIn(ctx, tx)
	if err != nil {
		return err
	}
	return s.guardLastMethod(ctx, tx, r, u, credential{method: access.MethodOIDC})
}

// unlink takes u's link off. What rests, since the provider lets u in no more, goes on
// resting until they have signed in again (backIn, seenIn). The caller writes u.
func (s *Service) unlink(ctx context.Context, tx Tx, u *access.User) error {
	r, err := s.loadRulesIn(ctx, tx)
	if err != nil {
		return err
	}
	rests, err := restsIn(ctx, tx, &r, u)
	if err != nil {
		return err
	}
	why := u.Away
	s.setLink(u, access.OIDCIdentity{}, "")
	if rests {
		u.Away = why
	}
	return nil
}

// backIn ends the rest of what u has, whom unlink took off the provider, once they have
// signed in by another way.
func backIn(ctx context.Context, tx Tx, u *access.User) error {
	if u.Away == "" || !u.OIDC.IsZero() {
		return nil
	}
	u.Away = ""
	return tx.UpdateUser(ctx, u)
}

// unlinkWriteIn removes target's link and ends every session of it, each
// journalled.
func (s *Service) unlinkWriteIn(ctx context.Context, tx Tx, j *journal, a Actor, target *access.User) error {
	if err := s.unlink(ctx, tx, target); err != nil {
		return err
	}
	endGrants(target)
	if err := cmp.Or(tx.UpdateUser(ctx, target), tx.DeleteProviderCheck(ctx, target.ID)); err != nil {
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
func (s *Service) unlinkTargetIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64) (*access.User, error) {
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
	if target.OIDC.IsZero() {
		return nil, refuse(ErrNotFound)
	}
	return target, nil
}
