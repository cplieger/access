package account

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// The continuation cookie's seal purpose and lifetime: long enough for the
// page the callback lands on to call OIDCContinue, no longer.
const (
	continuePurpose  = "oidc-continue"
	continueLifetime = 2 * time.Minute
)

// sessionDigest is what a link or step-up flow seals of the session it
// began on: a SHA-256 over its stored token hash.
func sessionDigest(h access.Hash) []byte {
	d := sha256.Sum256([]byte("oidc-session;" + h.Reveal()))
	return d[:]
}

// ownsSession reports whether p is the session a flow began on: its user,
// its ID and the token it was begun with.
func ownsSession(p access.Principal, userID int64, sessionID string, digest []byte) bool { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	return p.IsSession() && p.User != nil && p.User.ID == userID && p.SessionID == sessionID &&
		subtle.ConstantTimeCompare(sessionDigest(p.SessionTokenHash()), digest) == 1
}

// sessionProof is a verified link or step-up waiting for its commit: the
// flow's intent, user and session, the proven identity and its sign-in
// time (providerSignInTime of the verified auth_time); admits decides
// OIDCAdmission under the Rules the commit reads.
type sessionProof struct {
	at        time.Time
	admits    func(*Rules) (bool, error)
	identity  access.OIDCIdentity
	sessionID string
	intent    wiring.OIDCIntent
	userID    int64
}

// continuation is the continuation cookie's sealed payload: a sessionProof
// with the provider binding and the admission print its callback decided
// under. The identity's issuer is the binding's.
type continuation struct {
	At        time.Time         `json:"at"`
	Intent    wiring.OIDCIntent `json:"intent"`
	Subject   string            `json:"sub"`
	SessionID string            `json:"sid"`
	Digest    []byte            `json:"digest"`
	Binding   []byte            `json:"binding"`
	Admit     []byte            `json:"admit"`
	UserID    int64             `json:"uid"`
}

// continueCookie is the continuation cookie's config, derived from the
// session cookie's.
func (s *Service) continueCookie() access.CookieConfig {
	return s.authn.Cookie().Derive("oidc_continue", http.SameSiteLaxMode)
}

// sessionCallback answers a link or step-up callback for claims under r. A
// request presenting another session than the flow's is ErrSessionRequired,
// then a token OIDCAdmission refuses is journalled and ErrNotAdmitted.
// Under the flow's own session the link or step-up commits here. With no
// session cookie (a SameSite=Strict one stays behind on the provider's
// cross-site return) the proof is sealed into the continuation cookie on w
// and the outcome is OutcomeContinue; with one that does not verify,
// ErrSessionGone. Only the commit writes a link or a session.
func (s *Service) sessionCallback(ctx context.Context, r *opRules, c Client, p access.Principal, w http.ResponseWriter, req *http.Request, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the callback's Client and Principal
	own := ownsSession(p, flow.UserID, flow.SessionID, flow.SessionDigest)
	switch {
	case p.IsSession() && !own:
		return OIDCOutcome{}, ErrSessionRequired
	case !admitted:
		return OIDCOutcome{}, s.refuseSessionFlow(ctx, c, flow)
	}
	proof := sessionProof{
		at: providerSignInTime(claims.AuthTime, s.now()), admits: admitsClaims(claims), identity: claims.Identity,
		sessionID: flow.SessionID, intent: flow.Intent, userID: flow.UserID,
	}
	session := s.authn.Cookie()
	switch {
	case own:
		return s.commitSessionProof(ctx, r, c, p.SessionTokenHash(), &proof)
	case session.ReadCookie(req, c.Secure) != "":
		return OIDCOutcome{}, ErrSessionGone
	}
	if err := s.sealContinue(w, c.Secure, r, &proof, flow.SessionDigest); err != nil {
		return OIDCOutcome{}, err
	}
	return OIDCOutcome{Kind: OutcomeContinue}, nil
}

// refuseSessionFlow journals the refused token of flow, a link or step-up,
// as its session's, and answers ErrNotAdmitted; a session gone since the
// begin is ErrSessionGone.
func (s *Service) refuseSessionFlow(ctx context.Context, c Client, flow *wiring.OIDCFlow) error { //nolint:gocritic // hugeParam: the callback's Client
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		u, sess, err := s.flowSession(ctx, tx, *flow)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		s.notAdmitted(j, u.ID, eventActor(sessionActor(u, sess)))
		return nil
	})
	if err != nil {
		return err
	}
	return ErrNotAdmitted
}

// sealContinue sets the continuation cookie for proof, of the session
// whose sessionDigest is digest, on w for a request secure as secure.
func (s *Service) sealContinue(w http.ResponseWriter, secure bool, r *opRules, proof *sessionProof, digest []byte) error {
	payload, err := json.Marshal(continuation{
		At: proof.at, Intent: proof.intent, Subject: proof.identity.Subject, SessionID: proof.sessionID,
		Digest: digest, Binding: r.oidc.Binding, Admit: admitPrint(&r.OIDCAdmission), UserID: proof.userID,
	})
	if err != nil {
		return err
	}
	sealed, err := s.pendingSealer.Seal(continuePurpose, payload, s.now().Add(continueLifetime))
	if err != nil {
		return err
	}
	cfg := s.continueCookie()
	cfg.SetCookie(w, secure, sealed, int(continueLifetime/time.Second))
	return nil
}

// openContinue is the continuation r's cookie seals, false when there is
// none, it does not open or it lapsed.
func (s *Service) openContinue(r *http.Request, secure bool) (continuation, bool) {
	cfg := s.continueCookie()
	sealed := cfg.ReadCookie(r, secure)
	if sealed == "" {
		return continuation{}, false
	}
	payload, err := s.pendingSealer.Open(continuePurpose, sealed, s.now())
	if err != nil {
		return continuation{}, false
	}
	var cont continuation
	if err := json.Unmarshal(payload, &cont); err != nil || cont.Subject == "" {
		return continuation{}, false
	}
	return cont, true
}

// OIDCContinue finishes the link or step-up whose callback OIDCFinish
// answered OutcomeContinue, from the continuation cookie in r, admitted as
// OIDCStart is; past admission the cookie is cleared on w. No cookie that
// opens within its 2 minutes, one sealed for another provider binding, or
// one whose admission rule changed since its callback is ErrNotFound. p
// must be the session the flow began on, with the token it began with,
// else ErrSessionRequired. The commit answers as the callback's would:
// OutcomeLinked or OutcomeSteppedUp with the rotated session, or the
// link's and the step-up's refusals.
func (s *Service) OIDCContinue(ctx context.Context, c Client, p access.Principal, w http.ResponseWriter, r *http.Request) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return OIDCOutcome{}, err
	}
	cont, ok := s.openContinue(r, c.Secure)
	cfg := s.continueCookie()
	cfg.ClearCookie(w, c.Secure)
	switch {
	case !ok, !bytes.Equal(cont.Binding, set.Binding), !bytes.Equal(cont.Admit, admitPrint(&rules.OIDCAdmission)):
		return OIDCOutcome{}, ErrNotFound
	case !ownsSession(p, cont.UserID, cont.SessionID, cont.Digest):
		return OIDCOutcome{}, ErrSessionRequired
	}
	proof := sessionProof{
		at: cont.At, admits: cont.admits, identity: access.OIDCIdentity{Issuer: set.Issuer, Subject: cont.Subject},
		sessionID: cont.SessionID, intent: cont.Intent, userID: cont.UserID,
	}
	return s.commitSessionProof(ctx, &rules, c, p.SessionTokenHash(), &proof)
}

// admits is a continuation's admission at its commit: the rule its callback
// decided under, else ErrNotFound.
func (cont *continuation) admits(r *Rules) (bool, error) {
	if !bytes.Equal(cont.Admit, admitPrint(&r.OIDCAdmission)) {
		return false, ErrNotFound
	}
	return true, nil
}

// commitSessionProof commits proof under r on the session stored under
// hash. An identity the commit's Rules no longer admit is journalled as
// refuseSessionFlow does and ErrNotAdmitted.
func (s *Service) commitSessionProof(ctx context.Context, r *opRules, c Client, hash access.Hash, proof *sessionProof) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the request's Client
	var (
		out OIDCOutcome
		err error
	)
	if proof.intent == wiring.OIDCStepUp {
		out, err = s.commitStepUp(ctx, r, c, hash, proof)
	} else {
		out, err = s.commitLink(ctx, r, c, hash, proof)
	}
	if errors.Is(err, errDeniedAtCommit) {
		return OIDCOutcome{}, s.refuseSessionFlow(ctx, c, &wiring.OIDCFlow{UserID: proof.userID, SessionID: proof.sessionID})
	}
	return out, err
}

// proofSession is proof's user, enabled, and its session as tx reads it
// under hash, which access.ValidateSession accepts; else ErrSessionGone.
// SessionsByUserID returns idle-expired sessions until the sweep, so
// without ValidateSession a step-up would revive one.
func (s *Service) proofSession(ctx context.Context, tx Tx, proof *sessionProof, hash access.Hash) (*access.User, *access.Session, error) {
	u, found, err := tx.UserByID(ctx, proof.userID)
	switch {
	case err != nil:
		return nil, nil, err
	case !found || !u.Enabled:
		return nil, nil, refuse(ErrSessionGone)
	}
	sess, found, err := tx.SessionByHash(ctx, hash)
	switch {
	case err != nil:
		return nil, nil, err
	case !found || sess.ID != proof.sessionID || sess.UserID != u.ID || access.ValidateSession(sess, s.authn.Timeouts(), s.now()) != nil:
		return nil, nil, refuse(ErrSessionGone)
	}
	return u, sess, nil
}

// commitLink links proof's identity to its user in one Update under the
// Rules read there (admittedIn): the session check, then the session's own
// sign-in within RecentAuth (else access.ErrRecentAuthRequired), then
// linkIn, rotating the session by hash to proof's sign-in time, from c's
// address.
func (s *Service) commitLink(ctx context.Context, begun *opRules, c Client, hash access.Hash, proof *sessionProof) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the request's Client
	var l linked
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		r, err := s.admittedIn(begun.oidc.Binding, proof.admits)
		if err != nil {
			return err
		}
		u, sess, err := s.proofSession(ctx, tx, proof, hash)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		if now := s.now(); sess.AuthTime.Before(now.Add(-r.RecentAuth)) || sess.AuthTime.After(now) {
			return refuse(access.ErrRecentAuthRequired)
		}
		ls := linkSession{sess: sess, expect: hash, at: proof.at}
		if err := s.linkIn(ctx, tx, sessionActor(u, sess), u, ls, proof.identity, &l); err != nil {
			return err
		}
		if err := tx.DeletePendingAttempt(ctx, attemptKey(r.oidc.Binding, proof.identity.Subject)); err != nil {
			return err
		}
		s.addLinked(j, &l)
		return nil
	})
	if err != nil {
		return OIDCOutcome{}, err
	}
	s.dropDormant(&l)
	return OIDCOutcome{Kind: OutcomeLinked, Issued: Issued{Token: l.rot.token, Session: l.rot.session}}, nil
}

// commitStepUp re-proves proof's user by its linked identity in one
// Update, admitted under the Rules read there (admittedIn): the session
// check, the identity equal to the user's non-zero link (else
// ErrInvalidCredentials), then a rotation by hash to MethodOIDC and proof's
// sign-in time, with a device cookie that keeps the ID of c.Device when that
// is valid for the user.
func (s *Service) commitStepUp(ctx context.Context, begun *opRules, c Client, hash access.Hash, proof *sessionProof) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the request's Client
	var (
		user *access.User
		rot  rotated
	)
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		if _, err := s.admittedIn(begun.oidc.Binding, proof.admits); err != nil {
			return err
		}
		u, sess, err := s.proofSession(ctx, tx, proof, hash)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		if u.OIDC.IsZero() || u.OIDC != proof.identity {
			return refuse(ErrInvalidCredentials)
		}
		user = u
		if rot, err = rotateSession(ctx, tx, sess, hash, access.MethodOIDC, proof.at); err != nil {
			return err
		}
		actor := EventActor{SessionID: rot.session.ID, UserID: u.ID}
		j.add(Event{Kind: EventSteppedUp, At: s.now(), UserID: u.ID, Method: access.MethodOIDC, SessionIDs: []string{rot.session.ID}, Actor: actor})
		return nil
	})
	if err != nil {
		return OIDCOutcome{}, err
	}
	device := s.deviceCookie(user.Username, c)
	return OIDCOutcome{Kind: OutcomeSteppedUp, Issued: Issued{Token: rot.token, DeviceCookie: device, Session: rot.session}}, nil
}
