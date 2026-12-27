package account

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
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
// flow's intent, user and session, the verified claims and their sign-in
// time (proofTime of the verified auth_time).
type sessionProof struct {
	at        time.Time
	claims    *wiring.OIDCClaims
	sessionID string
	intent    wiring.OIDCIntent
	userID    int64
}

// sessionCallback answers a link or step-up callback for claims under r,
// committing only under p, the flow's own session. A request with no
// session cookie or another session is ErrSessionRequired, before
// admission is read; then a token OIDCAdmission refuses is journalled and
// ErrNotAdmitted, and a session cookie that does not verify is
// ErrSessionGone.
func (s *Service) sessionCallback(ctx context.Context, r *opRules, c Client, p access.Principal, req *http.Request, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the callback's Client and Principal
	own := ownsSession(p, flow.UserID, flow.SessionID, flow.SessionDigest)
	session := s.authn.Cookie()
	switch {
	case !own && (p.IsSession() || session.ReadCookie(req) == ""):
		return OIDCOutcome{}, ErrSessionRequired
	case !admitted:
		return OIDCOutcome{}, s.refuseSessionFlow(ctx, c, flow)
	case !own:
		return OIDCOutcome{}, ErrSessionGone
	}
	proof := sessionProof{
		at: proofTime(claims.AuthTime, s.now()), claims: claims,
		sessionID: flow.SessionID, intent: flow.Intent, userID: flow.UserID,
	}
	return s.commitSessionProof(ctx, r, c, p.SessionTokenHash(), &proof)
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
	sess, found, err := sessionByHash(ctx, tx, hash)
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
		r, err := s.admittedIn(begun.oidc.Binding, admitsClaims(proof.claims))
		if err != nil {
			return err
		}
		u, sess, err := s.proofSession(ctx, tx, proof, hash)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		if !sessionRecent(sess, r.RecentAuth, s.now()) {
			return refuse(access.ErrRecentAuthRequired)
		}
		ls := linkSession{sess: sess, expect: hash, at: proof.at}
		if err := s.linkIn(ctx, tx, sessionActor(u, sess), u, ls, proof.claims.Identity, &l); err != nil {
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
// ErrInvalidCredentials), the role synced where SyncRole applies, ending
// the user's other sessions on a change, then a rotation by hash to
// MethodOIDC and proof's sign-in time, with a device cookie that keeps the
// ID of c.Device when that is valid for the user.
func (s *Service) commitStepUp(ctx context.Context, begun *opRules, c Client, hash access.Hash, proof *sessionProof) (OIDCOutcome, error) { //nolint:gocritic // hugeParam: the request's Client
	var (
		user *access.User
		rot  rotated
	)
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		r, err := s.admittedIn(begun.oidc.Binding, admitsClaims(proof.claims))
		if err != nil {
			return err
		}
		u, sess, err := s.proofSession(ctx, tx, proof, hash)
		if err != nil {
			return err
		}
		j.actorSession(sess)
		if u.OIDC.IsZero() || u.OIDC != proof.claims.Identity {
			return refuse(ErrInvalidCredentials)
		}
		if syncErr := s.stepUpSyncIn(ctx, tx, j, &r.Provisioning, u, sess.ID, proof.claims); syncErr != nil {
			return syncErr
		}
		user = u
		if rot, err = rotateSession(ctx, tx, sess, hash, access.MethodOIDC, proof.at); err != nil {
			return err
		}
		actor := EventActor{SessionID: rot.session.ID, UserID: u.ID}
		j.lead(Event{Kind: EventSteppedUp, At: s.now(), UserID: u.ID, Method: access.MethodOIDC, SessionIDs: []string{rot.session.ID}, Actor: actor})
		return nil
	})
	if err != nil {
		return OIDCOutcome{}, err
	}
	device := s.deviceCookie(user.Username, c)
	return OIDCOutcome{Kind: OutcomeSteppedUp, Issued: Issued{Token: rot.token, DeviceCookie: device, Session: rot.session}}, nil
}

// stepUpSyncIn syncs u's role to p's mapping of claims inside tx where p's
// SyncRole applies to u, ending every other session of u than stepped on a
// change, and journals it in j.
func (s *Service) stepUpSyncIn(ctx context.Context, tx Tx, j *journal, p *Provisioning, u *access.User, stepped string, claims *wiring.OIDCClaims) error {
	if !p.syncs(u) {
		return nil
	}
	synced, err := s.syncRoleTo(ctx, tx, u, p.role(*claims), stepped)
	if synced != nil {
		s.addSynced(j, u.ID, synced, stepped)
	}
	return err
}
