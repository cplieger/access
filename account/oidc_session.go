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
func ownsSession(p access.Principal, userID int64, sessionID string, digest []byte) bool {
	return p.IsSession() && p.User != nil && p.User.ID == userID && p.SessionID == sessionID &&
		subtle.ConstantTimeCompare(sessionDigest(p.SessionTokenHash()), digest) == 1
}

// sessionProof is a verified step-up waiting for its commit: the flow's user
// and session, the verified claims and their sign-in time (proofTime of the
// verified auth_time).
type sessionProof struct {
	at        time.Time
	claims    *wiring.OIDCClaims
	sessionID string
	userID    int64
}

// sessionCallback answers a link or step-up callback for claims under r, only
// under p, the flow's own session: a step-up commits (commitStepUp), a link
// holds its identity (holdLink). A request with no session cookie or another
// session is ErrSessionRequired, before admission is read; then a token
// OIDCAdmission refuses, at the callback or at the commit, is journalled and
// ErrNotAdmitted, and a session cookie that does not verify is
// ErrSessionGone.
func (s *Service) sessionCallback(ctx context.Context, r *opRules, c Client, p access.Principal, req *http.Request, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (oidcResult, error) {
	own := ownsSession(p, flow.UserID, flow.SessionID, flow.SessionDigest)
	session := s.authn.Cookie()
	switch {
	case !own && (p.IsSession() || session.ReadCookie(req) == ""):
		return oidcResult{}, ErrSessionRequired
	case !admitted:
		return oidcResult{}, s.refuseSessionFlow(ctx, c, flow)
	case !own:
		return oidcResult{}, ErrSessionGone
	}
	proof := sessionProof{at: proofTime(claims.AuthTime, s.now()), claims: claims, sessionID: flow.SessionID, userID: flow.UserID}
	if flow.Intent == wiring.OIDCLink {
		return s.holdLink(ctx, r, p.SessionTokenHash(), &proof)
	}
	out, err := s.commitStepUp(ctx, r, c, p.SessionTokenHash(), &proof)
	if errors.Is(err, errDeniedAtCommit) {
		return oidcResult{}, s.refuseSessionFlow(ctx, c, flow)
	}
	return oidcResult{out: out}, err
}

// holdLink is a link's callback under r, on the session stored under hash: it
// writes nothing and holds proof's identity as the pending one, which
// LinkPendingOIDC links once the person has seen whose it is. It answers now
// what that link would refuse: a sign-in without the evidence of two factors
// (Rules.assured), the session's end (ErrSessionGone), its sign-in past
// RecentAuth (access.ErrRecentAuthRequired), and linkableIn's.
func (s *Service) holdLink(ctx context.Context, r *opRules, hash access.Hash, proof *sessionProof) (oidcResult, error) {
	if err := r.assured(*proof.claims); err != nil {
		return oidcResult{}, err
	}
	err := s.view(ctx, func(tx Tx) error {
		u, sess, err := s.proofSession(ctx, tx, proof, hash)
		switch {
		case err != nil:
			return err
		case !sessionRecent(sess, r.RecentAuth, s.now()):
			return refuse(access.ErrRecentAuthRequired)
		}
		return linkableIn(ctx, tx, u, proof.claims.Identity)
	})
	if err != nil {
		return oidcResult{}, err
	}
	link := pendingFor(*proof.claims, &r.Rules, s.now())
	link.Forced = true
	return oidcResult{out: OIDCOutcome{Kind: OutcomeLink}, pending: link}, nil
}

// refuseSessionFlow journals the refused token of flow, a link or step-up,
// as its session's, and answers ErrNotAdmitted; a session gone since the
// begin is ErrSessionGone.
func (s *Service) refuseSessionFlow(ctx context.Context, c Client, flow *wiring.OIDCFlow) error {
	err := s.changeFrom(ctx, from(c), func(tx Tx, j *journal) error {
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

// commitStepUp re-proves proof's user by its linked identity in one
// Update, admitted under the Rules read there (admittedIn): the session
// check, the identity equal to the user's non-zero link (else
// ErrInvalidCredentials), the rights synced where SyncRights applies, ending
// the user's other sessions on a change, then a rotation by hash to
// MethodOIDC and proof's sign-in time, with a device cookie that keeps the
// ID of c.Device when that is valid for the user.
func (s *Service) commitStepUp(ctx context.Context, begun *opRules, c Client, hash access.Hash, proof *sessionProof) (OIDCOutcome, error) {
	var (
		user *access.User
		rot  rotated
	)
	limits := sessionCaps(ctx, begun, c, access.MethodOIDC)
	err := s.changeFrom(ctx, from(c), func(tx Tx, j *journal) error {
		r, err := s.admittedIn(ctx, tx, begun.oidc.Binding, admitsClaims(proof.claims))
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
		if rot, err = rotateSession(ctx, tx, limits.onto(sess, proof.at), hash, access.MethodOIDC, proof.at); err != nil {
			return err
		}
		actor := EventActor{SessionID: rot.session.ID, UserID: u.ID}
		j.add(Event{Kind: EventSteppedUp, At: s.now(), UserID: u.ID, Method: access.MethodOIDC, SessionIDs: []string{rot.session.ID}, Actor: actor})
		return nil
	})
	if err != nil {
		return OIDCOutcome{}, err
	}
	device := s.deviceCookie(user, c)
	return OIDCOutcome{Kind: OutcomeSteppedUp, Issued: Issued{Token: rot.token, DeviceCookie: device, Session: rot.session}}, nil
}

// stepUpSyncIn syncs u's rights to p's mapping of claims inside tx where p's
// SyncRights applies to u, ending every other session of u than stepped on a
// change, and journals it in j.
func (s *Service) stepUpSyncIn(ctx context.Context, tx Tx, j *journal, p *Provisioning, u *access.User, stepped string, claims *wiring.OIDCClaims) error {
	if !p.syncs(u) {
		return nil
	}
	synced, err := s.syncRightsTo(ctx, tx, u, s.orderRights(p.mapped(*claims)), stepped)
	j.add(synced...)
	return err
}
