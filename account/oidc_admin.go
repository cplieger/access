package account

import (
	"context"
	"errors"
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/crockford"
	"github.com/cplieger/access/ratelimit"
)

// LinkPendingOIDCByAdmin links the identity in r's pending cookie, under
// SSOOnly, to the account username names by an admin-issued temporary
// password and signs it in by OIDC. Before any count or hash it needs the
// cookie, a fresh proof confirmed for ConfirmAdminLink (else
// ErrConfirmRequired) and admission. A name, secret, account, issuer or mode
// that cannot link is one ErrInvalidCredentials after one hash, counted on
// c's IP and the identity; a verified secret then meets adminLinkPend's
// refusals. The name's lock spans all.
func (s *Service) LinkPendingOIDCByAdmin(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, username string, secret access.Secret) (SignedIn, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	if !s.flight.enter() {
		return SignedIn{}, ErrServiceClosed
	}
	defer s.flight.leave()
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return SignedIn{}, err
	}
	link, err := s.currentPending(w, r, c.Secure, &set)
	if err != nil {
		return SignedIn{}, err
	}
	if freshErr := s.requireFresh(&link, &rules.Rules); freshErr != nil {
		return SignedIn{}, freshErr
	}
	if link.Intent != ConfirmAdminLink {
		return SignedIn{}, ErrConfirmRequired
	}
	if admitErr := s.admitPending(ctx, c, &link, &rules.Rules); admitErr != nil {
		return SignedIn{}, s.endedPending(w, c.Secure, admitErr)
	}
	id := link.identity()
	var (
		v         adminLinkVerify
		canonical string
		unlock    func()
	)
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	in, err := s.createSession(ctx, rules, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: link.authTime(),
		gate: admission{limit: func() (*ratelimit.Reservation, error) {
			return s.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP()), Account: ratelimit.IdentityKey(id)})
		}},
		prepare: func(res *ratelimit.Reservation) error {
			var nameErr error
			canonical, nameErr = canonicalUsername(username)
			if nameErr == nil {
				var lockErr error
				if unlock, lockErr = s.lockName(ctx, canonical); lockErr != nil {
					return busy(lockErr)
				}
			}
			return s.verifyAdminLink(ctx, res, &v, canonical, secret)
		},
		in: func(tx Tx) (*access.User, error) { return s.adminLinkUserIn(ctx, tx, &v) },
		pend: func(tx Tx, j *journal, u *access.User, _ error) (*pending, error, error) {
			return s.adminLinkPend(ctx, tx, j, u, &v.rec, &link, set.Binding)
		},
		bind: func(tx Tx, j *journal, u *access.User, _ *access.Session) error {
			return s.adminLinkIn(ctx, tx, j, u, &v.rec, &link)
		},
	})
	if unlock != nil {
		s.settleOwedNamed(ctx, byClient(Actor{}, c), canonical)
	}
	if err != nil {
		return SignedIn{}, s.endedPending(w, c.Secure, err)
	}
	s.clearPending(w, c.Secure)
	return in, nil
}

// adminLinkVerify is what an admin link's verify found: the named user, the
// record hash its secret matched, and the record its success Update re-read.
type adminLinkVerify struct {
	verified access.Hash
	rec      access.TemporaryPassword
	userID   int64
}

// verifyAdminLink compares secret in its normalised form with adminLinkHash's
// hash under a hash permit. nil means it verified a live record, recorded in
// v; every other answer has settled res.
func (s *Service) verifyAdminLink(ctx context.Context, res *ratelimit.Reservation, v *adminLinkVerify, canonical string, secret access.Secret) error {
	permit, err := s.admitCount(ctx, res, !res.Trusted())
	if err != nil {
		return err
	}
	defer permit.Release()
	hash, err := s.adminLinkHash(ctx, canonical, v)
	if err != nil {
		res.Fail()
		return err
	}
	ok, _, err := permit.Verify(crockford.Normalize(secret.Reveal()), hash)
	switch {
	case errors.Is(err, access.ErrHashBusy):
		res.Fail()
		return err
	case err != nil:
		s.logger().Error("account: a stored temporary password hash costs more than the hasher's parameters and cannot verify; restore the parameters it was made with, or issue a new temporary password", "user_id", v.userID, "err", err)
		res.Fail()
		return ErrInvalidCredentials
	case !ok:
		res.Fail()
		return ErrInvalidCredentials
	}
	v.verified = hash
	return nil
}

// adminLinkHash reads canonical's user and its temporary password, the
// same two reads whether or not a user has the name, and answers the hash
// to compare: the live record of an enabled non-owner, else the zero hash,
// which fails at full cost. The account's PasswordHash is never one.
func (s *Service) adminLinkHash(ctx context.Context, canonical string, v *adminLinkVerify) (access.Hash, error) {
	u, found, err := userByName(ctx, s.store, canonical)
	if err != nil {
		return access.Hash{}, storeErr(err)
	}
	var id int64
	if found {
		id = u.ID
	}
	rec, held, err := s.store.TemporaryPasswordByUserID(ctx, id)
	switch {
	case err != nil:
		return access.Hash{}, storeErr(err)
	case !found || !u.Enabled || isOwner(u) || !held || !rec.ExpiresAt.After(s.now()):
		return access.Hash{}, nil
	}
	v.userID = u.ID
	return rec.Hash, nil
}

// adminLinkUserIn is the head of the admin link's success Update: the
// verified record re-read, then a user who is no owner, under SSOOnly; any
// other answer is ErrInvalidCredentials, writing nothing. It keeps the
// record in v.
func (s *Service) adminLinkUserIn(ctx context.Context, tx Tx, v *adminLinkVerify) (*access.User, error) {
	u, rec, err := s.liveTemporaryIn(ctx, tx, v.userID, v.verified)
	if err != nil {
		return nil, err
	}
	v.rec = rec
	mode, err := storedMode(ctx, tx)
	switch {
	case err != nil:
		return nil, err
	case isOwner(u) || mode != SSOOnly:
		return nil, refuse(ErrInvalidCredentials)
	}
	return u, nil
}

// adminLinkPend decides, after the record re-read, whether the admin link
// of link's identity to u goes on: owedHeadIn of u's owed cancellation,
// whose refusal cancels rec; the issuer re-check, whose failure deletes rec
// and answers as a wrong secret; then, under the Rules at binding read in tx,
// link's attempt live (errAttemptEnded), its proof fresh and confirmed for u
// and rec (ErrConfirmRequired), its claims admitted (refuseIdentityIn,
// ErrNotAdmitted), then ErrAlreadyLinked and ErrOIDCIdentityTaken.
func (s *Service) adminLinkPend(ctx context.Context, tx Tx, j *journal, u *access.User, rec *access.TemporaryPassword, link *pendingLink, binding []byte) (entry *pending, refused, err error) {
	e, owed := s.owed.get(u.ID)
	if refused, err = s.owedHeadIn(ctx, tx, j, u.ID, rec.Hash, &e, owed); err != nil || refused != nil {
		return nil, refused, err
	}
	current, err := s.temporaryIssuerCurrent(ctx, tx, rec, u)
	switch {
	case err != nil:
		return nil, nil, err
	case !current:
		return nil, ErrInvalidCredentials, tx.DeleteTemporaryPassword(ctx, u.ID)
	}
	rules, err := s.commitRules(binding)
	if err != nil {
		return nil, err, nil
	}
	live, err := link.attempt().live(ctx, tx, s.now())
	switch {
	case err != nil:
		return nil, nil, err
	case !live:
		return nil, errAttemptEnded, nil
	case !link.fresh(s.now(), rules.RecentAuth), !link.boundTo(ConfirmAdminLink, boundDigest(ConfirmAdminLink, u.ID, rec.Hash.Reveal())):
		return nil, ErrConfirmRequired, nil
	}
	admitted, err := link.admittedUnder(&rules.Rules)
	switch {
	case err != nil:
		return nil, err, nil
	case !admitted:
		return nil, ErrNotAdmitted, s.refuseIdentityIn(ctx, tx, j, link.identity(), link.attempt())
	case !u.OIDC.IsZero():
		return nil, ErrAlreadyLinked, nil
	}
	_, taken, err := userByOIDC(ctx, tx, link.identity())
	switch {
	case err != nil:
		return nil, nil, err
	case taken:
		return nil, ErrOIDCIdentityTaken, nil
	}
	return nil, nil, nil
}

// adminLinkIn is the admin link's write for u: the link to link's
// identity, rec spent, link's attempt ended, and EventOIDCLinked naming
// rec's issuer. The account's other local methods stay as the mode keeps
// them, dormant.
func (s *Service) adminLinkIn(ctx context.Context, tx Tx, j *journal, u *access.User, rec *access.TemporaryPassword, link *pendingLink) error {
	u.OIDC, u.UpdatedAt = link.identity(), s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return err
	}
	if err := link.attempt().endIn(ctx, tx); err != nil {
		return err
	}
	j.add(Event{Kind: EventOIDCLinked, At: s.now(), UserID: u.ID, IssuerUserID: rec.IssuedByUser, KeyID: rec.IssuedByKey})
	return nil
}

// AdminRelinkOIDC is AdminUnlinkOIDC then SetTemporaryPassword on userID in
// one Update, under both their Policies and checks, so a refusal of either
// writes nothing; an unlinked user is ErrNotFound. The issue sees the
// unlinked row: under SSOOnly it keeps the dormant methods beside a record
// for the admin link, and under the other modes it replaces them.
func (s *Service) AdminRelinkOIDC(ctx context.Context, a Actor, userID int64, in TemporaryPasswordOptions) (IssuedTemporaryPassword, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, iss, err := s.prepareIssue(ctx, a, userID, in)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		target, unlinkErr := s.unlinkTargetIn(ctx, tx, j, a, userID)
		if unlinkErr != nil {
			return unlinkErr
		}
		ua, _, issueErr := s.issueTargetIn(ctx, tx, j, a, userID)
		if issueErr != nil {
			return issueErr
		}
		mode, modeErr := storedMode(ctx, tx)
		if modeErr != nil {
			return modeErr
		}
		if writeErr := s.unlinkWriteIn(ctx, tx, j, a, target); writeErr != nil {
			return writeErr
		}
		return s.issueWriteIn(ctx, tx, j, a, &ua, target, iss, mode)
	})
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}
