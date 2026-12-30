package account

import (
	"context"
	"errors"
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/crockford"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// LinkPendingOIDCByAdmin links attempt, the identity in r's pending
// cookie, under SSOOnly, to the account username names by an admin-issued
// temporary password and signs it in by OIDC. Before any count or hash it
// needs the cookie and attempt, as CreatePendingOIDC reads them, a fresh
// proof (else ErrConfirmRequired) and admission. A name, secret, account
// or mode that cannot link is one ErrInvalidCredentials after one hash,
// counted on c's IP and the identity; a verified secret then meets
// adminLinkPend's refusals. The name's lock spans all.
func (s *Service) LinkPendingOIDCByAdmin(ctx context.Context, c Client, w http.ResponseWriter, r *http.Request, attempt PendingAttempt, username string, secret access.Secret) (SignedIn, error) {
	rules, set, err := s.admitOIDC(c)
	if err != nil {
		return SignedIn{}, err
	}
	link, err := s.currentAttempt(w, r, &set, c.Presented, attempt)
	if err != nil {
		return SignedIn{}, err
	}
	if freshErr := s.requireFresh(&link, &rules.Rules); freshErr != nil {
		return SignedIn{}, freshErr
	}
	if admitErr := s.admitPending(ctx, c, &link, &rules.Rules); admitErr != nil {
		return SignedIn{}, s.endedPending(w, admitErr)
	}
	id := link.identity()
	c = link.keepTrust(c)
	var (
		v         adminLinkVerify
		canonical string
		named     int64 // the user that name is, whose name lock this attempt holds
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
				u, found, readErr := lookup(ctx, s, func(tx Tx) (*access.User, bool, error) { return userByName(ctx, tx, canonical) })
				if readErr != nil {
					return readErr
				}
				named = idOf(u, found)
				var lockErr error
				if unlock, lockErr = s.lockAccount(ctx, failureName(s.failureMAC(), named, canonical)); lockErr != nil {
					return busy(lockErr)
				}
			}
			return s.verifyAdminLink(ctx, res, &link, &v, canonical, named, secret)
		},
		in: func(tx Tx) (*access.User, error) { return s.adminLinkUserIn(ctx, tx, &v) },
		pend: func(tx Tx, j *journal, u *access.User, _ error) (*pending, error, error) {
			return s.adminLinkPend(ctx, tx, j, u, &v, &link, set.Binding)
		},
		bind: func(tx Tx, j *journal, u *access.User, _ *access.Session) error {
			return s.adminLinkIn(ctx, tx, j, u, &link, &v)
		},
		fill: func(sess *access.Session) { sess.MultiFactor = v.multiFactor },
	})
	if err != nil {
		return SignedIn{}, failreason.About(s.endedPending(w, err), named)
	}
	s.clearPending(w)
	return in, nil
}

// adminLinkVerify is what an admin link's verify found: the named user and
// the record hash its secret matched.
type adminLinkVerify struct {
	verified access.Hash
	// sync is SyncRights under the Rules adminLinkPend read, and syncTo what
	// they give for the link's claims.
	syncTo []string
	sync   bool
	userID int64
	// multiFactor is Rules.proves on the link's claims under the Rules
	// adminLinkPend read.
	multiFactor bool
}

// verifyAdminLink compares secret in its normalised form with adminLinkHash's
// hash under a hash permit link backs, for locked, the user whose name lock
// the attempt holds. nil means it verified a live record, recorded in v;
// every other answer has settled res. A name that resolves to another user
// since the lock, a rename meanwhile, is a wrong secret after the same
// compare, as at a password sign-in. It takes no allowance slot: an admin
// link writes no failure record.
func (s *Service) verifyAdminLink(ctx context.Context, res *ratelimit.Reservation, link *pendingLink, v *adminLinkVerify, canonical string, locked int64, secret access.Secret) error {
	held, err := s.protectedFor(ctx, res, link)
	if err != nil {
		return err
	}
	permit, err := s.admitCount(ctx, res, false, held)
	if err != nil {
		return err
	}
	defer permit.end()
	hash, err := s.adminLinkHash(ctx, canonical, locked, v)
	if err != nil {
		if !errors.Is(err, errRebound) {
			res.Cancel()
			return err
		}
	}
	ok, _, err := permit.Verify(crockford.Normalize(secret.Reveal()), hash)
	switch {
	case errors.Is(err, access.ErrHashBusy):
		res.Fail()
		return err
	case err != nil:
		s.reportUnverifiable("account: a stored temporary password hash was made with parameters the hasher does not run and cannot verify; list them in HasherConfig.Previous, or issue a new temporary password", v.userID, err)
		res.Fail()
		return ErrInvalidCredentials
	case !ok:
		res.Fail()
		return ErrInvalidCredentials
	}
	v.verified = hash
	permit.handOff()
	return nil
}

// errRebound is adminLinkHash's answer when the name no longer resolves to
// the user whose name lock the attempt holds, a rename meanwhile: a wrong
// secret after the same reads and compare.
var errRebound = errors.New("account: the name resolves to another user since the attempt began")

// adminLinkHash reads canonical's user and its temporary password, the
// same two reads whether or not a user has the name, and answers the hash
// to compare: the live record, from the server, of an enabled non-owner, else the zero hash,
// which fails at full cost. The account's PasswordHash is never one. A
// name whose user is no longer locked's makes the same reads and is
// errRebound.
func (s *Service) adminLinkHash(ctx context.Context, canonical string, locked int64, v *adminLinkVerify) (access.Hash, error) {
	var (
		u           *access.User
		rec         access.TemporaryPassword
		found, held bool
	)
	err := s.view(ctx, func(tx Tx) (err error) {
		if u, found, err = userByName(ctx, tx, canonical); err != nil {
			return err
		}
		rec, held, err = tx.TemporaryPasswordByUserID(ctx, idOf(u, found))
		return err
	})
	switch {
	case err != nil:
		return access.Hash{}, err
	case idOf(u, found) != locked:
		return access.Hash{}, errRebound
	case !found || !u.Enabled || isOwner(u) || !held || rec.GivenBy != 0 || !rec.ExpiresAt.After(s.now()):
		return access.Hash{}, nil
	}
	v.userID = u.ID
	return rec.Hash, nil
}

// adminLinkUserIn is the head of the admin link's success Update: the
// verified record re-read, then a user who is no owner, under SSOOnly; any
// other answer is ErrInvalidCredentials, writing nothing.
func (s *Service) adminLinkUserIn(ctx context.Context, tx Tx, v *adminLinkVerify) (*access.User, error) {
	u, rec, err := s.liveTemporaryIn(ctx, tx, v.userID, v.verified)
	if err != nil {
		return nil, err
	}
	mode, err := storedMode(ctx, tx)
	switch {
	case err != nil:
		return nil, err
	case isOwner(u) || mode != SSOOnly || rec.GivenBy != 0:
		return nil, refuse(ErrInvalidCredentials)
	}
	return u, nil
}

// adminLinkPend decides, after the record re-read, whether the admin link
// of link's identity to u goes on, under the Rules at binding read in tx:
// link's cookie unlapsed (errPendingEnded), its proof fresh
// (ErrConfirmRequired), its claims admitted (refuseIdentityIn,
// ErrNotAdmitted), then ErrAlreadyLinked, the rights under SyncRights
// (ErrConfirmRequired when the claims cannot decide it) and
// ErrOIDCIdentityTaken. It sets v.multiFactor and v.syncTo under those
// Rules.
func (s *Service) adminLinkPend(ctx context.Context, tx Tx, j *journal, u *access.User, v *adminLinkVerify, link *pendingLink, binding []byte) (entry *pending, refused, err error) {
	rules, err := s.commitRules(ctx, tx, binding)
	if err != nil {
		return nil, err, nil
	}
	if liveErr := s.pendingLiveIn(link); liveErr != nil {
		return nil, liveErr, nil
	}
	if !link.fresh(s.now(), rules.RecentAuth) {
		return nil, ErrConfirmRequired, nil
	}
	admitted, err := link.admittedUnder(&rules.Rules)
	switch {
	case err != nil:
		return nil, err, nil
	case !admitted:
		return nil, ErrNotAdmitted, s.refuseIdentityIn(ctx, tx, j, link.identity())
	case !u.OIDC.IsZero():
		return nil, ErrAlreadyLinked, nil
	}
	v.multiFactor, v.sync = link.provesUnder(&rules.Rules), rules.Provisioning.SyncRights
	if v.sync {
		rights, rightsErr := link.rightsUnder(&rules.Rules)
		if rightsErr != nil {
			return nil, rightsErr, nil
		}
		v.syncTo = s.orderRights(rights)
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
// identity, the temporary password spent, EventOIDCLinked, then u's rights
// synced to v.syncTo when v.sync is set. The account's other local methods
// stay as the mode keeps them, dormant.
func (s *Service) adminLinkIn(ctx context.Context, tx Tx, j *journal, u *access.User, link *pendingLink, v *adminLinkVerify) error {
	s.setLink(u, link.identity(), link.UsernameHint)
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return err
	}
	j.add(Event{Kind: EventOIDCLinked, At: s.now(), UserID: u.ID})
	if !v.sync {
		return nil
	}
	synced, err := s.syncRightsTo(ctx, tx, u, v.syncTo, "")
	j.add(synced...)
	return err
}

// AdminRelinkOIDC is AdminUnlinkOIDC then SetTemporaryPassword on userID in
// one Update, for an out-of-band actor only (out_of_band_only before any
// store call), under both their Policies, so a refusal of either writes
// nothing; an unlinked user is ErrNotFound. It replaces a link that is the
// account's only method, since the temporary password it leaves is the
// way back in. The issue sees the unlinked row: under SSOOnly it keeps the
// dormant methods beside a record for the admin link, and under the other
// modes it replaces the password. When the account goes to somebody else, set
// ResetSecondFactor, or the new holder is asked for the old one's.
func (s *Service) AdminRelinkOIDC(ctx context.Context, a Actor, userID int64, in TemporaryPasswordOptions) (IssuedTemporaryPassword, error) {
	r, iss, err := s.prepareIssue(ctx, a, in)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		target, unlinkErr := s.unlinkTargetIn(ctx, tx, j, r, a, userID)
		if unlinkErr != nil {
			return unlinkErr
		}
		if _, issueErr := s.adminTargetIn(ctx, tx, OpSetTemporaryPassword, a, userID); issueErr != nil {
			return issueErr
		}
		mode, modeErr := storedMode(ctx, tx)
		if modeErr != nil {
			return modeErr
		}
		if writeErr := s.unlinkWriteIn(ctx, tx, j, a, target); writeErr != nil {
			return writeErr
		}
		return s.issueWriteIn(ctx, tx, j, r, a, target, iss, mode)
	})
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}
