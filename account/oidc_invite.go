package account

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// oidcInvite accepts the invite stored under hash for claims' identity:
// the invite read (gone, expired or used: access.ErrTokenInvalid) and the
// Policy (OpCreateUser, ViaInvite, its Role) before admission, so a flow
// begun before a restart or a Policy change meets both again. Then
// acceptOIDC creates the account under the name provisionName gives. A
// name taken or absent commits nothing and answers OutcomeNotLinked, its
// pending link holding the invite and the forced sign-in the flow made.
func (s *Service) oidcInvite(ctx context.Context, r opRules, c Client, hash access.Hash, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and claims
	if err := s.inviteAuthorized(ctx, hash); err != nil {
		return oidcResult{}, err
	}
	ended := &attemptRef{key: attemptKey(r.oidc.Binding, claims.Identity.Subject)}
	if !admitted {
		return oidcResult{}, s.refuseIdentity(ctx, c, claims.Identity, ended)
	}
	name, named := provisionName(claims)
	in, err := s.acceptOIDC(ctx, r, c, &oidcAcceptance{
		hash: hash, id: claims.Identity, authTime: claims.AuthTime, name: name, a: ended, admits: admitsClaims(&claims),
	})
	err = s.deniedAtCommit(ctx, c, claims.Identity, ended, err)
	switch {
	case err != nil:
		return oidcResult{}, err
	case in.User != nil:
		return oidcResult{out: OIDCOutcome{Kind: OutcomeSignedIn, SignedIn: in}}, nil
	}
	link := pendingFor(claims, &r.Rules, s.now())
	link.Invite, link.Forced = hash.Reveal(), true
	if named {
		link.Suggested = suggestedName(name)
	}
	return oidcResult{out: OIDCOutcome{Kind: OutcomeNotLinked}, pending: link}, nil
}

// createPendingInvite is CreatePendingOIDC's invite arm: the invite read
// (access.ErrTokenInvalid) and the Policy, then acceptOIDC under name, a
// taken one ErrUsernameTaken.
func (s *Service) createPendingInvite(ctx context.Context, r opRules, c Client, link *pendingLink, name string) (SignedIn, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	hash := link.invite()
	if err := s.inviteAuthorized(ctx, hash); err != nil {
		return SignedIn{}, err
	}
	return s.acceptOIDC(ctx, r, c, &oidcAcceptance{
		hash: hash, id: link.identity(), authTime: link.authTime(), name: name, taken: ErrUsernameTaken, a: link.attempt(), admits: link.admittedUnder,
	})
}

// inviteAuthorized reads the invite stored under hash and asks the Policy
// (OpCreateUser, ViaInvite) with its Role.
func (s *Service) inviteAuthorized(ctx context.Context, hash access.Hash) error {
	invite, err := s.peekTokenHash(ctx, hash, access.PurposeInvite)
	if err != nil {
		return err
	}
	return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Role: invite.Role})
}

// refuseIdentity ends the attempt a of id, an identity OIDCAdmission
// refused, in one change (refuseIdentityIn) and answers ErrNotAdmitted: the
// one answer of every denial, whatever the store holds for id.
func (s *Service) refuseIdentity(ctx context.Context, c Client, id access.OIDCIdentity, a *attemptRef) error { //nolint:gocritic // hugeParam: the callback's Client
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		return s.refuseIdentityIn(ctx, tx, j, id, a)
	})
	if err != nil {
		return err
	}
	return ErrNotAdmitted
}

// refuseIdentityIn journals, inside tx, one EventOIDCNotAdmitted for id,
// naming the user id is linked to and no account when none is, then ends
// a, refusing one that is not live with errAttemptEnded.
func (s *Service) refuseIdentityIn(ctx context.Context, tx Tx, j *journal, id access.OIDCIdentity, a *attemptRef) error {
	u, linked, err := userByOIDC(ctx, tx, id)
	if err != nil {
		return err
	}
	var userID int64
	if linked {
		userID = u.ID
	}
	s.notAdmitted(j, userID, EventActor{})
	return a.consumeIn(ctx, tx, s.now())
}

// errDeniedAtCommit is OIDCAdmission refusing, inside a write's Update, an
// identity the operation admitted before it; the write rolls back and
// deniedAtCommit ends the attempt.
var errDeniedAtCommit = fmt.Errorf("%w: at the commit", ErrNotAdmitted)

// deniedAtCommit is err, or for errDeniedAtCommit refuseIdentity's answer
// for id's attempt a.
func (s *Service) deniedAtCommit(ctx context.Context, c Client, id access.OIDCIdentity, a *attemptRef, err error) error { //nolint:gocritic // hugeParam: the request's Client
	if !errors.Is(err, errDeniedAtCommit) {
		return err
	}
	return s.refuseIdentity(ctx, c, id, a)
}

// admitsClaims is OIDCAdmission's decision on claims under the Rules a
// write commits under.
func admitsClaims(claims *wiring.OIDCClaims) func(*Rules) (bool, error) {
	return func(r *Rules) (bool, error) { return r.OIDCAdmission.admit(*claims) == nil, nil }
}

// admittedIn is the Rules a write about binding's identity commits under
// (commitRules), refused as errDeniedAtCommit when admits refuses the
// identity under them.
func (s *Service) admittedIn(binding []byte, admits func(*Rules) (bool, error)) (opRules, error) {
	r, err := s.commitRules(binding)
	if err != nil {
		return opRules{}, refuse(err)
	}
	ok, err := admits(&r.Rules)
	switch {
	case err != nil:
		return opRules{}, refuse(err)
	case !ok:
		return opRules{}, refuse(errDeniedAtCommit)
	}
	return r, nil
}

// oidcAcceptance is one invite acceptance by single sign-on: the invite
// stored under hash, for id under name, signed in by OIDC with authTime,
// the verified auth_time. taken answers a taken or empty name, nil to
// commit nothing; a is the attempt that must be live, and admits decides
// OIDCAdmission under the Rules at the commit.
type oidcAcceptance struct {
	authTime time.Time
	taken    error
	admits   func(*Rules) (bool, error)
	a        *attemptRef
	hash     access.Hash
	id       access.OIDCIdentity
	name     string
}

// acceptOIDC is one Update that accepts in's invite under the Rules read
// inside it (admittedIn, errDeniedAtCommit for a refused identity): a
// lapsed attempt is errAttemptEnded, an identity already linked
// ErrOIDCIdentityTaken, a taken name in.taken or, when that is nil, nothing
// committed and the zero SignedIn; else acceptIn creates the account with
// the invite's role and ends the attempt. A spent invite or a refused
// issuer is access.ErrTokenInvalid.
func (s *Service) acceptOIDC(ctx context.Context, r opRules, c Client, in *oidcAcceptance) (SignedIn, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	var acc accepted
	signedIn, err := s.createSession(ctx, r, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: in.authTime,
		in: func(tx Tx) (*access.User, error) {
			acc = accepted{user: *s.newOIDCUser(in.name, "", in.id)}
			if _, admitErr := s.admittedIn(r.oidc.Binding, in.admits); admitErr != nil {
				return nil, admitErr
			}
			if liveErr := in.a.liveIn(ctx, tx, s.now()); liveErr != nil {
				return nil, liveErr
			}
			free, checkErr := inviteeIn(ctx, tx, &acc.user)
			switch {
			case checkErr != nil:
				return nil, checkErr
			case !free && in.taken != nil:
				return nil, refuse(in.taken)
			case !free:
				return nil, nil
			}
			if acceptErr := s.acceptIn(ctx, tx, in.hash, &acc); acceptErr != nil || acc.spent {
				return nil, acceptErr
			}
			return &acc.user, in.a.endIn(ctx, tx)
		},
		announce: acc.announce,
	})
	if err == nil && acc.spent {
		err = access.ErrTokenInvalid
	}
	return signedIn, err
}

// inviteeIn is an OIDC acceptance's check of u inside tx before acceptIn:
// an identity already linked is ErrOIDCIdentityTaken; free reports whether
// u has a name and no user holds it.
func inviteeIn(ctx context.Context, tx Tx, u *access.User) (free bool, err error) {
	if err = identityFreeIn(ctx, tx, u.OIDC); err != nil || u.Username == "" {
		return false, err
	}
	_, held, err := tx.UserByUsername(ctx, u.Username)
	return !held, err
}

// identityFreeIn refuses, inside tx, an identity a user is linked to:
// ErrOIDCIdentityTaken.
func identityFreeIn(ctx context.Context, tx Tx, id access.OIDCIdentity) error {
	_, linked, err := tx.UserByOIDC(ctx, id)
	switch {
	case err != nil:
		return err
	case linked:
		return refuse(ErrOIDCIdentityTaken)
	}
	return nil
}
