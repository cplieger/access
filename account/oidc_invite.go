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
// the invite read (inviteAuthorized: access.ErrTokenInvalid for one that
// cannot create its account) and the Policy (OpCreateUser, ViaInvite, its
// Role) before admission, so a flow begun before a restart or a Policy
// change meets both again. Then acceptOIDC creates the account the invite
// names.
func (s *Service) oidcInvite(ctx context.Context, box *outbox, r opRules, c Client, hash access.Hash, claims wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value, Client and claims
	if err := s.inviteAuthorized(ctx, hash); err != nil {
		return oidcResult{}, err
	}
	if !admitted {
		return oidcResult{}, s.refuseIdentity(ctx, box, c, claims.Identity)
	}
	in, err := s.acceptOIDC(ctx, box, r, c, &oidcAcceptance{
		hash: hash, id: claims.Identity, authTime: claims.AuthTime, admits: admitsClaims(&claims),
		proves: func(r *Rules) bool { return r.proves(claims) },
	})
	if deniedErr := s.deniedAtCommit(ctx, box, c, claims.Identity, err); deniedErr != nil {
		return oidcResult{}, deniedErr
	}
	return oidcResult{out: OIDCOutcome{Kind: OutcomeSignedIn, SignedIn: in}}, nil
}

// inviteAuthorized reads the invite stored under hash (liveInvite) and asks
// the Policy (OpCreateUser, ViaInvite) with its Role.
func (s *Service) inviteAuthorized(ctx context.Context, hash access.Hash) error {
	invite, err := s.liveInvite(ctx, hash)
	if err != nil {
		return err
	}
	return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Role: invite.Role})
}

// refuseIdentity journals id, an identity OIDCAdmission refused, in one
// change (refuseIdentityIn) and answers ErrNotAdmitted: the one answer of
// every denial, whatever the store holds for id.
func (s *Service) refuseIdentity(ctx context.Context, box *outbox, c Client, id access.OIDCIdentity) error { //nolint:gocritic // hugeParam: the callback's Client
	err := s.stageFrom(ctx, box, addressOf(c), func(tx Tx, j *journal) error {
		return s.refuseIdentityIn(ctx, tx, j, id)
	})
	if err != nil {
		return err
	}
	return ErrNotAdmitted
}

// refuseIdentityIn journals, inside tx, one EventOIDCNotAdmitted for id,
// naming the user id is linked to and no account when none is.
func (s *Service) refuseIdentityIn(ctx context.Context, tx Tx, j *journal, id access.OIDCIdentity) error {
	u, linked, err := userByOIDC(ctx, tx, id)
	if err != nil {
		return err
	}
	var userID int64
	if linked {
		userID = u.ID
	}
	s.notAdmitted(j, userID, EventActor{})
	return nil
}

// errDeniedAtCommit is OIDCAdmission refusing, inside a write's Update, an
// identity the operation admitted before it; the write rolls back and
// deniedAtCommit journals the refusal.
var errDeniedAtCommit = fmt.Errorf("%w: at the commit", ErrNotAdmitted)

// deniedAtCommit is err, or for errDeniedAtCommit refuseIdentity's answer
// for id.
func (s *Service) deniedAtCommit(ctx context.Context, box *outbox, c Client, id access.OIDCIdentity, err error) error { //nolint:gocritic // hugeParam: the request's Client
	if !errors.Is(err, errDeniedAtCommit) {
		return err
	}
	return s.refuseIdentity(ctx, box, c, id)
}

// admitsClaims is OIDCAdmission's decision on claims under the Rules a
// write commits under, then OIDCMultiFactor's (Rules.assured) on an
// admitted identity.
func admitsClaims(claims *wiring.OIDCClaims) func(*Rules) (bool, error) {
	return func(r *Rules) (bool, error) {
		if r.OIDCAdmission.admit(*claims) != nil {
			return false, nil
		}
		return true, r.assured(*claims)
	}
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
// stored under hash, for id, signed in by OIDC with authTime, the verified
// auth_time. admits decides OIDCAdmission under the Rules at the commit, as
// proves whether the identity's claims prove two factors.
type oidcAcceptance struct {
	authTime time.Time
	admits   func(*Rules) (bool, error)
	proves   func(*Rules) bool
	hash     access.Hash
	id       access.OIDCIdentity
}

// acceptOIDC is one Update that accepts in's invite under the Rules read
// inside it (admittedIn, errDeniedAtCommit for a refused identity): an
// identity already linked is ErrOIDCIdentityTaken; else acceptIn creates
// the account the invite names, with its role. A spent invite, a taken name
// or a refused issuer is access.ErrTokenInvalid.
func (s *Service) acceptOIDC(ctx context.Context, box *outbox, r opRules, c Client, in *oidcAcceptance) (SignedIn, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	var (
		acc         accepted
		multiFactor bool
	)
	signedIn, err := s.createSession(ctx, box, r, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: in.authTime,
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			acc = accepted{user: *s.newOIDCUser("", "", in.id)}
			commit, admitErr := s.admittedIn(r.oidc.Binding, in.admits)
			if admitErr != nil {
				return nil, admitErr
			}
			multiFactor = in.proves(&commit.Rules)
			if freeErr := identityFreeIn(ctx, tx, in.id); freeErr != nil {
				return nil, freeErr
			}
			if acceptErr := s.acceptIn(ctx, tx, in.hash, &acc); acceptErr != nil || acc.spent {
				return nil, acceptErr
			}
			return &acc.user, nil
		},
		fill:     func(sess *access.Session) { sess.MultiFactor = multiFactor },
		announce: acc.announce,
	})
	if err == nil && acc.spent {
		err = access.ErrTokenInvalid
	}
	return signedIn, err
}

// identityFreeIn refuses, inside tx, an identity a user is linked to:
// ErrOIDCIdentityTaken.
func identityFreeIn(ctx context.Context, tx Tx, id access.OIDCIdentity) error {
	_, linked, err := userByOIDC(ctx, tx, id)
	switch {
	case err != nil:
		return err
	case linked:
		return refuse(ErrOIDCIdentityTaken)
	}
	return nil
}
