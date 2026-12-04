package account

import (
	"context"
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
		return oidcResult{}, s.refuseIdentity(ctx, c, ended)
	}
	name, named := provisionName(claims)
	in, err := s.acceptOIDC(ctx, r, c, hash, claims.Identity, claims.AuthTime, name, nil, ended)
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
	return s.acceptOIDC(ctx, r, c, hash, link.identity(), link.authTime(), name, ErrUsernameTaken, link.attempt())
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

// refuseIdentity ends the attempt a of an identity OIDCAdmission refused
// (one that is not live is errAttemptEnded), journals the refusal, naming no
// account, and answers ErrNotAdmitted.
func (s *Service) refuseIdentity(ctx context.Context, c Client, a *attemptRef) error { //nolint:gocritic // hugeParam: the callback's Client
	err := s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		s.notAdmitted(j, 0, EventActor{})
		return a.consumeIn(ctx, tx)
	})
	if err != nil {
		return err
	}
	return ErrNotAdmitted
}

// acceptOIDC is one Update that accepts the invite stored under hash for
// id: an identity already linked is ErrOIDCIdentityTaken; an empty or
// taken name answers taken, or, when taken is nil, commits nothing and
// returns the zero SignedIn; else acceptIn creates the account under name
// with the invite's role, signed in by OIDC with authTime, the verified
// auth_time. A spent invite or a refused issuer is access.ErrTokenInvalid.
// The attempt a must be live, and a creation ends it.
func (s *Service) acceptOIDC(ctx context.Context, r opRules, c Client, hash access.Hash, id access.OIDCIdentity, authTime time.Time, name string, taken error, a *attemptRef) (SignedIn, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	var acc accepted
	in, err := s.createSession(ctx, r, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: authTime,
		in: func(tx Tx) (*access.User, error) {
			acc = accepted{user: *s.newOIDCUser(name, "", id)}
			if liveErr := a.liveIn(ctx, tx); liveErr != nil {
				return nil, liveErr
			}
			free, checkErr := inviteeIn(ctx, tx, &acc.user)
			switch {
			case checkErr != nil:
				return nil, checkErr
			case !free && taken != nil:
				return nil, refuse(taken)
			case !free:
				return nil, nil
			}
			if acceptErr := s.acceptIn(ctx, tx, hash, &acc); acceptErr != nil || acc.spent {
				return nil, acceptErr
			}
			return &acc.user, a.endIn(ctx, tx)
		},
		announce: acc.announce,
	})
	if err == nil && acc.spent {
		err = access.ErrTokenInvalid
	}
	return in, err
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
