package account

import (
	"context"
	"io"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// AcceptInvitePasskeyBegin starts registering the passkey that accepts the
// invite of token at c's page origin, in place of a password. Such an account
// has no recovery code: whoever loses the passkey needs
// [Service.SetTemporaryPassword] with ResetSecondFactor, since a sign-in with
// any other temporary password asks for it. An invite has one ceremony at a
// time, so a new begin ends the earlier one, and nothing is written. Refusals,
// in order: access.ErrHTTPSRequired; ErrPasskeysUnavailable; c's IP request
// limit; AcceptInvitePassword's but the password rules; ErrPasskeysUnavailable
// where Rules.MethodUsable refuses the new account one; a full table
// *ratelimit.RefusedError.
func (s *Service) AcceptInvitePasskeyBegin(ctx context.Context, c Client, token masked.Secret) (PendingCeremony, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return PendingCeremony{}, err
	}
	set, on := r.passkeyOps()
	if !on {
		return PendingCeremony{}, ErrPasskeysUnavailable
	}
	if _, limitErr := s.requestLimit(c)(); limitErr != nil {
		return PendingCeremony{}, limitErr
	}
	invite, err := s.liveInvite(ctx, tokenHash(token))
	if err != nil {
		return PendingCeremony{}, err
	}
	d, err := s.inviteAdmits(ctx, &invite)
	if err != nil {
		return PendingCeremony{}, err
	}
	return s.beginNewcomersPasskey(ctx, r, &set, c, purposeInvitePasskey, pending{user: s.newAccount(invite.Username, invite.Rights), ticket: ticket{draft: &d}})
}

// AcceptInvitePasskeyFinish verifies the attestation of the registration
// ceremonyID began, then in one Update consumes the invite as
// AcceptInvitePassword does, creates the account with its passkey and signs it
// in by it, AuthTime the challenge's issuance. A passkey meets
// Rules.RequireSecondFactor, so nothing pends. A refusal or a backend error
// leaves the invite usable; one spent, expired or withdrawn since the begin is
// access.ErrTokenInvalid, and so is one whose giver or issuing key is refused
// by now, which spends it unless the key is only paused.
func (s *Service) AcceptInvitePasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (SignedIn, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return SignedIn{}, err
	}
	var (
		set   wiring.PasskeyOps
		entry pending
		cred  access.PasskeyCredential
		acc   accepted
	)
	out, err := s.createSession(ctx, r, c, &sessionOp{
		method:      access.MethodPasskey,
		multiFactor: true,
		prepare: func(*ratelimit.Reservation) (err error) {
			if set, entry, cred, err = s.newcomersPasskey(r, purposeInvitePasskey, ceremonyID, body); err != nil {
				return err
			}
			return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Rights: entry.user.Rights}) // a refusal then writes nothing
		},
		in: func(tx Tx) (*access.User, error) {
			now := s.now()
			acc = accepted{user: entry.user}
			acc.user.CreatedAt, acc.user.UpdatedAt = now, now
			u, inErr := s.inviteeIn(ctx, tx, entry.ticket.draft.token, &acc)
			if u, inErr = passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, inErr); inErr != nil || u == nil {
				return nil, inErr
			}
			if _, addErr := s.addPasskey(ctx, tx, &set, u, &cred); addErr != nil {
				return nil, addErr
			}
			return u, nil
		},
		fill:     func(sess *access.Session) { sess.AuthTime = proofTime(entry.ceremony.Issued(), sess.CreatedAt) },
		announce: acc.announce,
	})
	if err == nil && acc.spent {
		return SignedIn{}, access.ErrTokenInvalid
	}
	return out, err
}
