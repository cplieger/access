package account

import (
	"context"
	"io"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// SetupPasskey is the input of SetupPasskeyBegin.
type SetupPasskey struct {
	Token    access.Secret // zero when the setup rule asks for none
	Username string
	Origin   access.Origin
}

// SetupPasskeyBegin starts creating the first account, an admin and an owner
// signing in with a passkey. A plain c is access.ErrHTTPSRequired, passkeys
// off ErrPasskeysUnavailable, then SetupWithPassword's refusals: a user
// present ErrSetupComplete, a token Rules.SetupTokenRequired asks for that is
// missing or invalid ErrSetupTokenRequired or access.ErrTokenInvalid, and a
// refused name *UsernameError. A call past them counts against c's IP request
// limit and replaces its token's (or no token's) earlier ceremony, peeking
// the token; over the limit or a full list it is a *ratelimit.RefusedError.
func (s *Service) SetupPasskeyBegin(ctx context.Context, c Client, in SetupPasskey) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client and input, read once
	r, err := s.beginOver(plainRefused, c.Secure)
	if err != nil {
		return PendingCeremony{}, err
	}
	var (
		set      wiring.PasskeyOps
		spend    access.Hash
		username string
	)
	gate := admission{
		refusals: func() error {
			var on bool
			if set, on = r.passkeyOps(); !on {
				return ErrPasskeysUnavailable
			}
			var checkErr error
			spend, username, checkErr = s.setupChecks(ctx, r, c, in.Token, in.Username)
			return checkErr
		},
		limit: s.requestLimit(c),
	}
	if _, admitErr := gate.admit(); admitErr != nil {
		return PendingCeremony{}, admitErr
	}
	user := access.User{Username: username, Role: access.RoleAdmin, Enabled: true, Owner: true, WebAuthnHandle: access.GenerateWebAuthnHandle()}
	now := s.now()
	options, ceremony, err := set.BeginRegistration(&user, nil, in.Origin, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	id, err := s.pending.put(purposeSetup, pending{user: user, setupToken: spend, ceremony: ceremony}, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// SetupPasskeyFinish verifies the attestation of the setup ceremonyID began,
// then in one Update spends the token the begin peeked, asks the Policy
// (OpCreateUser, ViaSetup), and creates the admin, its passkey and a full
// session whose AuthTime is the challenge's issuance. A concurrent setup that won is ErrSetupComplete or
// access.ErrTokenInvalid, with nothing written. A plain c is
// access.ErrHTTPSRequired, an unknown, spent, expired or other ceremony
// access.ErrCeremonyInvalid, and ErrSetupTokenRequired, the ceremony spent,
// when the begin carried no token and the setup rule now asks c for one.
func (s *Service) SetupPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (SignedIn, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, err := s.beginOver(plainRefused, c.Secure)
	if err != nil {
		return SignedIn{}, err
	}
	var (
		set   wiring.PasskeyOps
		entry pending
		cred  access.PasskeyCredential
	)
	return s.createSession(ctx, r, c, &sessionOp{
		method: access.MethodPasskey,
		prepare: func(*ratelimit.Reservation) error {
			var on bool
			if set, on = r.passkeyOps(); !on {
				return ErrPasskeysUnavailable
			}
			now := s.now()
			var ok bool
			if entry, ok = s.pending.take(ceremonyID, purposeSetup, now); !ok {
				return access.ErrCeremonyInvalid
			}
			if err := s.tokenlessSetupHolds(ctx, r, c, entry.setupToken); err != nil {
				return err
			}
			var verifyErr error
			cred, verifyErr = set.FinishRegistration(&entry.user, entry.ceremony, body, now)
			return verifyErr
		},
		in: func(tx Tx) (*access.User, error) {
			now := s.now()
			user := entry.user
			user.CreatedAt, user.UpdatedAt = now, now
			if err := s.createFirstUser(ctx, tx, entry.setupToken, &user); err != nil {
				return nil, err
			}
			if _, err := s.addPasskey(ctx, tx, set, user.ID, &cred); err != nil {
				return nil, err
			}
			return &user, nil
		},
		fill:     func(sess *access.Session) { sess.AuthTime = proofTime(entry.ceremony.Issued(), sess.CreatedAt) },
		announce: announceCreated,
	})
}
