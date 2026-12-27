package account

import (
	"context"
	"io"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// Registration is the input of RegisterPassword.
type Registration struct {
	Password access.Secret
	Username string
}

// RegistrationPasskey is the input of RegisterPasskeyBegin.
type RegistrationPasskey struct {
	Username string
}

// RegisterPassword creates a regular account with a password under
// Rules.Registration, signed in under RegistrationOpen and Waiting under
// RegistrationApproval, in one Update re-checking the mode and the cap, or as
// a Pending NextEnrol under Rules.RequireSecondFactor. Refusals, in order:
// access.ErrHTTPSRequired; c's IP request limit; ErrRegistrationClosed, before
// owner setup too; the name and password rules; the Policy (ViaRegistration);
// ErrSSOOnly; ErrRegistrationFull; c's IP attempt; the breach lookup;
// ErrUsernameTaken; a full table of drafts *ratelimit.RefusedError.
func (s *Service) RegisterPassword(ctx context.Context, c Client, in Registration) (RegistrationResult, error) { //nolint:gocritic // hugeParam: the request's Client and input, read once
	var box outbox
	defer s.send(&box)
	r, err := s.registrationBegin(c)
	if err != nil {
		return RegistrationResult{}, err
	}
	var username string
	checks := func() error {
		var checkErr error
		if username, checkErr = s.registrationChecks(ctx, r, in.Username); checkErr != nil {
			return checkErr
		}
		return checkPassword(r, username, in.Password)
	}
	if r.RequireSecondFactor {
		out, draftErr := s.passwordDraft(ctx, r, c, in.Password, nil, func() (access.User, draftOf, error) {
			if checkErr := checks(); checkErr != nil {
				return access.User{}, draftOf{}, checkErr
			}
			return s.newAccount(username, access.RoleUser), draftOf{via: ViaRegistration}, nil
		})
		return RegistrationResult{Pending: out.Pending}, draftErr
	}
	var base access.User
	out, err := s.complete(ctx, &box, r, c, &sessionOp{
		method: access.MethodPassword,
		gate:   admission{refusals: checks, limit: s.ipAttempt(c)},
		prepare: func(*ratelimit.Reservation) error {
			if breachErr := s.checkBreach(ctx, r, in.Password, nil); breachErr != nil {
				return breachErr
			}
			hash, hashErr := (&draftOf{via: ViaRegistration}).hash(ctx, s.hashes, in.Password.Reveal())
			base = s.newAccount(username, access.RoleUser)
			base.PasswordHash = hash
			return hashErr
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			user := base
			return &user, registrantIn(ctx, tx, r, &user)
		},
		announce: announceCreated,
	})
	switch {
	case err != nil:
		return RegistrationResult{}, err
	case out.waiting != nil:
		return RegistrationResult{Waiting: &Waiting{User: out.waiting}}, nil
	}
	return RegistrationResult{SignedIn: out.SignedIn}, nil
}

// RegisterPasskeyBegin starts registering a regular account with a passkey
// at c's page origin under Rules.Registration: after the transport refusal and c's IP request
// limit, passkeys off is ErrPasskeysUnavailable, then RegisterPassword's
// refusals before its IP attempt but the password rule, then a full table
// of registration ceremonies *ratelimit.RefusedError. A passkey meets
// Rules.RequireSecondFactor, so no draft is kept.
func (s *Service) RegisterPasskeyBegin(ctx context.Context, c Client, in RegistrationPasskey) (PendingCeremony, error) { //nolint:gocritic // hugeParam: the request's Client and input, read once
	r, err := s.registrationBegin(c)
	if err != nil {
		return PendingCeremony{}, err
	}
	set, on := r.passkeyOps()
	if !on {
		return PendingCeremony{}, ErrPasskeysUnavailable
	}
	username, err := s.registrationChecks(ctx, r, in.Username)
	if err != nil {
		return PendingCeremony{}, err
	}
	user := s.newAccount(username, access.RoleUser)
	now := s.now()
	options, ceremony, err := set.BeginRegistration(&user, nil, pageOrigin(c), now)
	if err != nil {
		return PendingCeremony{}, err
	}
	id, err := s.pending.put(purposeRegistration, pending{user: user, ceremony: ceremony}, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// RegisterPasskeyFinish verifies the attestation of the registration ceremonyID
// began, then in one Update re-checks the mode, the Policy, the stored SSO mode
// and the cap (admitRegistrantIn) and creates the account with its passkey:
// under RegistrationOpen signed in by passkey, AuthTime the challenge's
// issuance, under RegistrationApproval
// Waiting. A plain c is access.ErrHTTPSRequired, an unknown, spent, expired or
// other ceremony access.ErrCeremonyInvalid, and a taken name ErrUsernameTaken.
func (s *Service) RegisterPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (EnrolmentResult, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	var box outbox
	defer s.send(&box)
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return EnrolmentResult{}, err
	}
	var (
		set   wiring.PasskeyOps
		entry pending
		cred  access.PasskeyCredential
	)
	out, err := s.complete(ctx, &box, r, c, &sessionOp{
		method:      access.MethodPasskey,
		multiFactor: true,
		prepare: func(*ratelimit.Reservation) error {
			var on bool
			if set, on = r.passkeyOps(); !on {
				return ErrPasskeysUnavailable
			}
			now := s.now()
			var ok bool
			if entry, ok = s.pending.take(ceremonyID, purposeRegistration, now); !ok {
				return access.ErrCeremonyInvalid
			}
			var verifyErr error
			cred, verifyErr = set.FinishRegistration(&entry.user, entry.ceremony, body, now)
			return verifyErr
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			now := s.now()
			user := entry.user
			user.CreatedAt, user.UpdatedAt = now, now
			if admitErr := s.admitRegistrantIn(ctx, tx, r, &user); admitErr != nil {
				return nil, admitErr
			}
			if _, addErr := s.addPasskey(ctx, tx, &set, user.ID, &cred); addErr != nil {
				return nil, addErr
			}
			return &user, nil
		},
		fill:     func(sess *access.Session) { sess.AuthTime = proofTime(entry.ceremony.Issued(), sess.CreatedAt) },
		announce: announceCreated,
	})
	switch {
	case err != nil:
		return EnrolmentResult{}, err
	case out.waiting != nil:
		return EnrolmentResult{Waiting: &Waiting{User: out.waiting}}, nil
	}
	return EnrolmentResult{SignedIn: out.SignedIn}, nil
}

// registrationBegin is the head of each registration begin: the transport
// refusal, then c's IP request limit before every other check, so a refused
// call is counted too and one address bounds its breach lookups, store
// reads and hashes. RegisterPasskeyFinish charges nothing: it completes
// only the take-once ceremony a charged begin stored.
func (s *Service) registrationBegin(c Client) (opRules, error) { //nolint:gocritic // hugeParam: the request's Client
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return opRules{}, err
	}
	if _, err := s.requestLimit(c)(); err != nil {
		return opRules{}, err
	}
	return r, nil
}

// registrationChecks is a registration's refusals before its IP attempt, but
// the password rule: the mode and owner setup, the username rule, the
// Policy, the stored SSO mode, and the waiting cap. It returns the canonical
// username.
func (s *Service) registrationChecks(ctx context.Context, r opRules, name string) (string, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if r.Registration == RegistrationOff {
		return "", ErrRegistrationClosed
	}
	if err := ownerSetUp(ctx, s.store); err != nil {
		return "", answer(err)
	}
	username, err := canonicalUsername(name)
	if err != nil {
		return "", err
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaRegistration, Role: access.RoleUser}); err != nil {
		return "", err
	}
	if err := s.localAllowed(ctx, &access.User{Role: access.RoleUser, Enabled: true}); err != nil {
		return "", err
	}
	if err := waitingRoom(ctx, s.store, r); err != nil {
		return "", answer(err)
	}
	return username, nil
}

// admitRegistrantIn is registrantIn for an operation whose own begin
// checked nothing under its r, a draft's or a passkey registration's
// finish: ErrRegistrationClosed while the mode is off, then the Policy.
func (s *Service) admitRegistrantIn(ctx context.Context, tx Tx, r opRules, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if r.Registration == RegistrationOff {
		return refuse(ErrRegistrationClosed)
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaRegistration, Role: u.Role}); err != nil {
		return refuse(err)
	}
	return registrantIn(ctx, tx, r, u)
}

// registrantIn creates u, a registration's regular account, inside tx under
// the operation's r, re-checking the stored state its checks read: refused
// before owner setup, under the stored mode SSOOnly and at the waiting cap.
// Under RegistrationApproval u is created disabled and waiting for approval.
func registrantIn(ctx context.Context, tx Tx, r opRules, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if err := ownerSetUp(ctx, tx); err != nil {
		return err
	}
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	if err := waitingRoom(ctx, tx, r); err != nil {
		return err
	}
	if r.Registration == RegistrationApproval {
		u.Enabled, u.WaitingApproval = false, true
	}
	return refusedBy(tx.CreateUser(ctx, u), ErrUsernameTaken)
}

// ownerSetUp refuses a registration while tx holds no user, so the first
// account is always setup's owner: ErrRegistrationClosed.
func ownerSetUp(ctx context.Context, tx Tx) error {
	n, err := tx.UserCount(ctx)
	switch {
	case err != nil:
		return err
	case n == 0:
		return refuse(ErrRegistrationClosed)
	}
	return nil
}

// waitingRoom refuses a registration under RegistrationApproval while tx
// holds Rules.MaxWaitingRegistrations waiting accounts: ErrRegistrationFull.
func waitingRoom(ctx context.Context, tx Tx, r opRules) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if r.Registration != RegistrationApproval {
		return nil
	}
	waiting, err := tx.UsersWaiting(ctx, r.MaxWaitingRegistrations)
	switch {
	case err != nil:
		return err
	case len(waiting) >= r.MaxWaitingRegistrations:
		return refuse(ErrRegistrationFull)
	}
	return nil
}
