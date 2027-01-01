package account

import (
	"context"
	"io"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// Registration is the input of RegisterPassword.
type Registration struct {
	Password masked.Secret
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
func (s *Service) RegisterPassword(ctx context.Context, c Client, in Registration) (RegistrationResult, error) {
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
		if r.OwnerPasswordsOnly {
			return ErrPasswordOwnerOnly
		}
		return checkPassword(r, username, in.Password)
	}
	if r.RequireSecondFactor {
		out, draftErr := s.passwordDraft(ctx, r, c, in.Password, nil, func() (access.User, draftOf, error) {
			if checkErr := checks(); checkErr != nil {
				return access.User{}, draftOf{}, checkErr
			}
			return s.newAccount(username, s.orderPeoplesRights(r.RegistrationRights)), draftOf{via: ViaRegistration}, nil
		})
		return RegistrationResult{Pending: out.Pending}, draftErr
	}
	var base access.User
	out, err := s.complete(ctx, r, c, &sessionOp{
		method: access.MethodPassword,
		gate:   admission{refusals: checks, limit: s.ipAttempt(c)},
		prepare: func(*ratelimit.Reservation) error {
			if breachErr := s.checkBreach(ctx, r, in.Password, nil); breachErr != nil {
				return breachErr
			}
			hash, hashErr := (&draftOf{via: ViaRegistration}).hash(ctx, s.hashes, in.Password.Reveal())
			base = s.newAccount(username, s.orderPeoplesRights(r.RegistrationRights))
			base.PasswordHash = hash
			return hashErr
		},
		in: func(tx Tx) (*access.User, error) {
			user := base
			return &user, s.registrantIn(ctx, tx, r, &user)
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
func (s *Service) RegisterPasskeyBegin(ctx context.Context, c Client, in RegistrationPasskey) (PendingCeremony, error) {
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
	return s.beginNewcomersPasskey(ctx, r, &set, c, purposeRegistration, pending{user: s.newAccount(username, s.orderPeoplesRights(r.RegistrationRights))})
}

// RegisterPasskeyFinish verifies the attestation of the registration ceremonyID
// began, then in one Update re-checks the mode, the Policy, the stored SSO mode
// and the cap (admitRegistrantIn) and creates the account with its passkey:
// under RegistrationOpen signed in by passkey, AuthTime the challenge's
// issuance, under RegistrationApproval
// Waiting. A plain c is access.ErrHTTPSRequired, an unknown, spent, expired or
// other ceremony access.ErrCeremonyInvalid, and a taken name ErrUsernameTaken.
func (s *Service) RegisterPasskeyFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (EnrolmentResult, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return EnrolmentResult{}, err
	}
	var (
		set   wiring.PasskeyOps
		entry pending
		cred  access.PasskeyCredential
	)
	out, err := s.complete(ctx, r, c, &sessionOp{
		method:      access.MethodPasskey,
		multiFactor: true,
		prepare: func(*ratelimit.Reservation) (err error) {
			set, entry, cred, err = s.newcomersPasskey(r, purposeRegistration, ceremonyID, body)
			return err
		},
		in: func(tx Tx) (*access.User, error) {
			now := s.now()
			user := entry.user
			user.CreatedAt, user.UpdatedAt = now, now
			if _, admitErr := passkeyHolderIn(ctx, tx, r.Rules, set.ID, &user, s.admitRegistrantIn(ctx, tx, r, &user)); admitErr != nil {
				return nil, admitErr
			}
			if _, addErr := s.addPasskey(ctx, tx, &set, &user, &cred); addErr != nil {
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

// beginNewcomersPasskey starts the passkey ceremony of purpose at c's page origin
// for v's user, an account its finish creates, and keeps v with it.
func (s *Service) beginNewcomersPasskey(ctx context.Context, r opRules, set *wiring.PasskeyOps, c Client, purpose pendingPurpose, v pending) (PendingCeremony, error) {
	if _, err := read(ctx, s, func(tx Tx) (*access.User, error) { return passkeyHolderIn(ctx, tx, r.Rules, set.ID, &v.user, nil) }); err != nil {
		return PendingCeremony{}, err
	}
	now := s.now()
	options, ceremony, err := set.BeginRegistration(&v.user, nil, pageOrigin(c), now)
	if err != nil {
		return PendingCeremony{}, err
	}
	v.ceremony = ceremony
	id, err := s.pending.put(purpose, v, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// newcomersPasskey takes the ceremonyID of purpose, begun for an account its
// finish creates, and verifies the attestation body under it.
func (s *Service) newcomersPasskey(r opRules, purpose pendingPurpose, ceremonyID string, body io.Reader) (set wiring.PasskeyOps, entry pending, cred access.PasskeyCredential, err error) {
	set, on := r.passkeyOps()
	if !on {
		return set, entry, cred, ErrPasskeysUnavailable
	}
	now := s.now()
	entry, found := s.pending.take(ceremonyID, purpose, now)
	if !found {
		return set, entry, cred, access.ErrCeremonyInvalid
	}
	cred, err = set.FinishRegistration(&entry.user, entry.ceremony, body, now)
	return set, entry, cred, err
}

// registrationBegin is the head of each registration begin: the transport
// refusal, then c's IP request limit before every other check, so a refused
// call is counted too and one address bounds its breach lookups, store
// reads and hashes. RegisterPasskeyFinish charges nothing: it completes
// only the take-once ceremony a charged begin stored.
func (s *Service) registrationBegin(c Client) (opRules, error) {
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
func (s *Service) registrationChecks(ctx context.Context, r opRules, name string) (string, error) {
	if r.Registration == RegistrationOff || s.noneLeft(r.RegistrationRights) {
		return "", ErrRegistrationClosed
	}
	if err := s.view(ctx, func(tx Tx) error { return s.ownerSetUp(ctx, tx) }); err != nil {
		return "", err
	}
	username, err := canonicalAddress(name)
	if err != nil {
		return "", err
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaRegistration, Rights: r.RegistrationRights}); err != nil {
		return "", err
	}
	if err := s.localAllowed(ctx, &access.User{Enabled: true}); err != nil {
		return "", err
	}
	if err := s.view(ctx, func(tx Tx) error { return waitingRoom(ctx, tx, r) }); err != nil {
		return "", err
	}
	return username, nil
}

// admitRegistrantIn is registrantIn for an operation whose own begin
// checked nothing under its r, a draft's or a passkey registration's
// finish: ErrRegistrationClosed while the mode is off, then the Policy on the
// rights r gives now.
func (s *Service) admitRegistrantIn(ctx context.Context, tx Tx, r opRules, u *access.User) error {
	u.Rights = s.orderPeoplesRights(r.RegistrationRights)
	if r.Registration == RegistrationOff || s.noneLeft(r.RegistrationRights) {
		return refuse(ErrRegistrationClosed)
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaRegistration, Rights: u.Rights}); err != nil {
		return refuse(err)
	}
	return s.registrantIn(ctx, tx, r, u)
}

// registrantIn creates u, a registration's regular account, inside tx under
// the operation's r, re-checking the stored state its checks read: refused
// before owner setup, under the stored mode SSOOnly and at the waiting cap.
// Under RegistrationApproval u is created disabled and waiting for approval.
func (s *Service) registrantIn(ctx context.Context, tx Tx, r opRules, u *access.User) error {
	if err := s.ownerSetUp(ctx, tx); err != nil {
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

// ownerSetUp refuses a registration while nobody has set the app up, so the
// first account is always setup's owner: ErrRegistrationClosed.
func (s *Service) ownerSetUp(ctx context.Context, tx Tx) error {
	open, err := s.toSetUp(ctx, tx)
	if err == nil && open {
		err = refuse(ErrRegistrationClosed)
	}
	return err
}

// waitingRoom refuses a registration under RegistrationApproval while tx
// holds Rules.MaxWaitingRegistrations waiting accounts: ErrRegistrationFull.
func waitingRoom(ctx context.Context, tx Tx, r opRules) error {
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
