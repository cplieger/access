package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/access/ratelimit"
)

// Next is the step a pending sign-in needs before it completes, by its wire
// name.
type Next string

const (
	// NextSecondFactor is a second factor the user holds.
	NextSecondFactor Next = "second_factor"
	// NextSetCredential is a password or passkey of the user's own choosing.
	NextSetCredential Next = "set_credential" //nolint:gosec // G101: a step's wire name, not a credential
	// NextEnrol is a first second factor to bind, which
	// Rules.RequireSecondFactor demands.
	NextEnrol Next = "enrol"
)

// Pending is a sign-in whose first factor verified and that needs Next.
type Pending struct {
	// Ticket lasts ten minutes, held by the client in memory and sent in a
	// body only. docs/configuration.md "Pending sign-ins" says what drops
	// it and what each later step checks again in its own write.
	Ticket access.Secret
	Next   Next
	// Methods are the offer for Next on this request's transport, the only
	// one it finishes on: passkey only at an origin the relying party
	// accepts. No later step accepts another method, and each passkey step
	// also needs Rules.MethodUsable's yes as it stands then.
	Methods   []access.Method
	Recovered bool // a NextEnrol that completes a recovery
}

// LoginResult is a password sign-in's answer: Pending when the sign-in
// needs another step, else SignedIn.
type LoginResult struct {
	Pending  *Pending
	SignedIn SignedIn
}

// ticket is what a pending sign-in carries to its next step.
type ticket struct {
	// draft is the creation a draft's enrolment finish runs; nil for an
	// existing user's ticket.
	draft *draftOf
	// staged is the password SetCredentialPassword hashed under
	// Rules.RequireSecondFactor, which the enrolment finish writes.
	staged access.Hash
	// page is step 1's page origin, kept for every later method decision
	// that revisits step 1's offer, under the current rules; a ceremony begin
	// still checks its own page against the relying party.
	page    access.Origin
	next    Next
	methods []access.Method
	// binding is step 1's device trust, its reservation's: the sign-in's
	// one trust decision, which every later step's Attempt passes.
	binding ratelimit.Binding
	// generation is the user's RecoveryGeneration an admin code's ticket was
	// minted under; the ticket goes on only while it is stored.
	generation uint64
	// code is the digest of the admin code that minted the ticket or its
	// predecessor; zero for any other ticket.
	code admincode.Digest
	// digest is the PasswordHash step 1 left stored; the next step goes on
	// only while the stored hash still matches it.
	digest access.HashKey
	// recovered is the key of the recovery code hash that matched; the
	// enrolment finish spends that code. Zero when none matched.
	recovered access.HashKey
	failed    bool // a second step on it was refused and journalled
}

// backs reports whether t is an existing user's ticket: a next step and no
// draft. A draft's ticket backs nothing; its draft backs its creation.
func (t *ticket) backs() bool { return t != nil && t.next != "" && t.draft == nil }

// recovers reports whether t is a recovery's ticket, one an admin code
// minted, which its finish spends (spendTicketIn).
func (t *ticket) recovers() bool { return t.code != admincode.Digest{} }

// secondFactorHeld is the one predicate of whether u, read through tx under
// r, holds a second factor: a usable TOTP record, or under
// Rules.RequireSecondFactor a password and a usable passkey. Held means
// usable, so a record totpOn turns off reads as absent.
func (s *Service) secondFactorHeld(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	return s.heldWithout(ctx, tx, r, u, credential{})
}

// usableTOTP reports whether u holds a TOTP record that reads as present.
func (s *Service) usableTOTP(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if !s.totpOn(r) {
		return false, nil
	}
	_, found, err := tx.TOTPByUserID(ctx, u.ID)
	return found, err
}

// passkeysAllowed reports whether passkeys sign u in under r with rpID
// published: rpID is set and Rules.MethodUsable allows passkeys.
func passkeysAllowed(ctx context.Context, tx Tx, r Rules, rpID string, u *access.User) bool { //nolint:gocritic // hugeParam: the operation's one Rules value
	return rpID != "" && methodUsable(ctx, tx, r, u, access.MethodPasskey)
}

// usablePasskeys counts u's passkeys that sign in now, leaving out gone:
// registered under rpID while passkeysAllowed. It is the one passkey count
// of every reader, so a passkey under an old relying-party ID never counts.
func usablePasskeys(ctx context.Context, tx Tx, r Rules, rpID string, u *access.User, gone credential) (int, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if !passkeysAllowed(ctx, tx, r, rpID, u) {
		return 0, nil
	}
	return passkeysLeft(ctx, tx, u.ID, rpID, gone)
}

// pageOrigin is the origin of the page c's request came from, c.Origin;
// the zero Origin for a plain c, since the standard offers a passkey over
// a secure transport only (rule 1.9).
func pageOrigin(c Client) access.Origin { //nolint:gocritic // hugeParam: the request's Client, read once
	if !c.Secure {
		return access.Origin{}
	}
	return c.Origin
}

// passkeyOffered reports whether a ceremony begun from page would pass the
// relying party's origin check, the one every ceremony start applies, so an
// offer never names a ceremony the start refuses
// (WebAuthn Level 3 §5.1.3, §5.1.4).
func (r *opRules) passkeyOffered(page access.Origin) bool {
	return r.passkeysOn && r.passkeys.CheckOrigin(page) == nil
}

// methodUsable is Rules.MethodUsable, nil allowing every method.
func methodUsable(ctx context.Context, tx Tx, r Rules, u *access.User, m access.Method) bool { //nolint:gocritic // hugeParam: the operation's one Rules value
	return r.MethodUsable == nil || r.MethodUsable(ctx, tx, u, m)
}

// ticketMethods decides a ticket's Methods at every mint, reading through
// tx: the app's set for next at page (step 1's page, ticket.page), then
// ErrNoUsableMethod for an empty set, then ErrEnrolNeedsKnownDevice for a
// NextEnrol of an existing account from a device that is not known
// (unknownDevice). refused is the mint's answer; err a store error.
func (s *Service) ticketMethods(ctx context.Context, tx Tx, r opRules, u *access.User, page access.Origin, next Next, unknownDevice bool) (methods []access.Method, refused, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	set, err := s.appMethods(ctx, tx, r, u, r.passkeyOffered(page), next, credential{})
	switch {
	case err != nil:
		return nil, nil, err
	case len(set) == 0:
		return nil, ErrNoUsableMethod, nil
	case next == NextEnrol && unknownDevice:
		return nil, ErrEnrolNeedsKnownDevice, nil
	}
	return set, nil, nil
}

// appMethods is next's methods under the app's switches, one per method:
// totp by totpOn, password by Rules.DisablePasswordLogin, passkey by
// passkeysAllowed while offered, a passkey ceremony able to start where the
// step runs (passkeyOffered at its page; and, as a second factor, a usable
// passkey held; as an owner's set credential never, which would take the
// break-glass path), and recovery_code when held and the enrolment it leads
// to is not empty. Under the rule a set password must still enrol, so it
// needs that enrolment too.
func (s *Service) appMethods(ctx context.Context, tx Tx, r opRules, u *access.User, offered bool, next Next, gone credential) ([]access.Method, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	rpID := r.rpID()
	passkeys := offered && passkeysAllowed(ctx, tx, r.Rules, rpID, u)
	var enrol []access.Method
	if s.totpOn(r) {
		enrol = append(enrol, access.MethodTOTP)
	}
	if passkeys {
		enrol = append(enrol, access.MethodPasskey)
	}
	switch next {
	case NextEnrol:
		return enrol, nil
	case NextSetCredential:
		var set []access.Method
		if !r.DisablePasswordLogin && (!r.RequireSecondFactor || len(enrol) > 0) && methodUsable(ctx, tx, r.Rules, u, access.MethodPassword) {
			set = append(set, access.MethodPassword)
		}
		if passkeys && !isOwner(u) {
			set = append(set, access.MethodPasskey)
		}
		return set, nil
	default:
		return s.secondFactors(ctx, tx, r, u, rpID, passkeys, len(enrol) > 0, gone)
	}
}

// secondFactors is appMethods' NextSecondFactor set, leaving out gone: a
// usable TOTP, a usable passkey while passkeys are allowed, and a recovery
// code held while the enrolment it leads to is not empty.
func (s *Service) secondFactors(ctx context.Context, tx Tx, r opRules, u *access.User, rpID string, passkeys, canEnrol bool, gone credential) ([]access.Method, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	var set []access.Method
	if gone.method != access.MethodTOTP {
		held, err := s.usableTOTP(ctx, tx, r, u)
		if err != nil {
			return nil, err
		}
		if held {
			set = append(set, access.MethodTOTP)
		}
	}
	if passkeys {
		n, err := passkeysLeft(ctx, tx, u.ID, rpID, gone)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			set = append(set, access.MethodPasskey)
		}
	}
	if canEnrol {
		_, found, err := tx.RecoveryCodeByUserID(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		if found {
			set = append(set, access.MethodRecoveryCode)
		}
	}
	return set, nil
}

// pendAt is step 1's decision, in its change, for u whose password
// verified: nil and nil sign in; else the pending sign-in to
// mint, or the refusal that answers instead. binding is step 1's
// reservation's (ratelimit.Reservation.Binding). Under
// Rules.RequireSecondFactor a held recovery code is a second factor (NIST
// SP 800-63B-4, saved recovery codes), so it is asked before any enrolment,
// on every device.
func (s *Service) pendAt(ctx context.Context, tx Tx, r opRules, u *access.User, page access.Origin, binding ratelimit.Binding) (entry *pending, refused, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	next, err := s.secondStepIn(ctx, tx, r, u, r.passkeyOffered(page), credential{})
	if err != nil || next == "" {
		return nil, nil, err
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, page, next, !binding.Trusted())
	if err != nil || refused != nil {
		return nil, refused, err
	}
	return &pending{user: *u, ticket: ticket{next: next, methods: methods, digest: u.PasswordHash.Key(), binding: binding, page: page}}, nil, nil
}

// secondStepIn is the step a password sign-in of u takes once its password
// verified, where a passkey ceremony can start while offered: "" with a
// nil error when it asks no further step.
func (s *Service) secondStepIn(ctx context.Context, tx Tx, r opRules, u *access.User, offered bool, gone credential) (Next, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	asks, err := s.asksSecondFactor(ctx, tx, r, u, offered, gone)
	switch {
	case err != nil:
		return "", err
	case asks:
		return NextSecondFactor, nil
	case r.RequireSecondFactor:
		return NextEnrol, nil
	}
	return "", nil
}

// asksSecondFactor reports whether a password sign-in of u, where a passkey
// ceremony can start while offered, asks a second factor, leaving out
// gone: u holds one (heldWithout), or, under Rules.RequireSecondFactor,
// the app's set offers a second step there, a saved recovery code
// included. It does not judge the offer's methods (ticketMethods).
func (s *Service) asksSecondFactor(ctx context.Context, tx Tx, r opRules, u *access.User, offered bool, gone credential) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	held, err := s.heldWithout(ctx, tx, r, u, gone)
	if err != nil || held || !r.RequireSecondFactor {
		return held, err
	}
	codes, err := s.appMethods(ctx, tx, r, u, offered, NextSecondFactor, gone)
	return len(codes) > 0, err
}

// mintTicket puts entry, a pending sign-in, in the cache and answers it, or
// the cache's refusal (pendingCache.put).
func (s *Service) mintTicket(entry *pending) (*Pending, error) {
	id, err := s.pending.put(entry.ticketPurpose(), *entry, s.now())
	if err != nil {
		return nil, err
	}
	return entry.answer(id), nil
}

// replaceTicket answers entry in place of ticket's live pending sign-in,
// or access.ErrTokenInvalid when that one has ended (pendingCache.replace).
func (s *Service) replaceTicket(ticket access.Secret, entry *pending) (*Pending, error) {
	id, live := s.pending.replace(ticket.Reveal(), *entry, s.now())
	if !live {
		return nil, access.ErrTokenInvalid
	}
	return entry.answer(id), nil
}

// ticketPurpose is the list entry, a pending sign-in, belongs in.
func (v *pending) ticketPurpose() pendingPurpose {
	switch d := v.ticket.draft; {
	case d == nil:
		return purposeSignIn
	case d.via == ViaRegistration:
		return purposeRegistrationDraft
	default:
		return purposeDraft
	}
}

// answer is v, a pending sign-in stored under id, as the caller sees it.
func (v *pending) answer(id string) *Pending {
	return &Pending{Ticket: access.NewSecret(id), Next: v.ticket.next, Methods: slices.Clone(v.ticket.methods), Recovered: v.ticket.recovered != access.HashKey{}}
}
