package account

import (
	"context"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/urlform"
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
	Ticket masked.Secret
	Next   Next
	// Methods are the offer for Next on this request's transport, the only
	// one it finishes on: passkey only at an origin the relying party
	// accepts. No later step accepts another method, and each passkey step
	// also needs Rules.MethodUsable's yes as it stands then.
	Methods   []access.Method
	Recovered bool // a NextEnrol that completes a recovery
	// ByLink is set while a link by mail is what goes on.
	ByLink *ByLink
}

// ByLink is what a pending sign-in that a link opened has to tell: its page knows no
// name yet, and its person says whether their API keys and invites end with the old
// password.
type ByLink struct {
	Username string
	// APIKeys and Invites are how many there are, at NextSetCredential alone: once
	// the second factor is passed.
	APIKeys, Invites int
}

// LoginResult is a password sign-in's answer: Pending when the sign-in
// needs another step, CredentialSet when the step replaced a temporary
// password, else SignedIn.
type LoginResult struct {
	Pending       *Pending
	CredentialSet *CredentialSet
	SignedIn      SignedIn
}

// ticket is what a pending sign-in carries to its next step.
type ticket struct {
	// draft is the creation a draft's enrolment finish runs; nil for an
	// existing user's ticket.
	draft *draftOf
	// temporary is the hash of the temporary password that minted the
	// ticket or its predecessor, which SetCredentialPassword refuses as the
	// new password; zero for a ticket a password minted.
	temporary access.Hash
	// given is who gave that password.
	given given
	// sentTo is the address of the link by mail that opened the ticket, empty for
	// every other: the old password stays in force until the ticket's end, and
	// the link is asked again there (recoveryGoesOnIn), with sentAt, when it was made.
	sentTo string
	sentAt time.Time
	// staged is the password SetCredentialPassword hashed under
	// Rules.RequireSecondFactor, which the enrolment finish writes.
	staged access.Hash
	// page is step 1's page origin, kept for every later method decision
	// that revisits step 1's offer, under the current rules; a ceremony begin
	// still checks its own page against the relying party.
	page    urlform.Origin
	next    Next
	methods []access.Method
	// binding is step 1's browser, its reservation's, which every later
	// step's Attempt passes.
	binding ratelimit.Binding
	// generation is the user's RecoveryGeneration a ticket that recovers was
	// minted under; the ticket goes on only while it is stored.
	generation uint64
	// digest is the PasswordHash step 1 left stored; the next step goes on
	// only while the stored hash still matches it.
	digest access.HashKey
	// recovered is the key of the recovery code hash that matched; the
	// enrolment finish spends that code. Zero when none matched.
	recovered access.HashKey
	failed    bool // a second step on it was refused and journalled
	// keepKeys is the person's word, at a link's end, that their API keys and the
	// invites they gave stay (stakes).
	keepKeys bool
	stakes   stakes
	// proved marks a recovery's NextSetCredential reached through
	// the second factor the user kept, so the chosen password needs no
	// enrolment under Rules.RequireSecondFactor.
	proved bool
}

// recovers reports whether t came by a temporary password or a link by mail: it leads
// to a new credential and never to a session.
func (t *ticket) recovers() bool { return !t.temporary.IsZero() || t.sentTo != "" }

// backs reports whether t is an existing user's ticket: a next step and no
// draft. A draft's ticket backs nothing; its draft backs its creation.
func (t *ticket) backs() bool { return t != nil && t.next != "" && t.draft == nil }

// secondFactorHeld is the one predicate of whether u, read through tx under
// r, holds a second factor: a usable TOTP record, or under
// Rules.RequireSecondFactor a password and a usable passkey. Held means
// usable, so a record totpOn turns off reads as absent.
func secondFactorHeld(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) {
	return heldWithout(ctx, tx, r, u, credential{})
}

// usableTOTP reports whether u holds a TOTP record that reads as present.
func usableTOTP(ctx context.Context, tx Tx, r opRules, u *access.User) (bool, error) {
	if !totpOn(r) {
		return false, nil
	}
	_, found, err := tx.TOTPByUserID(ctx, u.ID)
	return found, err
}

// passkeysAllowed reports whether passkeys sign u in under r with rpID
// published: rpID is set and Rules.MethodUsable allows passkeys.
func passkeysAllowed(ctx context.Context, tx Tx, r Rules, rpID string, u *access.User) bool {
	return rpID != "" && methodUsable(ctx, tx, r, u, access.MethodPasskey)
}

// usablePasskeys counts u's passkeys that sign in now, leaving out gone:
// registered under rpID while passkeysAllowed. It is the one passkey count
// of every reader, so a passkey under an old relying-party ID never counts.
func usablePasskeys(ctx context.Context, tx Tx, r Rules, rpID string, u *access.User, gone credential) (int, error) {
	if !passkeysAllowed(ctx, tx, r, rpID, u) {
		return 0, nil
	}
	return passkeysLeft(ctx, tx, u.ID, rpID, gone)
}

// pageOrigin is the origin of the page c's request came from, c.Origin;
// the zero Origin for a plain c, since the standard offers a passkey over
// a secure transport only (rule 1.9).
func pageOrigin(c Client) urlform.Origin {
	if !c.Secure {
		return urlform.Origin{}
	}
	return c.Origin
}

// passkeyOffered reports whether a ceremony begun from page would pass the
// relying party's origin check, the one every ceremony start applies, so an
// offer never names a ceremony the start refuses
// (WebAuthn Level 3 §5.1.3, §5.1.4).
func (r *opRules) passkeyOffered(page urlform.Origin) bool {
	return r.passkeysOn && r.passkeys.CheckOrigin(page) == nil
}

// methodUsable is Rules.MethodUsable, nil allowing every method.
func methodUsable(ctx context.Context, tx Tx, r Rules, u *access.User, m access.Method) bool {
	return r.MethodUsable == nil || r.MethodUsable(ctx, tx, u, m)
}

// ticketMethods decides a ticket's Methods at every mint, reading through
// tx: the app's set for next at page (step 1's page, ticket.page), then
// ErrNoUsableMethod for an empty set, then ErrEnrolNeedsKnownDevice for a
// NextEnrol of an existing account from a device that is not known
// (unknownDevice, by enrols). refused is the mint's answer; err a store error.
func (s *Service) ticketMethods(ctx context.Context, tx Tx, r opRules, u *access.User, page urlform.Origin, next Next, unknownDevice bool) (methods []access.Method, refused, err error) {
	set, err := s.appMethods(ctx, tx, r, u, page, next)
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
// totp by totpOn, and to enrol by totpNew, passkey by passkeysAllowed at a page passkeyOffered admits (and, as a second factor, a
// usable passkey held; as an owner's set credential never, which would take
// the break-glass path), and recovery_code when held and the enrolment it
// leads to is not empty. Under the rule a set password must still enrol, so
// it needs that enrolment too.
func (s *Service) appMethods(ctx context.Context, tx Tx, r opRules, u *access.User, page urlform.Origin, next Next) ([]access.Method, error) {
	return s.methodsWhere(ctx, tx, r, u, r.passkeyOffered(page), next)
}

// methodsWhere is appMethods at a page where passkeys are offered or not.
func (s *Service) methodsWhere(ctx context.Context, tx Tx, r opRules, u *access.User, offered bool, next Next) ([]access.Method, error) {
	rpID := r.rpID()
	passkeys := offered && passkeysAllowed(ctx, tx, r.Rules, rpID, u)
	var enrol []access.Method
	if s.totpNew(r) {
		enrol = append(enrol, access.MethodTOTP)
	}
	if passkeys {
		enrol = append(enrol, access.MethodPasskey)
	}
	switch next {
	case NextEnrol:
		return enrol, nil
	case NextSetCredential:
		return settable(r.Rules, u, len(enrol) > 0, passkeys), nil
	default:
		return secondFactors(ctx, tx, r, u, rpID, passkeys, len(enrol) > 0)
	}
}

// settable is appMethods' NextSetCredential set for u, where canEnrol says
// whether a second factor may be enrolled and passkeys whether passkeys are
// offered.
func settable(r Rules, u *access.User, canEnrol, passkeys bool) []access.Method {
	if r.RequireSecondFactor && !canEnrol {
		return nil
	}
	var set []access.Method
	if !r.passwordRests(u) {
		set = append(set, access.MethodPassword)
	}
	if passkeys && !isOwner(u) {
		set = append(set, access.MethodPasskey)
	}
	return set
}

// secondFactors is appMethods' NextSecondFactor set: a usable TOTP, a usable
// passkey while passkeys are allowed, and a recovery code held while the
// enrolment it leads to is not empty.
func secondFactors(ctx context.Context, tx Tx, r opRules, u *access.User, rpID string, passkeys, canEnrol bool) ([]access.Method, error) {
	var set []access.Method
	held, err := usableTOTP(ctx, tx, r, u)
	if err != nil {
		return nil, err
	}
	if held {
		set = append(set, access.MethodTOTP)
	}
	if passkeys {
		n, err := passkeysLeft(ctx, tx, u.ID, rpID, credential{})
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
func (s *Service) pendAt(ctx context.Context, tx Tx, r opRules, u *access.User, page urlform.Origin, binding ratelimit.Binding) (entry *pending, refused, err error) {
	asks, err := s.asksSecondFactor(ctx, tx, r, u, page)
	switch {
	case err != nil:
		return nil, nil, err
	case !asks && !r.RequireSecondFactor:
		return nil, nil, nil
	}
	next := NextSecondFactor
	if !asks {
		next = NextEnrol
	}
	enrolling, err := s.enrolsIn(ctx, tx, binding.Browser(), u)
	if err != nil {
		return nil, nil, err
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, page, next, !enrolling)
	if err != nil || refused != nil {
		return nil, refused, err
	}
	return &pending{user: *u, ticket: ticket{next: next, methods: methods, digest: u.PasswordHash.Key(), binding: binding, page: page}}, nil, nil
}

// asksSecondFactor reports whether a password sign-in of u at page takes
// pendAt's NextSecondFactor branch: u holds a second factor
// (secondFactorHeld), or, under Rules.RequireSecondFactor, the app's set
// offers a second step there, a saved recovery code included. It decides
// the branch only: ticketMethods can still refuse the offer.
func (s *Service) asksSecondFactor(ctx context.Context, tx Tx, r opRules, u *access.User, page urlform.Origin) (bool, error) {
	held, err := secondFactorHeld(ctx, tx, r, u)
	if err != nil || held || !r.RequireSecondFactor {
		return held, err
	}
	codes, err := s.appMethods(ctx, tx, r, u, page, NextSecondFactor)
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
func (s *Service) replaceTicket(ticket masked.Secret, entry *pending) (*Pending, error) {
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
	p := &Pending{Ticket: masked.NewSecret(id), Next: v.ticket.next, Methods: slices.Clone(v.ticket.methods), Recovered: v.ticket.recovered != access.HashKey{}}
	if v.ticket.sentTo != "" {
		p.ByLink = &ByLink{Username: v.user.Username, APIKeys: v.ticket.stakes.keys, Invites: v.ticket.stakes.invites}
	}
	return p
}
