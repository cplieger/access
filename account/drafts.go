package account

import (
	"context"

	"github.com/cplieger/access"
)

// draftOf is a draft's creation: the path its enrolment finish creates the
// account by, and the hash of the token it spends there, zero for a
// registration and for a setup that asked for none. A direct creation
// derives its password by one too.
type draftOf struct {
	token  access.Hash
	via    CreateVia // ViaSetup, ViaInvite or ViaRegistration
	choice []byte    // a setup's SetupPassword.Choice
}

func (d *draftOf) backs() bool { return d != nil && !d.token.IsZero() }

// hash derives text for d's creation: in the protected share when a token
// backs d, else in the anonymous share, since anyone may start a
// registration or a setup no setup token guards.
func (d *draftOf) hash(ctx context.Context, h hashShares, text string) (access.Hash, error) {
	if d.backs() {
		return h.derive(ctx, d, text)
	}
	return h.deriveAnonymous(ctx, text)
}

// newAccount is the enabled user a setup, an invite or a registration
// creates for username, with a fresh WebAuthn handle.
func (s *Service) newAccount(username string, role access.Role) access.User {
	now := s.now()
	return access.User{Username: username, Role: role, Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now}
}

// hash derives text for entry's later step: as its draft's creation
// (draftOf.hash), else in the protected share its ticket backs.
func (entry *pending) hash(ctx context.Context, h hashShares, text string) (access.Hash, error) {
	if d := entry.ticket.draft; d != nil {
		return d.hash(ctx, h, text)
	}
	return h.derive(ctx, &entry.ticket, text)
}

// passwordDraft is a password setup's, invite acceptance's or
// registration's answer under Rules.RequireSecondFactor: a ticket at
// NextEnrol that holds the would-be account, which only its enrolment finish
// creates, so nothing is written and no token spent. checks are the
// operation's own refusals and answer the would-be user and its creation;
// then the ticket's methods, read through the Store; then c's IP attempt,
// the breach lookup charged by charge (checkBreach) and the hash. A draft
// replaces its token's earlier one (pendingCache.put).
func (s *Service) passwordDraft(ctx context.Context, r opRules, c Client, password access.Secret, charge func() error, checks func() (access.User, draftOf, error)) (LoginResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	var (
		u       access.User
		d       draftOf
		methods []access.Method
		page    = pageOrigin(c)
	)
	gate := admission{
		refusals: func() error {
			var err, refused error
			if u, d, err = checks(); err != nil {
				return err
			}
			if methods, refused, err = s.ticketMethods(ctx, s.store, r, &u, page, NextEnrol, false); err != nil {
				return storeErr(err)
			}
			return refused
		},
		limit: s.ipAttempt(c),
	}
	res, err := gate.admit()
	if err != nil {
		return LoginResult{}, err
	}
	defer res.Cancel() // a draft compares nothing, so every exit cancels, a panic included
	var hash access.Hash
	err = s.checkBreach(ctx, r, password, charge)
	if err == nil {
		hash, err = d.hash(ctx, s.hashes, password.Reveal())
	}
	if err != nil {
		return LoginResult{}, err
	}
	res.Cancel()
	u.PasswordHash = hash
	entry := pending{user: u, ticket: ticket{next: NextEnrol, methods: methods, digest: hash.Key(), draft: &d, binding: res.Binding(), page: page}}
	minted, err := s.mintTicket(&entry)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Pending: minted}, nil
}

// enrolAccountIn is a pending enrolment finish's user in tx under r: a draft's
// new account (draftAccountIn), acc saying what its creation did, or the
// ticket's user re-checked (ticketUserIn). Any ticket with a staged password
// is access.ErrTokenInvalid, writing none, once r denies that user a password
// sign-in (Rules.DisablePasswordLogin, Rules.MethodUsable through tx). So is a
// password's enrolment ticket, but no recovery's or admin code's, once a new
// sign-in at step 1's page would ask for a second factor (asksSecondFactor).
func (s *Service) enrolAccountIn(ctx context.Context, tx Tx, r opRules, entry *pending, acc *accepted) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if entry.ticket.draft != nil {
		return s.draftAccountIn(ctx, tx, r, entry, acc)
	}
	u, err := ticketUserIn(ctx, tx, entry)
	switch {
	case err != nil:
		return u, err
	case !entry.ticket.staged.IsZero() && (r.DisablePasswordLogin || !methodUsable(ctx, tx, r.Rules, u, access.MethodPassword)):
		return nil, refuse(access.ErrTokenInvalid)
	case !entry.byPassword() || entry.ticket.recovered != (access.HashKey{}):
		return u, nil
	}
	asks, err := s.asksSecondFactor(ctx, tx, r, u, r.passkeyOffered(entry.ticket.page), credential{})
	switch {
	case err != nil:
		return nil, err
	case asks:
		return nil, refuse(access.ErrTokenInvalid)
	}
	return u, nil
}

// draftAccountIn creates a draft's account inside its finish's Update,
// running the draft's admission again: a setup's
// createFirstUser (no user yet, the token spent, the Policy), a
// registration's admitRegistrantIn under the finish's r, or an
// invite's stored mode and acceptIn. An invite spent or whose
// issuer is refused since step 1 sets acc.spent and creates no one.
func (s *Service) draftAccountIn(ctx context.Context, tx Tx, r opRules, entry *pending, acc *accepted) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	now := s.now()
	*acc = accepted{user: entry.user}
	acc.user.CreatedAt, acc.user.UpdatedAt = now, now
	d := entry.ticket.draft
	switch d.via {
	case ViaSetup:
		return &acc.user, s.createFirstUser(ctx, tx, d.token, &acc.user)
	case ViaRegistration:
		return &acc.user, s.admitRegistrantIn(ctx, tx, r, &acc.user)
	default:
		if err := requireLocal(ctx, tx, &acc.user, ErrSSOOnly); err != nil {
			return nil, err
		}
		if err := s.acceptIn(ctx, tx, d.token, acc); err != nil || acc.spent {
			return nil, err
		}
		return &acc.user, nil
	}
}
