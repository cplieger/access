package account

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

const defaultInviteTTL = 7 * 24 * time.Hour

// MaxInviteTTL is the longest lifetime CreateInvite takes.
const MaxInviteTTL = maxTTLFactor * defaultInviteTTL

// AcceptInvite is the input of AcceptInvitePassword.
type AcceptInvite struct {
	Token    masked.Secret
	Password masked.Secret
}

// CreateInvite mints an invite for the account in names, for a principal with
// access.RightUsers (plain: access.ErrHTTPSRequired), and returns its
// plaintext once. The rules on names and rights run first; a name a user holds is ErrUsernameTaken and Policy (OpInvite)
// decides, both inside the Update. A session's authority is re-read there
// (ErrSessionGone), and a key's (key_not_current), which needs its current
// secret (key_retiring); its invite expires no later than the key. The rights
// are bounded as UpdateUser bounds them. A ttl of 0 means 7 days; one above
// MaxInviteTTL is ErrTTLTooLong.
//
// With DeliverMail the link goes to the name alone, and the answer has none (ErrMailOff,
// ErrMailBusy, or a *ratelimit.RefusedError past 50 an hour of one giver). Whoever
// accepts it has that mailbox, so their address is confirmed.
func (s *Service) CreateInvite(ctx context.Context, p access.Principal, in NewUser, ttl time.Duration, how Delivery) (IssuedToken, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return IssuedToken{}, err
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return IssuedToken{}, admitErr
	}
	username, err := canonicalAddress(in.Username)
	if err != nil {
		return IssuedToken{}, err
	}
	if ttl, err = tokenTTL(ttl, defaultInviteTTL); err != nil {
		return IssuedToken{}, err
	}
	rights, err := s.pickPeoplesRights(in.Rights)
	if err != nil {
		return IssuedToken{}, err
	}
	if how == DeliverMail {
		return s.mailInvite(ctx, r, p, func(tx Tx, j *journal, rec *access.OneTimeToken) error {
			rec.Rights, rec.Username, rec.ExpiresAt = rights, username, rec.CreatedAt.Add(ttl)
			return s.inviteIn(ctx, tx, j, r, p, rec)
		})
	}
	plaintext, base := access.NewOneTimeToken(access.PurposeInvite, ttl, s.now())
	base.Rights, base.Username = rights, username
	var rec access.OneTimeToken
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		rec = base
		return s.inviteIn(ctx, tx, j, r, p, &rec)
	})
	if err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{Plaintext: plaintext, ExpiresAt: rec.ExpiresAt, ID: rec.ID}, nil
}

// inviteIn is CreateInvite's Update: p's authority, the Policy on rec's
// rights and rec's name, then rec stored and journalled.
func (s *Service) inviteIn(ctx context.Context, tx Tx, j *journal, r opRules, p access.Principal, rec *access.OneTimeToken) error {
	ua, err := s.userAdminIn(ctx, tx, j, r, OpInvite, As(p))
	if err != nil {
		return err
	}
	if keyErr := requireCurrentSecret(OpInvite, ua.key, p); keyErr != nil {
		return keyErr
	}
	if polErr := s.authorizeOwned(ctx, &Decision{Op: OpInvite, Actor: ua.actor, Rights: rec.Rights}); polErr != nil {
		return refuse(polErr)
	}
	if nameErr := nameFreeIn(ctx, tx, rec.Username); nameErr != nil {
		return nameErr
	}
	ua.issue(rec)
	if createErr := tx.CreateOneTimeToken(ctx, *rec); createErr != nil {
		return createErr
	}
	j.add(Event{Kind: EventInviteIssued, At: rec.CreatedAt, Added: rec.Rights, Actor: eventActor(As(p))})
	return nil
}

// RevokeInvite deletes the live invite whose ID is id, for the principals
// CreateInvite admits (plain: access.ErrHTTPSRequired), and journals an
// EventInviteRevoked. Inside the Update a session's or a key's authority is
// re-read (ErrSessionGone, key_not_current), then Policy (OpInvite) decides
// on the actor alone, before any write and before existence, so a refusal
// says nothing of the ID. A key reaches only an invite it or a key it minted
// issued. An absent, expired or other-purpose token, and an invite the key
// cannot reach, is ErrNotFound and deletes nothing.
func (s *Service) RevokeInvite(ctx context.Context, p access.Principal, id string) error {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return err
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return admitErr
	}
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		_, err := s.takeInviteIn(ctx, tx, j, r, p, id)
		return err
	})
}

// takeInviteIn is RevokeInvite inside tx, and answers what it took.
func (s *Service) takeInviteIn(ctx context.Context, tx Tx, j *journal, r opRules, p access.Principal, id string) (access.OneTimeToken, error) {
	ua, err := s.userAdminIn(ctx, tx, j, r, OpInvite, As(p))
	if err != nil {
		return access.OneTimeToken{}, err
	}
	if polErr := s.authorize(ctx, Decision{Op: OpInvite, Actor: ua.actor}); polErr != nil {
		return access.OneTimeToken{}, refuse(polErr)
	}
	tok, err := tx.DeleteOneTimeToken(ctx, id, access.PurposeInvite)
	switch {
	case errors.Is(err, ErrNotFound):
		return access.OneTimeToken{}, refuse(ErrNotFound)
	case err != nil:
		return access.OneTimeToken{}, err
	case !tok.ExpiresAt.After(s.now()):
		return access.OneTimeToken{}, refuse(ErrNotFound)
	}
	if reachErr := ua.reaches(ctx, tx, &tok); reachErr != nil {
		return access.OneTimeToken{}, reachErr
	}
	j.add(Event{Kind: EventInviteRevoked, At: s.now(), Removed: tok.Rights, Actor: eventActor(As(p))})
	return tok, nil
}

// reaches refuses, as ErrNotFound, a token a key actor's lineage did not
// issue: one IssuedByKey names no stored key whose LineageIDs hold ua.key.
// Any other actor reaches every token.
func (ua *userAdmin) reaches(ctx context.Context, tx Tx, tok *access.OneTimeToken) error {
	if ua.key == nil {
		return nil
	}
	if tok.IssuedByKey == 0 {
		return refuse(ErrNotFound)
	}
	issuer, found, err := tx.APIKeyByID(ctx, tok.IssuedByKey)
	switch {
	case err != nil:
		return err
	case !found || !slices.Contains(issuer.LineageIDs, ua.key.ID):
		return refuse(ErrNotFound)
	}
	return nil
}

// withdrawInvites deletes, inside tx, every live invite userID or one of their
// keys issued and returns one EventInviteRevoked by actor for each. A change that disables or deletes an account, or
// takes from it that it manages users, runs it, and so does each that may take
// the account back from another holder (endInvitesIn). It deletes by hash, since
// a store may hold an invite from before tokens had an ID.
func (s *Service) withdrawInvites(ctx context.Context, tx Tx, userID int64, actor EventActor) ([]Event, error) {
	now := s.now()
	invites, err := tx.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, now)
	if err != nil {
		return nil, err
	}
	var withdrawn []Event
	for i := range invites {
		if invites[i].IssuedByUser != userID {
			continue
		}
		if _, _, err := tx.ConsumeOneTimeToken(ctx, invites[i].Hash, now); err != nil {
			return nil, err
		}
		withdrawn = append(withdrawn, Event{Kind: EventInviteRevoked, At: now, Removed: invites[i].Rights, Actor: actor})
	}
	return withdrawn, nil
}

// endInvitesIn is withdrawInvites, journalled: for an admin's or the host's end
// of every session of userID.
func (s *Service) endInvitesIn(ctx context.Context, tx Tx, j *journal, userID int64, actor EventActor) error {
	withdrawn, err := s.withdrawInvites(ctx, tx, userID, actor)
	j.add(withdrawn...)
	return err
}

// nameFreeIn refuses, inside tx, a canonical name a user holds:
// ErrUsernameTaken.
func nameFreeIn(ctx context.Context, tx Tx, name string) error {
	_, held, err := userByName(ctx, tx, name)
	switch {
	case err != nil:
		return err
	case held:
		return refuse(ErrUsernameTaken)
	}
	return nil
}

// AcceptInvitePassword creates the invited account with a password and signs it
// in, or under Rules.RequireSecondFactor answers a Pending NextEnrol whose
// finish consumes the invite; a plain c is access.ErrHTTPSRequired. The invite
// (liveInvite), password and Policy (ViaInvite) checks, the IP limiter and the
// breach lookup run before the hash; a refusal or a backend error leaves the
// invite usable. One Update consumes it and creates the user and session; a
// key-issued invite's refused issuer deletes it and answers
// access.ErrTokenInvalid.
func (s *Service) AcceptInvitePassword(ctx context.Context, c Client, in AcceptInvite) (LoginResult, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err
	}
	if r.RequireSecondFactor {
		invite, d, checkErr := s.inviteChecks(ctx, r, in)
		if checkErr != nil {
			return LoginResult{}, checkErr
		}
		return s.passwordDraft(ctx, r, c, in.Password, s.accountLookup(ratelimit.NameKey(invite.Username)), func() (access.User, draftOf, error) {
			return s.newAccount(invite.Username, invite.Rights), d, nil
		})
	}
	var (
		invite access.OneTimeToken
		d      draftOf
		base   access.User
		acc    accepted
	)
	out, err := s.signIn(ctx, r, c, &sessionOp{
		method: access.MethodPassword,
		gate: admission{
			refusals: func() error {
				var checkErr error
				invite, d, checkErr = s.inviteChecks(ctx, r, in)
				return checkErr
			},
			limit: s.ipAttempt(c),
		},
		prepare: func(*ratelimit.Reservation) error {
			if breachErr := s.checkBreach(ctx, r, in.Password, s.accountLookup(ratelimit.NameKey(invite.Username))); breachErr != nil {
				return breachErr
			}
			hash, hashErr := d.hash(ctx, s.hashes, in.Password.Reveal())
			base = s.newAccount(invite.Username, nil)
			base.PasswordHash = hash
			return hashErr
		},
		in: func(tx Tx) (*access.User, error) {
			acc = accepted{user: base}
			return s.inviteeIn(ctx, tx, d.token, &acc)
		},
		announce: acc.announce,
	})
	if err == nil && acc.spent {
		return LoginResult{}, access.ErrTokenInvalid
	}
	return out, err
}

// inviteChecks is the acceptance's refusals before the limiter: liveInvite,
// Rules.OwnerPasswordsOnly, the password rules, the Policy (OpCreateUser, ViaInvite), the stored SSO
// mode. It returns the live invite and the draftOf that creates its account.
func (s *Service) inviteChecks(ctx context.Context, r opRules, in AcceptInvite) (access.OneTimeToken, draftOf, error) {
	invite, err := s.liveInvite(ctx, tokenHash(in.Token))
	if err != nil {
		return access.OneTimeToken{}, draftOf{}, err
	}
	if r.OwnerPasswordsOnly {
		return access.OneTimeToken{}, draftOf{}, ErrPasswordOwnerOnly
	}
	if pwErr := checkPassword(r, invite.Username, in.Password); pwErr != nil {
		return access.OneTimeToken{}, draftOf{}, pwErr
	}
	d, err := s.inviteAdmits(ctx, &invite)
	return invite, d, err
}

// inviteAdmits asks the Policy (OpCreateUser, ViaInvite) and the stored SSO mode
// about invite's account, and answers the draftOf that creates it.
func (s *Service) inviteAdmits(ctx context.Context, invite *access.OneTimeToken) (draftOf, error) {
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Rights: invite.Rights}); err != nil {
		return draftOf{}, err
	}
	if err := s.localAllowed(ctx, &access.User{Enabled: true}); err != nil {
		return draftOf{}, err
	}
	return draftOf{token: invite.Hash, via: ViaInvite}, nil
}

// liveInvite is the invite stored under hash while it can still create its
// account: an absent, expired or other-purpose token, one naming no account,
// and one whose name a user holds are each access.ErrTokenInvalid, so the
// answer never tells a taken name from a spent invite (ASVS 5.0 V6.3.8). It counts
// as a use of the app by its giver, about whom the provider may be asked.
func (s *Service) liveInvite(ctx context.Context, hash access.Hash) (access.OneTimeToken, error) {
	linked := false
	invite, err := read(ctx, s, func(tx Tx) (access.OneTimeToken, error) {
		invite, found, err := tx.OneTimeTokenByHash(ctx, hash)
		switch {
		case err != nil:
			return access.OneTimeToken{}, err
		case !found || !invite.Hash.Equal(hash) || invite.Purpose != access.PurposeInvite || !invite.ExpiresAt.After(s.now()) || invite.Username == "":
			return access.OneTimeToken{}, refuse(access.ErrTokenInvalid)
		}
		switch _, held, nameErr := userByName(ctx, tx, invite.Username); {
		case nameErr != nil:
			return access.OneTimeToken{}, nameErr
		case held:
			return access.OneTimeToken{}, refuse(access.ErrTokenInvalid)
		}
		giver, found, giverErr := tx.UserByID(ctx, invite.IssuedByUser)
		linked = giverErr == nil && found && !isOwner(giver) && !giver.OIDC.IsZero()
		return invite, giverErr
	})
	if err == nil && linked { // they may not have used the app since the provider let go of them
		s.usedNow(ctx, invite.IssuedByUser)
	}
	return invite, err
}

// accepted is what an acceptance's Update did: the user, the re-read
// issuer of a key-issued invite, or spent when the invite was consumed
// without creating anyone.
type accepted struct {
	issuer *access.Key
	user   access.User
	spent  bool
}

// announce adds the acceptance's EventUserCreated, naming a key-issued
// invite's issuer.
func (acc *accepted) announce(j *journal, u *access.User, sess *access.Session) {
	created := Event{Kind: EventUserCreated, At: createdAt(u, sess), UserID: u.ID, Added: u.Rights}
	if acc.issuer != nil {
		created.KeyID = acc.issuer.ID
	}
	j.add(created)
}

// inviteeIn is acc's user, created by [Service.acceptIn] under a stored SSO mode
// that leaves local methods usable (ErrSSOOnly), or nil once acc.spent.
func (s *Service) inviteeIn(ctx context.Context, tx Tx, token access.Hash, acc *accepted) (*access.User, error) {
	if err := requireLocal(ctx, tx, &acc.user, ErrSSOOnly); err != nil {
		return nil, err
	}
	if err := s.acceptIn(ctx, tx, token, acc); err != nil || acc.spent {
		return nil, err
	}
	return &acc.user, nil
}

// acceptIn is the acceptance's part of the Update, before its session:
// consume the invite stored under hash, ask the Policy (OpCreateUser,
// ViaInvite) for the role it holds, re-check a key-issued one's issuer,
// create the user with the invite's name and role, made by its issuer. A Policy
// refusal writes nothing, and a name a user took since liveInvite is
// access.ErrTokenInvalid; an invite the store found expired or absent, or an
// issuer refused, gone or disabled, sets acc.spent and commits the consumption alone.
func (s *Service) acceptIn(ctx context.Context, tx Tx, hash access.Hash, acc *accepted) error {
	tok, found, err := tx.ConsumeOneTimeToken(ctx, hash, s.now())
	switch {
	case err != nil:
		return err
	case !found:
		acc.spent = true
		return nil
	case !tok.Hash.Equal(hash) || tok.Purpose != access.PurposeInvite:
		return refuse(access.ErrTokenInvalid)
	}
	if polErr := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Rights: tok.Rights}); polErr != nil {
		return refuse(polErr)
	}
	giver, err := s.giverIn(ctx, tx, tok.IssuedByUser) // first: an invite of somebody away is kept
	if err != nil || giver == nil {
		acc.spent = err == nil
		return err
	}
	if tok.IssuedByKey != 0 {
		var current bool
		decision := Decision{Op: OpInvite, Rights: tok.Rights}
		if acc.issuer, current, err = s.tokenIssuer(ctx, tx, tok.IssuedByKey, decision); err != nil || !current {
			acc.spent = err == nil
			return err
		}
	}
	acc.user.Username, acc.user.Rights = tok.Username, tok.Rights
	if tok.Mailed {
		acc.user.ConfirmedAt = s.now()
	}
	if acc.user.MadeBy, err = wayOf(ctx, tx, giver, acc.issuer); err != nil {
		return err
	}
	if createErr := refusedBy(tx.CreateUser(ctx, &acc.user), ErrUsernameTaken); createErr != nil {
		if _, taken := errors.AsType[*refusal](createErr); taken {
			return refuse(access.ErrTokenInvalid)
		}
		return createErr
	}
	return nil
}

// giverIn is the user who gave an invitation, nil once they are gone or switched
// off. That of a giver whose own rest is access.ErrTokenInvalid and spends nothing,
// since they may come back.
func (s *Service) giverIn(ctx context.Context, tx Tx, userID int64) (*access.User, error) {
	giver, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found || !giver.Enabled {
		return nil, err
	}
	r, err := s.loadRulesIn(ctx, tx)
	if err != nil {
		return nil, refuse(err)
	}
	rests, err := restsIn(ctx, tx, &r, giver)
	if err == nil && rests {
		err = refuse(access.ErrTokenInvalid)
	}
	return giver, err
}

// tokenIssuer re-checks the issuer keyID of a key-issued token inside the
// Update that consumes it: keyAuthority under
// access.RightUsers, then the issuing operation's d again with that actor. It
// calls keyAuthority, not currentKeyActor,
// because the issuer is not the change's actor. current is false for a key that gives
// no more; err is the store's or that of the rules.
func (s *Service) tokenIssuer(ctx context.Context, tx Tx, keyID int64, d Decision) (key *access.Key, current bool, err error) {
	if issuer, found, readErr := tx.APIKeyByID(ctx, keyID); readErr != nil || found && issuer.Off() {
		return nil, false, cmp.Or(readErr, refuse(access.ErrTokenInvalid)) // spends nothing: the key may be resumed
	}
	actor, key, err := s.keyAuthority(ctx, tx, d.Op, access.KeyRef{ID: keyID}, access.RightUsers)
	if _, refused := errors.AsType[*PolicyError](err); refused {
		return nil, false, nil
	}
	if err != nil { // rules that cannot be read say nothing about the key
		return nil, false, err
	}
	d.Actor = actor
	if s.authorizeOwned(ctx, &d) != nil {
		return nil, false, nil
	}
	return key, true, nil
}
