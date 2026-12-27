package account

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

const defaultInviteTTL = 7 * 24 * time.Hour

// MaxInviteTTL is the longest lifetime CreateInvite takes.
const MaxInviteTTL = maxTTLFactor * defaultInviteTTL

// AcceptInvite is the input of AcceptInvitePassword.
type AcceptInvite struct {
	Token    access.Secret
	Password access.Secret
}

// CreateInvite mints an invite for the account in names (its Role empty is
// access.RoleUser), for an admin principal or a ManageUsersScope key (plain:
// access.ErrHTTPSRequired), and returns its plaintext once. The username rule
// runs first; a name a user holds is ErrUsernameTaken and Policy (OpInvite)
// decides, both inside the Update. A session's authority is re-read there
// (ErrSessionGone), and a key's (key_not_current), which needs its current
// secret (key_retiring); its invite carries RoleUser only (admin_target) and
// expires no later than the key. A ttl of 0 means 7 days; one above
// MaxInviteTTL is ErrTTLTooLong.
func (s *Service) CreateInvite(ctx context.Context, p access.Principal, in NewUser, ttl time.Duration) (IssuedToken, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return IssuedToken{}, err
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return IssuedToken{}, admitErr
	}
	username, err := canonicalUsername(in.Username)
	if err != nil {
		return IssuedToken{}, err
	}
	if ttl, err = tokenTTL(ttl, defaultInviteTTL); err != nil {
		return IssuedToken{}, err
	}
	role := in.Role
	if role == "" {
		role = access.RoleUser
	}
	plaintext, base := access.NewOneTimeToken(access.PurposeInvite, ttl, s.now())
	base.Role, base.Username = role, username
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
// role, the admin-target rule and rec's name, then rec stored and journalled.
func (s *Service) inviteIn(ctx context.Context, tx Tx, j *journal, r opRules, p access.Principal, rec *access.OneTimeToken) error {
	ua, err := s.userAdminIn(ctx, tx, j, r, OpInvite, As(p))
	if err != nil {
		return err
	}
	if keyErr := requireCurrentSecret(OpInvite, ua.key, p); keyErr != nil {
		return keyErr
	}
	if polErr := s.authorize(ctx, Decision{Op: OpInvite, Actor: ua.actor, Role: rec.Role}); polErr != nil {
		return refuse(polErr)
	}
	if ruleErr := ua.target(OpInvite, rec.Role); ruleErr != nil {
		return ruleErr
	}
	if nameErr := nameFreeIn(ctx, tx, rec.Username); nameErr != nil {
		return nameErr
	}
	ua.issue(rec)
	if createErr := tx.CreateOneTimeToken(ctx, *rec); createErr != nil {
		return createErr
	}
	j.add(Event{Kind: EventInviteIssued, At: rec.CreatedAt, Role: rec.Role, Actor: eventActor(As(p))})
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
		ua, err := s.userAdminIn(ctx, tx, j, r, OpInvite, As(p))
		if err != nil {
			return err
		}
		if polErr := s.authorize(ctx, Decision{Op: OpInvite, Actor: ua.actor}); polErr != nil {
			return refuse(polErr)
		}
		tok, err := tx.DeleteOneTimeToken(ctx, id, access.PurposeInvite)
		switch {
		case errors.Is(err, ErrNotFound):
			return refuse(ErrNotFound)
		case err != nil:
			return err
		case !tok.ExpiresAt.After(s.now()):
			return refuse(ErrNotFound)
		}
		if reachErr := ua.reaches(ctx, tx, &tok); reachErr != nil {
			return reachErr
		}
		j.add(Event{Kind: EventInviteRevoked, At: s.now(), Role: tok.Role, Actor: eventActor(As(p))})
		return nil
	})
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

// withdrawInvites deletes, inside tx, every live invite no key issued and
// returns one EventInviteRevoked by actor for each. A change that disables or
// deletes an account that held role, or gives it another, runs it, and so
// does each that may take the account back from another holder (endInvitesIn);
// for a RoleUser account it does nothing. An invite does not name the account that
// issued it, so another admin's go too. It deletes by hash, since a store may
// hold an invite from before tokens had an ID.
func (s *Service) withdrawInvites(ctx context.Context, tx Tx, role access.Role, actor EventActor) ([]Event, error) {
	if role == access.RoleUser {
		return nil, nil
	}
	now := s.now()
	invites, err := tx.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, now)
	if err != nil {
		return nil, err
	}
	var withdrawn []Event
	for i := range invites {
		if invites[i].IssuedByKey != 0 {
			continue
		}
		if _, _, err := tx.ConsumeOneTimeToken(ctx, invites[i].Hash, now); err != nil {
			return nil, err
		}
		withdrawn = append(withdrawn, Event{Kind: EventInviteRevoked, At: now, Role: invites[i].Role, Actor: actor})
	}
	return withdrawn, nil
}

// endInvitesIn is withdrawInvites for u's role, journalled: for a removed
// owner flag, an admin's or the host's end of every session of u, and the
// deletion of u's keys at a new credential.
func (s *Service) endInvitesIn(ctx context.Context, tx Tx, j *journal, u *access.User, actor EventActor) error {
	withdrawn, err := s.withdrawInvites(ctx, tx, u.Role, actor)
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
// access.ErrTokenInvalid, an accepted one appends a record.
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
			return s.newAccount(invite.Username, invite.Role), d, nil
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
			base = s.newAccount(invite.Username, "")
			base.PasswordHash = hash
			return hashErr
		},
		in: func(tx Tx) (*access.User, error) {
			acc = accepted{user: base}
			if modeErr := requireLocal(ctx, tx, &acc.user, ErrSSOOnly); modeErr != nil {
				return nil, modeErr
			}
			if acceptErr := s.acceptIn(ctx, tx, d.token, &acc); acceptErr != nil || acc.spent {
				return nil, acceptErr
			}
			return &acc.user, nil
		},
		announce: acc.announce,
	})
	if err == nil && acc.spent {
		return LoginResult{}, access.ErrTokenInvalid
	}
	return out, err
}

// inviteChecks is the acceptance's refusals before the limiter: liveInvite,
// the password rules, the Policy (OpCreateUser, ViaInvite), the stored SSO
// mode. It returns the live invite and the draftOf that creates its account.
func (s *Service) inviteChecks(ctx context.Context, r opRules, in AcceptInvite) (access.OneTimeToken, draftOf, error) {
	invite, err := s.liveInvite(ctx, tokenHash(in.Token))
	if err != nil {
		return access.OneTimeToken{}, draftOf{}, err
	}
	if err := checkPassword(r, invite.Username, in.Password); err != nil {
		return access.OneTimeToken{}, draftOf{}, err
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Role: invite.Role}); err != nil {
		return access.OneTimeToken{}, draftOf{}, err
	}
	if err := s.localAllowed(ctx, &access.User{Role: invite.Role, Enabled: true}); err != nil {
		return access.OneTimeToken{}, draftOf{}, err
	}
	return invite, draftOf{token: invite.Hash, via: ViaInvite}, nil
}

// liveInvite is the invite stored under hash while it can still create its
// account: an absent, expired or other-purpose token, one naming no account,
// and one whose name a user holds are each access.ErrTokenInvalid, so the
// answer never tells a taken name from a spent invite (ASVS 5.0 V6.3.8).
func (s *Service) liveInvite(ctx context.Context, hash access.Hash) (access.OneTimeToken, error) {
	invite, err := s.peekTokenHash(ctx, hash, access.PurposeInvite)
	if err != nil {
		return access.OneTimeToken{}, err
	}
	if invite.Username == "" {
		return access.OneTimeToken{}, access.ErrTokenInvalid
	}
	switch _, held, nameErr := lookup(ctx, s, func(tx Tx) (*access.User, bool, error) { return userByName(ctx, tx, invite.Username) }); {
	case nameErr != nil:
		return access.OneTimeToken{}, nameErr
	case held:
		return access.OneTimeToken{}, access.ErrTokenInvalid
	}
	return invite, nil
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
	created := Event{Kind: EventUserCreated, At: createdAt(u, sess), UserID: u.ID, Role: u.Role}
	if acc.issuer != nil {
		created.KeyID = acc.issuer.ID
	}
	j.add(created)
}

// acceptIn is the acceptance's part of the Update, before its session:
// consume the invite stored under hash, ask the Policy (OpCreateUser,
// ViaInvite) for the role it holds, re-check a key-issued one's issuer,
// create the user with the invite's name and role, and append a key-issued
// invite's attribution. A Policy refusal writes nothing, and a name a user
// took since liveInvite is access.ErrTokenInvalid; an invite the store found
// expired or absent, or a refused issuer, sets acc.spent and commits the
// consumption alone.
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
	if polErr := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaInvite, Role: tok.Role}); polErr != nil {
		return refuse(polErr)
	}
	if tok.IssuedByKey != 0 {
		var current bool
		decision := Decision{Op: OpInvite, Role: tok.Role}
		if acc.issuer, current, err = s.tokenIssuer(ctx, tx, tok.IssuedByKey, decision, tok.Role); err != nil || !current {
			acc.spent = err == nil
			return err
		}
	}
	acc.user.Username, acc.user.Role = tok.Username, tok.Role
	if createErr := refusedBy(tx.CreateUser(ctx, &acc.user), ErrUsernameTaken); createErr != nil {
		if _, taken := errors.AsType[*refusal](createErr); taken {
			return refuse(access.ErrTokenInvalid)
		}
		return createErr
	}
	if acc.issuer == nil {
		return nil
	}
	return s.attribute(ctx, tx, acc.user.ID, access.AttributionInviteAccepted, acc.issuer)
}

// peekTokenHash reads the token stored under hash without consuming it: an
// absent, expired or other-purpose token is access.ErrTokenInvalid.
func (s *Service) peekTokenHash(ctx context.Context, hash access.Hash, purpose access.TokenPurpose) (access.OneTimeToken, error) {
	tok, found, err := lookup(ctx, s, func(tx Tx) (access.OneTimeToken, bool, error) { return tx.OneTimeTokenByHash(ctx, hash) })
	if err != nil {
		return access.OneTimeToken{}, err
	}
	if !found || !tok.Hash.Equal(hash) || tok.Purpose != purpose || !tok.ExpiresAt.After(s.now()) {
		return access.OneTimeToken{}, access.ErrTokenInvalid
	}
	return tok, nil
}

// tokenIssuer re-checks the issuer keyID of a key-issued token inside the
// Update that consumes it: keyAuthority under
// ManageUsersScope, the issuing operation's d again with that actor, then
// the admin-target rule on role. It calls keyAuthority, not currentKeyActor,
// because the issuer is not the change's actor. current is false on any
// refusal; err is the store's.
func (s *Service) tokenIssuer(ctx context.Context, tx Tx, keyID int64, d Decision, role access.Role) (key *access.Key, current bool, err error) {
	actor, key, err := s.keyAuthority(ctx, tx, d.Op, access.KeyRef{ID: keyID}, s.usersScope)
	if _, refused := errors.AsType[*refusal](err); refused {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	d.Actor = actor
	if s.authorize(ctx, d) != nil || requireUserTarget(d.Op, role) != nil {
		return nil, false, nil
	}
	return key, true, nil
}
