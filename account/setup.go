package account

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

const (
	defaultSetupTTL = 24 * time.Hour
	// maxTTLFactor bounds an explicit token lifetime at this many times its
	// kind's default, so no minted token is near-permanent.
	maxTTLFactor = 7
)

// SetupPassword is the input of SetupWithPassword.
type SetupPassword struct {
	Token    access.Secret // zero when the setup rule asks for none
	Password access.Secret
	Username string
	// Choice is the request's setup_choice, passed unchanged to
	// Config.FirstOwner's Owner; nil when the request has none.
	Choice []byte
}

// tokenTTL is ttl, or def for 0, refusing a negative one with
// ErrTTLNegative and one over maxTTL with ErrTTLTooLong.
func tokenTTL(ttl, def, maxTTL time.Duration) (time.Duration, error) {
	switch {
	case ttl == 0:
		return def, nil
	case ttl < 0:
		return 0, fmt.Errorf("%w: %s", ErrTTLNegative, ttl)
	case ttl > maxTTL:
		return 0, fmt.Errorf("%w: %s is above %s", ErrTTLTooLong, ttl, maxTTL)
	}
	return ttl, nil
}

// tokenHash is the stored hash of a presented one-time token.
func tokenHash(token access.Secret) access.Hash {
	return access.NewHash(access.HexSHA256(token.Reveal()))
}

// State reports whether setup is needed, the stored SSO mode, the
// registration mode a registration would meet, the single sign-on
// provider's name, which sign-in methods c's transport admits, and what
// HTTPS would add: a plain c is admitted none, and passkeys only at an
// origin the relying party accepts. It checks no transport, so it answers
// a plain c, and it writes nothing.
func (s *Service) State(ctx context.Context, c Client) (State, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	r, err := s.begin()
	if err != nil {
		return State{}, err
	}
	n, err := s.store.UserCount(ctx)
	if err != nil {
		return State{}, storeErr(err)
	}
	mode, err := storedMode(ctx, s.store)
	if err != nil {
		return State{}, storeErr(err)
	}
	st := State{SetupRequired: n == 0, Secure: c.Secure, SSO: mode, TOTP: s.totpOn(r), Registration: r.Registration}
	if mode == SSOOnly || st.SetupRequired {
		st.Registration = RegistrationOff
	}
	admit := func(offered bool, f HTTPSFeature) bool {
		if offered && !c.Secure {
			st.HTTPSRequired = append(st.HTTPSRequired, f)
			return false
		}
		return offered
	}
	st.PasswordLogin = admit(!r.DisablePasswordLogin, HTTPSPassword)
	admit(st.SetupRequired, HTTPSSetup)
	st.Passkeys = admit(r.passkeysOn, HTTPSPasskeys) && r.passkeyOffered(pageOrigin(c))
	if set, err := r.oidcOps(); err == nil {
		st.OIDCProvider = set.Name // named on every transport; admit decides the offer
	}
	admit(r.oidcOff == nil, HTTPSOIDC)
	if !c.Secure {
		st.HTTPSOrigin = r.HTTPSOrigin
	}
	return st, nil
}

// IssueSetupToken mints the token for the first account. Only an
// out-of-band actor may call it, and only while no user exists
// (ErrSetupComplete). It asks no Policy: the token creates the account only
// through setup's own Policy call. It voids every earlier setup token. A
// ttl of 0 means 24h; one above 7 × 24h is ErrTTLTooLong.
func (s *Service) IssueSetupToken(ctx context.Context, a Actor, ttl time.Duration) (access.Secret, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	if _, err := s.begin(); err != nil {
		return access.Secret{}, err
	}
	if err := outOfBandOnly(OpCreateUser, a); err != nil {
		return access.Secret{}, err
	}
	ttl, err := tokenTTL(ttl, defaultSetupTTL, maxTTLFactor*defaultSetupTTL)
	if err != nil {
		return access.Secret{}, err
	}
	plaintext, rec := access.NewOneTimeToken(access.PurposeSetup, ttl, s.now())
	err = s.change(ctx, by(a), func(tx Tx, j *journal, _ writeActor) error {
		n, countErr := tx.UserCount(ctx)
		switch {
		case countErr != nil:
			return countErr
		case n != 0:
			return refuse(ErrSetupComplete)
		}
		if _, delErr := tx.DeleteOneTimeTokens(ctx, access.PurposeSetup); delErr != nil {
			return delErr
		}
		if createErr := tx.CreateOneTimeToken(ctx, rec); createErr != nil {
			return createErr
		}
		j.add(Event{Kind: EventSetupTokenIssued, At: rec.CreatedAt, Actor: eventActor(a)})
		return nil
	})
	if err != nil {
		return access.Secret{}, err
	}
	return plaintext, nil
}

// SetupWithPassword creates the first account, an admin and an owner, and signs
// it in, or under Rules.RequireSecondFactor answers a Pending NextEnrol whose
// finish creates it. Every refusal runs before the hash: a plain c's
// access.ErrHTTPSRequired, the user count, the token SetupTokenRequired asks
// for (nil: always), the username and password rules, the Policy (OpCreateUser,
// ViaSetup), the IP limiter, then the breach lookup. A concurrent setup that
// won is ErrSetupComplete or access.ErrTokenInvalid; a backend error keeps the
// token usable.
func (s *Service) SetupWithPassword(ctx context.Context, c Client, in SetupPassword) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client and input, read once
	var box outbox
	defer s.send(&box)
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err
	}
	var (
		spend    access.Hash
		username string
		base     access.User
	)
	choice := bytes.Clone(in.Choice)
	checks := func() error {
		var checkErr error
		if spend, username, checkErr = s.setupChecks(ctx, r, c, in.Token, in.Username); checkErr != nil {
			return checkErr
		}
		if pwErr := checkPassword(r, username, in.Password); pwErr != nil {
			return pwErr
		}
		return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaSetup, Role: access.RoleAdmin})
	}
	if r.RequireSecondFactor {
		return s.passwordDraft(ctx, r, c, in.Password, s.anonymousLookup(c), func() (access.User, draftOf, error) {
			if err := checks(); err != nil {
				return access.User{}, draftOf{}, err
			}
			return s.firstAccount(username), draftOf{token: spend, via: ViaSetup, choice: choice}, nil
		})
	}
	return s.signIn(ctx, &box, r, c, &sessionOp{
		method: access.MethodPassword,
		gate:   admission{refusals: checks, limit: s.ipAttempt(c)},
		prepare: func(*ratelimit.Reservation) error {
			if breachErr := s.checkBreach(ctx, r, in.Password, s.anonymousLookup(c)); breachErr != nil {
				return breachErr
			}
			hash, hashErr := (&draftOf{token: spend, via: ViaSetup}).hash(ctx, s.hashes, in.Password.Reveal())
			base = s.firstAccount(username)
			base.PasswordHash = hash
			return hashErr
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			user := base
			return &user, s.createFirstUser(ctx, tx, spend, &user)
		},
		announce: announceCreated,
		setup:    &draftOf{via: ViaSetup, choice: choice},
	})
}

// firstAccount is the account setup creates for username: an admin and an
// owner.
func (s *Service) firstAccount(username string) access.User {
	u := s.newAccount(username, access.RoleAdmin)
	u.Owner = true
	return u
}

// announceCreated adds the EventUserCreated, with the user's role, of a
// creation that signs the new user in, or makes it wait for approval (sess
// nil).
func announceCreated(j *journal, u *access.User, sess *access.Session) {
	j.add(Event{Kind: EventUserCreated, At: createdAt(u, sess), UserID: u.ID, Role: u.Role})
}

// createdAt is when a creation's sign-in made sess, or made u for one with
// no session.
func createdAt(u *access.User, sess *access.Session) time.Time {
	if sess == nil {
		return u.CreatedAt
	}
	return sess.CreatedAt
}

// setupChecks runs setup steps 1 to 3, the refusals that need neither a
// hash nor a ceremony: the user count, the token when the rule asks for
// one, then the username rule. It returns the hash of the token setup must
// spend, zero when the rule asks for none, and the canonical username.
func (s *Service) setupChecks(ctx context.Context, r opRules, c Client, token access.Secret, name string) (spend access.Hash, username string, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Client
	n, err := s.store.UserCount(ctx)
	if err != nil {
		return access.Hash{}, "", storeErr(err)
	}
	if n != 0 {
		return access.Hash{}, "", ErrSetupComplete
	}
	if tokenAsked(ctx, r, c) {
		if tokErr := peekSetupToken(ctx, s.store, token, s.now()); tokErr != nil {
			return access.Hash{}, "", tokErr
		}
		spend = tokenHash(token)
	}
	if username, err = canonicalUsername(name); err != nil {
		return access.Hash{}, "", err
	}
	return spend, username, nil
}

// tokenAsked reports whether r's setup rule asks c for a setup token: always
// while Rules.SetupTokenRequired is nil.
func tokenAsked(ctx context.Context, r opRules, c Client) bool { //nolint:gocritic // hugeParam: the operation's one Rules value and its Client
	return r.SetupTokenRequired == nil || r.SetupTokenRequired(ctx, c)
}

// tokenlessSetupHolds is a deferred setup finish's recheck of its begin's
// setup rule: a setup begun with no token (spend zero) is
// ErrSetupTokenRequired once the rule asks c, the finish's client, for one.
// A finish carrying the hash of the token its begin verified spends that
// token instead.
func tokenlessSetupHolds(ctx context.Context, r opRules, c Client, spend access.Hash) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Client
	if spend.IsZero() && tokenAsked(ctx, r, c) {
		return ErrSetupTokenRequired
	}
	return nil
}

// setupDraft is entry's draft when it is a setup's, nil otherwise.
func (entry *pending) setupDraft() *draftOf {
	if d := entry.ticket.draft; d != nil && d.via == ViaSetup {
		return d
	}
	return nil
}

// draftSetupHolds is tokenlessSetupHolds for the enrolment finish of
// entry, a setup draft's ticket; nil for every other ticket.
func draftSetupHolds(ctx context.Context, r opRules, c Client, entry *pending) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Client
	if d := entry.setupDraft(); d != nil {
		return tokenlessSetupHolds(ctx, r, c, d.token)
	}
	return nil
}

// createFirstUser is setup step 7 inside tx, up to the session
// createSession writes: spend the setup token whose hash is spend (none
// when zero), ask the Policy (OpCreateUser, ViaSetup), then create user
// through CreateInitialUser.
func (s *Service) createFirstUser(ctx context.Context, tx Tx, spend access.Hash, user *access.User) error {
	if !spend.IsZero() {
		if err := spendSetupToken(ctx, tx, spend, s.now()); err != nil {
			return err
		}
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaSetup, Role: access.RoleAdmin}); err != nil {
		return refuse(err)
	}
	return refusedBy(tx.CreateInitialUser(ctx, user), ErrSetupComplete)
}

// spendSetupToken consumes the setup token whose hash is spend inside the
// setup's Update; one a concurrent setup spent, or a token of another hash
// or purpose, is access.ErrTokenInvalid.
func spendSetupToken(ctx context.Context, tx Tx, spend access.Hash, now time.Time) error {
	tok, found, err := tx.ConsumeOneTimeToken(ctx, spend, now)
	if err != nil {
		return err
	}
	if !found || !tok.Hash.Equal(spend) || tok.Purpose != access.PurposeSetup {
		return refuse(access.ErrTokenInvalid)
	}
	return nil
}

// peekSetupToken requires a presented setup token live at now in tx
// without consuming it: ErrSetupTokenRequired when none was presented, else
// access.ErrTokenInvalid.
func peekSetupToken(ctx context.Context, tx Tx, token access.Secret, now time.Time) error {
	if token.IsZero() {
		return ErrSetupTokenRequired
	}
	hash := tokenHash(token)
	tok, found, err := tx.OneTimeTokenByHash(ctx, hash)
	if err != nil {
		return storeErr(err)
	}
	if !found || !tok.Hash.Equal(hash) || tok.Purpose != access.PurposeSetup || !tok.ExpiresAt.After(now) {
		return access.ErrTokenInvalid
	}
	return nil
}
