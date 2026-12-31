package account

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

const (
	defaultSetupTTL = 24 * time.Hour
	// maxTTLFactor bounds an explicit token lifetime at this many times its
	// kind's default, so no minted token is near-permanent.
	maxTTLFactor = 7
)

// SetupPassword is the input of SetupWithPassword.
type SetupPassword struct {
	Token    masked.Secret // zero when the setup rule asks for none
	Password masked.Secret
	Username string
	// Choice is the request's setup_choice, passed unchanged to
	// Config.FirstOwner's Save; nil when the request has none.
	Choice []byte
}

// tokenTTL is ttl, or def for 0, refusing a negative one with
// ErrTTLNegative and one over maxTTLFactor × def with ErrTTLTooLong.
func tokenTTL(ttl, def time.Duration) (time.Duration, error) {
	switch {
	case ttl == 0:
		return def, nil
	case ttl < 0:
		return 0, fmt.Errorf("%w: %s", ErrTTLNegative, ttl)
	case ttl > maxTTLFactor*def:
		return 0, fmt.Errorf("%w: %s is above %s", ErrTTLTooLong, ttl, maxTTLFactor*def)
	}
	return ttl, nil
}

// tokenHash is the stored hash of a presented one-time token.
func tokenHash(token masked.Secret) access.Hash {
	return access.NewHash(access.HexSHA256(token.Reveal()))
}

// State reports whether setup is needed, the stored SSO mode, the
// registration mode a registration would meet, the single sign-on
// provider's name, which sign-in methods c's transport admits, and what
// HTTPS would add: a plain c is admitted none, and passkeys only at an
// origin the relying party accepts. It checks no transport, so it answers
// a plain c, and it writes nothing.
func (s *Service) State(ctx context.Context, c Client) (State, error) {
	r, err := s.begin()
	if err != nil {
		return State{}, err
	}
	var (
		open, passkey bool
		past          setupPast
		mode          SSOMode
	)
	offered := c.Secure && r.passkeyOffered(pageOrigin(c))
	if err := s.view(ctx, func(tx Tx) error {
		var needErr, keyErr, modeErr error
		open, past, needErr = s.setupNeeds(ctx, tx)
		mode, modeErr = storedMode(ctx, tx)
		if offered && !open {
			passkey, keyErr = tx.AnyPasskey(ctx, r.rpID(), mode)
		}
		return cmp.Or(needErr, modeErr, keyErr)
	}); err != nil {
		return State{}, err
	}
	provider, unreachable := providerNames(&r)
	st := State{OIDCProvider: provider, OIDCUnreachable: unreachable, SetupRequired: open, SetupTokenRequired: open && (past.owed || tokenAsked(ctx, r, c)), Restored: past.restored, Secure: c.Secure, SSO: mode, TOTP: s.totpNew(r), Registration: r.Registration, OwnerPasswordsOnly: r.OwnerPasswordsOnly, SingleUser: s.singleUser, PasswordLink: offersLink(&r.Rules, mode, open), LoginTask: s.taskAhead(c)}
	if mode == SSOOnly || st.SetupRequired || s.noneLeft(r.RegistrationRights) {
		st.Registration = RegistrationOff
	}
	needs := func(offered bool, f HTTPSFeature) {
		if offered && !c.Secure {
			st.HTTPSRequired = append(st.HTTPSRequired, f)
		}
	}
	needs(true, HTTPSPassword)
	needs(st.SetupRequired, HTTPSSetup)
	needs(r.passkeysOn, HTTPSPasskeys)
	st.Passkeys, st.PasskeyLogin = offered, passkey
	needs(r.oidcOff == nil, HTTPSOIDC)
	if !c.Secure {
		st.HTTPSOrigin = r.HTTPSOrigin
	}
	return st, nil
}

// providerNames is the provider's name for the page, on every transport: as one people
// can sign in through now, or as one that is set up and cannot be reached.
func providerNames(r *opRules) (reached, unreachable string) {
	if set, err := r.oidcOps(); err == nil {
		return set.Name, ""
	}
	_, unreachable = wiring.OIDCUnreached(r.OIDC)
	return "", unreachable
}

// IssueSetupToken mints the token for the first account. Only an
// out-of-band actor may call it, and only while nobody has set the app up
// (toSetUp, else ErrSetupComplete). It asks no Policy: the token creates the account only
// through setup's own Policy call. It voids every earlier setup token. A
// ttl of 0 means 24h; one above 7 × 24h is ErrTTLTooLong.
func (s *Service) IssueSetupToken(ctx context.Context, a Actor, ttl time.Duration) (masked.Secret, error) {
	return s.issueSetupToken(ctx, a, ttl, func(context.Context, Tx, *journal) error { return nil })
}

// AccountsReset is for the command of an app's server that resets the
// accounts while the app is stopped, and for an update that empties them: called on the new, empty store before
// that takes the old one's place, it records the reset as an EventAccountsReset and answers
// the setup token to print. From then on a setup needs a token from every
// client, whatever Rules.SetupTokenRequired says, also once this one has
// expired. Only an out-of-band actor may call it, and a store that holds a user or a
// log entry is refused. ttl is IssueSetupToken's.
func (s *Service) AccountsReset(ctx context.Context, a Actor, ttl time.Duration) (masked.Secret, error) {
	return s.issueSetupToken(ctx, a, ttl, func(ctx context.Context, tx Tx, j *journal) error {
		users, err := holdsUsers(ctx, tx)
		if err != nil {
			return err
		}
		head, err := tx.LogHead(ctx)
		if err != nil {
			return err
		}
		if users || head.Seq != 0 {
			return errors.New("account: AccountsReset: the store is not a new one")
		}
		j.add(Event{Kind: EventAccountsReset, At: s.now(), Actor: eventActor(a)})
		return nil
	})
}

// issueSetupToken is IssueSetupToken, with first run in its Update once the
// caller may set the app up.
func (s *Service) issueSetupToken(ctx context.Context, a Actor, ttl time.Duration, first func(context.Context, Tx, *journal) error) (masked.Secret, error) {
	if _, err := s.begin(); err != nil {
		return masked.Secret{}, err
	}
	if _, err := outOfBandOnly(OpCreateUser, a); err != nil {
		return masked.Secret{}, err
	}
	ttl, err := tokenTTL(ttl, defaultSetupTTL)
	if err != nil {
		return masked.Secret{}, err
	}
	plaintext, rec := access.NewOneTimeToken(access.PurposeSetup, ttl, s.now())
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		if openErr := s.requireToSetUp(ctx, tx); openErr != nil {
			return openErr
		}
		if firstErr := first(ctx, tx, j); firstErr != nil {
			return firstErr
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
		return masked.Secret{}, err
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
func (s *Service) SetupWithPassword(ctx context.Context, c Client, in SetupPassword) (LoginResult, error) {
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
		return s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaSetup, Rights: s.everyRight()})
	}
	if r.RequireSecondFactor {
		return s.passwordDraft(ctx, r, c, in.Password, s.anonymousLookup(c), func() (access.User, draftOf, error) {
			if err := checks(); err != nil {
				return access.User{}, draftOf{}, err
			}
			return s.firstAccount(username), draftOf{token: spend, via: ViaSetup, choice: choice}, nil
		})
	}
	return s.signIn(ctx, r, c, &sessionOp{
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
		in: func(tx Tx) (*access.User, error) {
			user := base
			return &user, s.createFirstUser(ctx, tx, spend, &user)
		},
		announce: announceCreated,
		setup:    &draftOf{via: ViaSetup, choice: choice},
	})
}

// firstAccount is the account setup creates for username: an owner, with
// every right the app has now, so they stay when the owner flag goes.
func (s *Service) firstAccount(username string) access.User {
	u := s.newAccount(username, s.everyRight())
	u.Owner = true
	return u
}

// announceCreated adds the EventUserCreated, with the user's rights, of a
// creation that signs the new user in, or makes it wait for approval (sess
// nil).
func announceCreated(j *journal, u *access.User, sess *access.Session) {
	j.add(Event{Kind: EventUserCreated, At: createdAt(u, sess), UserID: u.ID, Added: u.Rights})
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
// one or the store owes one (pastOf), then the username rule. It returns the hash of the token setup must
// spend, zero when the rule asks for none, and the canonical username.
func (s *Service) setupChecks(ctx context.Context, r opRules, c Client, token masked.Secret, name string) (spend access.Hash, username string, err error) {
	var past setupPast
	openErr := s.view(ctx, func(tx Tx) (err error) {
		if err = s.requireToSetUp(ctx, tx); err == nil {
			past, err = pastOf(ctx, tx)
		}
		return err
	})
	if openErr != nil {
		return access.Hash{}, "", openErr
	}
	if past.owed || tokenAsked(ctx, r, c) {
		tokErr := s.view(ctx, func(tx Tx) error {
			// Asked again beside the token: a setup that finished since has spent it.
			if openErr := s.requireToSetUp(ctx, tx); openErr != nil {
				return openErr
			}
			return peekSetupToken(ctx, tx, token, s.now())
		})
		if tokErr != nil {
			return access.Hash{}, "", tokErr
		}
		spend = tokenHash(token)
	}
	if username, err = canonicalAddress(name); err != nil {
		return access.Hash{}, "", err
	}
	return spend, username, nil
}

// setupNeeds reports whether the app waits to be set up, and only then what its store
// was before.
func (s *Service) setupNeeds(ctx context.Context, tx Tx) (open bool, past setupPast, err error) {
	if open, err = s.toSetUp(ctx, tx); err == nil && open {
		past, err = pastOf(ctx, tx)
	}
	return open, past, err
}

// setupPast is what the store of an app nobody has set up was before: restored
// from a backup, and whether it asks everybody for a setup token.
type setupPast struct{ restored, owed bool }

// pastOf reads it. A store asks everybody for a token when it holds the users of a
// backup, whose rows the owner may get, or when its first log entry says that the
// accounts were reset on the server or came from a backup, which may have brought
// no user and other data. A log whose first entry was pruned may have said so.
func pastOf(ctx context.Context, tx Tx) (setupPast, error) {
	if users, err := holdsUsers(ctx, tx); err != nil || users {
		return setupPast{restored: users, owed: users}, err
	}
	first, err := tx.ListLog(ctx, LogRange{BeforeSeq: 2, Limit: 1})
	if err != nil {
		return setupPast{}, err
	}
	if len(first) == 1 {
		restored := first[0].Event.Kind == EventAccountsRestored
		return setupPast{restored: restored, owed: restored || first[0].Event.Kind == EventAccountsReset}, nil
	}
	head, err := tx.LogHead(ctx)
	return setupPast{owed: head.Seq != 0}, err
}

// tokenAsked reports whether r's setup rule asks c for a setup token: always
// while Rules.SetupTokenRequired is nil.
func tokenAsked(ctx context.Context, r opRules, c Client) bool {
	return r.SetupTokenRequired == nil || r.SetupTokenRequired(ctx, c)
}

// tokenlessSetupHolds is a deferred setup finish's recheck of its begin's
// setup rule: a setup begun with no token (spend zero) is
// ErrSetupTokenRequired once the rule asks c, the finish's client, for one.
// A finish carrying the hash of the token its begin verified spends that
// token instead.
func tokenlessSetupHolds(ctx context.Context, r opRules, c Client, spend access.Hash) error {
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
func draftSetupHolds(ctx context.Context, r opRules, c Client, entry *pending) error {
	if d := entry.setupDraft(); d != nil {
		return tokenlessSetupHolds(ctx, r, c, d.token)
	}
	return nil
}

// createFirstUser is setup step 7 inside tx, up to the session
// createSession writes: spend the setup token whose hash is spend (none
// when zero), ask the Policy (OpCreateUser, ViaSetup), then create user while
// nobody has set the app up (else ErrSetupComplete). A user of that name, whom
// a backup brought back, is this person: user takes its number, so what the app
// keeps for it stays theirs, and the way it came, and nothing else of it.
func (s *Service) createFirstUser(ctx context.Context, tx Tx, spend access.Hash, user *access.User) error {
	if !spend.IsZero() {
		if err := spendSetupToken(ctx, tx, spend, s.now()); err != nil {
			return err
		}
	}
	if err := s.authorize(ctx, Decision{Op: OpCreateUser, Via: ViaSetup, Rights: s.everyRight()}); err != nil {
		return refuse(err)
	}
	if err := s.requireToSetUp(ctx, tx); err != nil {
		return err
	}
	if spend.IsZero() {
		if past, err := pastOf(ctx, tx); err != nil || past.owed {
			return cmp.Or(err, refuse(ErrSetupTokenRequired))
		}
	}
	was, err := s.restoredAs(ctx, tx, user.Username)
	switch {
	case err != nil:
		return err
	case was == nil:
		return tx.CreateUser(ctx, user)
	}
	if err := s.clearRestored(ctx, tx, was); err != nil {
		return err
	}
	user.ID, user.MadeBy, user.RecoveryGeneration, user.GrantGeneration = was.ID, was.MadeBy, was.RecoveryGeneration, was.GrantGeneration
	endRecoveries(user)
	return tx.UpdateUser(ctx, user)
}

// clearRestored deletes whatever a store still holds under was's number, which
// was the old account's: what it signed in with, and the wrong passwords
// typed for it, which would lock the new one.
func (s *Service) clearRestored(ctx context.Context, tx Tx, was *access.User) error {
	if _, err := tx.DeleteUserSessions(ctx, was.ID, ""); err != nil {
		return err
	}
	if _, err := deleteUserKeys(ctx, tx, was.ID); err != nil {
		return err
	}
	if _, err := tx.DeleteUserPasskeys(ctx, was.ID); err != nil {
		return err
	}
	if err := s.deleteSecondFactorIn(ctx, tx, was); err != nil {
		return err
	}
	if err := tx.DeleteTemporaryPassword(ctx, was.ID); err != nil {
		return err
	}
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), was.ID, was.Username), []access.Method{access.MethodPassword})
}

// holdsUsers reports whether tx holds a user, which in an app to set up is one
// a backup brought.
func holdsUsers(ctx context.Context, tx Tx) (bool, error) {
	n, err := tx.UserCount(ctx)
	return n > 0, err
}

// restoredAs is the user of a restored app whose number the owner username
// gets: the one of that name or, in a single-user app, the only one. Nil for
// none.
func (s *Service) restoredAs(ctx context.Context, tx Tx, username string) (*access.User, error) {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(users, func(u access.User) bool { return u.Username == username })
	if i < 0 && s.singleUser && len(users) == 1 {
		i = 0
	}
	if i < 0 {
		return nil, nil
	}
	return &users[i], nil
}

// toSetUp reports whether nobody has set the app up: it has no user, or none
// is enabled, as a backup brought into a new app leaves them. Setup makes an
// owner, and account never lets the last enabled one go, so once one was
// enabled only an emptied store is to set up again, and State, which anybody
// may ask, lists the users no more.
func (s *Service) toSetUp(ctx context.Context, tx Tx) (bool, error) {
	n, err := tx.UserCount(ctx)
	if err != nil || n == 0 {
		return err == nil, err
	}
	if s.setUp.Load() {
		return false, nil
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return false, err
	}
	if anyEnabled(users) {
		s.setUp.Store(true)
		return false, nil
	}
	return true, nil
}

func anyEnabled(users []access.User) bool {
	return slices.ContainsFunc(users, func(u access.User) bool { return u.Enabled })
}

// requireToSetUp is a refused ErrSetupComplete unless toSetUp.
func (s *Service) requireToSetUp(ctx context.Context, tx Tx) error {
	open, err := s.toSetUp(ctx, tx)
	if err == nil && !open {
		err = refuse(ErrSetupComplete)
	}
	return err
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
func peekSetupToken(ctx context.Context, tx Tx, token masked.Secret, now time.Time) error {
	if token.IsZero() {
		return refuse(ErrSetupTokenRequired)
	}
	hash := tokenHash(token)
	tok, found, err := tx.OneTimeTokenByHash(ctx, hash)
	if err != nil {
		return err
	}
	if !found || !tok.Hash.Equal(hash) || tok.Purpose != access.PurposeSetup || !tok.ExpiresAt.After(now) {
		return refuse(access.ErrTokenInvalid)
	}
	return nil
}
