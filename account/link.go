package account

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/slogx"
	"github.com/cplieger/go/core/urlform"
)

const (
	// linkLives is how long a link for a new password is good: NIST SP 800-63B-4
	// §4.2.1.2 allows a code sent by mail 24 hours.
	linkLives = 24 * time.Hour
	// linkPause and linksADay keep somebody from flooding a mailbox.
	linkPause = 5 * time.Minute
	linksADay = 5
	// askedAtOnce is how many names are looked up at once; what comes on top is
	// dropped, since the answer is the same.
	askedAtOnce = 100
)

// ForgotPassword sends a link for a new password to the address name, when an account
// has it that may use one. It answers before anything is looked up, so neither its
// answer nor its time says whether there is such an account; an error is about c alone.
func (s *Service) ForgotPassword(_ context.Context, c Client, name string) error {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return err
	}
	if _, err = s.requestLimit(c)(); err != nil {
		return err
	}
	canonical, err := canonicalUsername(strings.TrimSpace(name)) // a phone adds one after an address
	if err != nil || !mailOn(&r.Rules) {
		return nil //nolint:nilerr // no answer says that a name is none
	}
	select {
	case s.asked <- struct{}{}:
	default:
		return nil
	}
	if !s.inBackground(func(ctx context.Context) {
		defer func() { <-s.asked }()
		s.sendLink(ctx, canonical)
	}) {
		<-s.asked
	}
	return nil
}

// inBackground runs do apart from the caller, until Shutdown, which waits for it; false
// once that has begun.
func (s *Service) inBackground(do func(ctx context.Context)) bool {
	select {
	case s.asks.start <- do:
		return true
	case <-s.asks.stopped:
		return false
	}
}

// offersLink reports whether the sign-in page has a use for ForgotPassword under r and
// mode, in an app that somebody has set up.
func offersLink(r *Rules, mode SSOMode, open bool) bool { return mailOn(r) && mode != SSOOnly && !open }

// mailOn reports whether a mail with a link can go out under r (checkRules holds Mail
// to a Mailer).
func mailOn(r *Rules) bool { return r.Mail && r.HTTPSOrigin != "" }

// sendLink is ForgotPassword's work for canonical.
func (s *Service) sendLink(ctx context.Context, canonical string) {
	defer func() {
		if v := recover(); v != nil { // from the app's store, Rules or Mailer
			s.logger().LogAttrs(ctx, slog.LevelError, "access.mail.link_panicked", slogx.PanicAttrs(v)...)
		}
	}()
	now := s.now()
	// A stranger can ask for many names, and most requests end here, without a write.
	userID, err := read(ctx, s, func(tx Tx) (int64, error) { return s.linkWorthIn(ctx, tx, canonical, now) })
	if err != nil {
		s.sometimes(ctx, slog.LevelWarn, "access.mail.link_failed", "error_type", errclass.Of(err))
		return
	}
	if userID == 0 {
		return
	}
	send, err := s.holdMail(LetterPasswordLink)
	if err != nil {
		s.sometimes(ctx, slog.LevelWarn, "access.mail.link_refused", "user_id", userID, "error_type", errclass.Of(err))
		return
	}
	defer send(nil)
	letter, userID, err := s.linkLetter(ctx, canonical, now)
	if err != nil {
		s.links.giveBack(userID, now)
		s.sometimes(ctx, slog.LevelWarn, "access.mail.link_failed", "error_type", errclass.Of(err))
		return
	}
	if letter == nil {
		return
	}
	letter.Done = func(err error) {
		if err != nil {
			s.links.giveBack(userID, now) // a mail that never came does not count
		}
	}
	send(letter)
}

// linkLetter is the letter for canonical and whose share it is taken from; nil for a
// name nobody has, for an account that a link does not help, and over the share.
func (s *Service) linkLetter(ctx context.Context, canonical string, now time.Time) (*Letter, int64, error) {
	var (
		letter *Letter
		userID int64
	)
	err := s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error { // it may run again
		letter = nil
		r, err := s.rulesNowIn(ctx, tx)
		if err != nil {
			return err
		}
		u, found, err := userByName(ctx, tx, canonical)
		if err != nil || !found {
			return err
		}
		helps, err := linkHelps(ctx, tx, &r.Rules, u)
		if err != nil || !helps || userID != u.ID && s.links.take(u.ID, now).After(now) {
			return err
		}
		userID = u.ID
		letter, err = linkFor(ctx, tx, j, r.HTTPSOrigin, u, now)
		return err
	})
	return letter, userID, err
}

// linkWorthIn answers who canonical is, where they get a mail at now, else 0.
func (s *Service) linkWorthIn(ctx context.Context, tx Tx, canonical string, now time.Time) (int64, error) {
	r, err := s.loadRulesIn(ctx, tx)
	if err != nil {
		return 0, err
	}
	u, found, err := userByName(ctx, tx, canonical)
	if err != nil || !found || s.links.next(u.ID, now).After(now) {
		return 0, err
	}
	if helps, err := linkHelps(ctx, tx, &r.Rules, u); err != nil || !helps {
		return 0, err
	}
	return u.ID, nil
}

// linkFor is the letter for u, who asks for a new password, with its link to origin
// stored through tx.
func linkFor(ctx context.Context, tx Tx, j *journal, origin string, u *access.User, now time.Time) (*Letter, error) {
	l := Letter{Kind: LetterNoPassword, To: u.Username, Origin: origin}
	if u.PasswordHash.IsZero() { // a link would be a weaker way in beside their passkey
		return &l, nil
	}
	secret, rec, err := storeLinkIn(ctx, tx, u, now)
	if err != nil {
		return nil, err
	}
	l.Kind, l.Secret, l.Until = LetterPasswordLink, secret, rec.ExpiresAt
	j.add(Event{Kind: EventPasswordLinkSent, At: now, UserID: u.ID})
	return &l, nil
}

// storeLinkIn stores a new link for u.
func storeLinkIn(ctx context.Context, tx Tx, u *access.User, now time.Time) (masked.Secret, access.OneTimeToken, error) {
	secret, rec := access.NewOneTimeToken(access.PurposePasswordLink, linkLives, now)
	rec.Username, rec.UserID, rec.Generation = u.Username, u.ID, u.RecoveryGeneration
	return secret, rec, tx.CreateOneTimeToken(ctx, rec)
}

// linkHelps reports whether u, read through tx, gets a mail about their password: a
// confirmed address, and a sign-in of their own here with something in it.
func linkHelps(ctx context.Context, tx Tx, r *Rules, u *access.User) (bool, error) {
	if !linkStands(r, u, u.Username, u.ConfirmedAt, u.RecoveryGeneration) {
		return false, nil
	}
	if own, err := signsInHere(ctx, tx, u); err != nil || !own || !u.PasswordHash.IsZero() {
		return own, err
	}
	passkeys, err := tx.PasskeysByUserID(ctx, u.ID)
	return len(passkeys) > 0, err
}

// signsInHere reports whether u signs in by a password or passkey of the app's own, as
// tx holds it: neither the mode nor the identity provider has taken that over.
func signsInHere(ctx context.Context, tx Tx, u *access.User) (bool, error) {
	mode, err := storedMode(ctx, tx)
	if err != nil || mode.dormantFor(u) {
		return false, err
	}
	managed, err := managedIn(ctx, tx, u)
	return !managed, err
}

// linkStands reports whether a link for u that went to sentTo at sentAt under generation
// is good now, by the rules and the account of this moment. An address confirmed since,
// also the same one after another, ends it.
func linkStands(r *Rules, u *access.User, sentTo string, sentAt time.Time, generation uint64) bool {
	return mailOn(r) && u.Enabled && !u.WaitingApproval && !u.ConfirmedAt.IsZero() && !sentAt.Before(u.ConfirmedAt) && u.Username == sentTo && u.RecoveryGeneration == generation
}

// OpenLink is the first step of a new password by link, with secret from the mail: a
// pending sign-in that asks for the second factor the person has, and then for a new
// password or passkey, as a temporary password's does. It changes nothing: the old
// password stays in force, and the link good, until the last step's write. A link that
// is not good is access.ErrTokenInvalid.
func (s *Service) OpenLink(ctx context.Context, c Client, secret masked.Secret) (LoginResult, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err
	}
	hash := access.NewHash(access.HexSHA256(secret.Reveal()))
	var (
		binding ratelimit.Binding
		sentAt  time.Time
	)
	return s.signIn(ctx, r, c, &sessionOp{
		method:         access.MethodPassword,
		credentialOnly: true,
		gate:           admission{limit: func() (*ratelimit.Reservation, error) { return s.linkAttempt(ctx, c, hash) }},
		prepare:        func(res *ratelimit.Reservation) error { binding = res.Binding(); return nil },
		in: func(tx Tx) (u *access.User, err error) {
			u, sentAt, err = s.linkedUserIn(ctx, tx, &r.Rules, hash)
			return u, err
		},
		pend: func(tx Tx, _ *journal, u *access.User, _ error) (*pending, error, error) {
			return s.pendLink(ctx, tx, r, pageOrigin(c), binding, u, sentAt)
		},
	})
}

// linkAttempt reserves an attempt to open the link stored under hash: for its account on
// a known browser of theirs, which the later steps count as that browser's then, and
// masked, so nobody who fails on the account keeps its person from their mail. A link
// nobody knows is an attempt of the address alone.
func (s *Service) linkAttempt(ctx context.Context, c Client, hash access.Hash) (*ratelimit.Reservation, error) {
	a := ratelimit.Attempt{IP: ratelimit.IPKey(c.IP())}
	rec, err := read(ctx, s, func(tx Tx) (access.OneTimeToken, error) {
		rec, _, err := tx.OneTimeTokenByHash(ctx, hash)
		return rec, err
	})
	if err != nil {
		return nil, err
	}
	if rec.UserID != 0 {
		a.Account, a.MaskAccountLimit = ratelimit.UserKey(rec.UserID), true
		if a.Browser, err = s.knownTo(ctx, c, rec.UserID); err != nil {
			return nil, err
		}
	}
	return s.limiter.Attempt(a)
}

// linkedUserIn is the account of the link stored under hash, while it is good, and when
// it was made.
func (s *Service) linkedUserIn(ctx context.Context, tx Tx, r *Rules, hash access.Hash) (u *access.User, sentAt time.Time, err error) {
	rec, found, err := tx.OneTimeTokenByHash(ctx, hash)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !found || rec.Purpose != access.PurposePasswordLink || !rec.ExpiresAt.After(s.now()) {
		return nil, time.Time{}, refuse(access.ErrTokenInvalid)
	}
	u, found, err = tx.UserByID(ctx, rec.UserID)
	switch {
	case err != nil:
		return nil, time.Time{}, err
	case !found || !linkStands(r, u, rec.Username, rec.CreatedAt, rec.Generation):
		return nil, time.Time{}, refuse(access.ErrTokenInvalid)
	}
	own, err := signsInHere(ctx, tx, u)
	if err == nil && !own {
		err = refuse(access.ErrTokenInvalid)
	}
	return u, rec.CreatedAt, err
}

// pendLink is the step u's link, made at sentAt, opens at page, or why it cannot go on in
// this browser.
func (s *Service) pendLink(ctx context.Context, tx Tx, r opRules, page urlform.Origin, b ratelimit.Binding, u *access.User, sentAt time.Time) (entry *pending, refused, err error) {
	next, err := s.temporaryNext(ctx, tx, r, u, page)
	if err != nil {
		return nil, nil, err
	}
	methods, refused, err := s.ticketMethods(ctx, tx, r, u, page, next, false)
	if err != nil || refused != nil {
		return nil, refused, err
	}
	if next == NextSecondFactor {
		ends, endErr := s.leadsNowhereIn(ctx, tx, r, u, page, methods, browserOf(b.Known()))
		if endErr != nil || ends {
			return nil, ErrNoUsableMethod, endErr
		}
	}
	t := ticket{next: next, methods: methods, digest: u.PasswordHash.Key(), sentTo: u.Username, sentAt: sentAt, generation: u.RecoveryGeneration, binding: b, page: page}
	if t.stakes, err = s.stakesIn(ctx, tx, &t, next, u); err != nil {
		return nil, nil, err
	}
	return &pending{user: *u, ticket: t}, nil, nil
}

// stakes is how many API keys and open invites end with the old password, unless the
// person keeps them.
type stakes struct{ keys, invites int }

// stakesIn is u's at next, a step of t: zero but for a link's NextSetCredential.
func (s *Service) stakesIn(ctx context.Context, tx Tx, t *ticket, next Next, u *access.User) (stakes, error) {
	if t.sentTo == "" || next != NextSetCredential {
		return stakes{}, nil
	}
	keys, err := tx.ListAPIKeysByUserID(ctx, u.ID)
	if err != nil {
		return stakes{}, err
	}
	invites, err := tx.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, s.now())
	if err != nil {
		return stakes{}, err
	}
	out := stakes{keys: len(keys)}
	for i := range invites {
		if invites[i].IssuedByUser == u.ID {
			out.invites++
		}
	}
	return out, nil
}

// endByLinkIn ends, inside the last step's write, what whoever knew the old password
// may have had or made: every known browser, a temporary password, and, unless the
// person keeps them, their API keys and the invites they gave. The raised generation
// ends every other link, and the old password goes also where a passkey takes its place.
func (s *Service) endByLinkIn(ctx context.Context, tx Tx, j *journal, entry *pending, u *access.User, actor EventActor) error {
	u.PasswordHash = access.Hash{}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return err
	}
	if err := dropBrowsersIn(ctx, tx, u.ID); err != nil {
		return err
	}
	j.add(Event{Kind: EventPasswordLinkUsed, At: s.now(), UserID: u.ID, Actor: actor})
	if entry.ticket.keepKeys {
		return nil
	}
	withdrawn, err := s.withdrawInvites(ctx, tx, u.ID, actor) // first, while the keys' are there
	if err != nil {
		return err
	}
	keys, err := deleteUserKeys(ctx, tx, u.ID)
	if err != nil {
		return err
	}
	s.addKeysRevoked(j, u.ID, keys, actor)
	j.add(withdrawn...)
	return nil
}
