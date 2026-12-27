package account

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admincode"
)

const (
	defaultAdminCodeTTL = time.Hour
	maxAdminCodeTTL     = 24 * time.Hour
)

// Lost is an admin code's answer to what its person lost, which decides
// what the issue clears.
type Lost string

// The answers.
const (
	// LostNothing clears nothing: no session ends and every known browser
	// stays known.
	LostNothing Lost = "nothing"
	// LostSecondFactor clears TOTP, every passkey and the recovery code,
	// with their locks, the sessions and pending sign-ins, and every
	// browser's trust (the device generation); the password and API keys
	// stay.
	LostSecondFactor Lost = "second_factor"
	// LostEverything clears what LostSecondFactor clears, the password, the
	// API keys and the invites the account issued unless
	// AdminCodeOptions.KeepKeys, and earlier set-credential tickets (the
	// recovery generation).
	LostEverything Lost = "everything"
)

// lostOrder is the answers in clearing order: each clears what the one
// before it clears, and more.
var lostOrder = []Lost{LostNothing, LostSecondFactor, LostEverything}

func (l Lost) valid() bool { return slices.Contains(lostOrder, l) }

// AdminCodeOptions are an admin code issue's choices.
type AdminCodeOptions struct {
	Lost Lost
	// TTL is the code's lifetime: 0 is 1 hour, a negative one
	// ErrTTLNegative and one above 24 hours ErrTTLTooLong.
	TTL time.Duration
	// KeepKeys keeps the user's API keys, the tokens they issued and the
	// invites the user issued, which LostEverything deletes otherwise; the
	// other answers keep them anyway.
	KeepKeys bool
}

// IssuedAdminCode is what an issue decided, to show its admin once.
type IssuedAdminCode struct {
	ExpiresAt time.Time
	// Code is the code in its displayed form,
	// XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.
	Code access.Secret
	// HTTPSOrigin is Rules.HTTPSOrigin as the issue read it.
	HTTPSOrigin string
	Lost        Lost
	// Cleared and Kept name, as lines to print, what the issue's write
	// removed and left of what the account held, its sessions and its
	// known browsers.
	Cleared, Kept []string
	// Warnings are lines to print after the code, in this order: an account
	// that is disabled or waits for approval, then either a sign-in code for
	// an account left with a password and no second factor, or API keys kept
	// under LostEverything; so at most two.
	Warnings []string
	// Link is a link code: the stored mode keeps the account's local
	// methods dormant, so the code's one use is to link a single sign-on
	// identity.
	Link bool
}

// The output's lines.
const (
	warnInactive       = "This account is disabled or waits for approval: this code redeems once the account is enabled with no other change"
	warnNoSecondFactor = "This account has no second factor: this code and the password give the account"
	warnKeysKept       = "API keys kept. Never keep them after a compromise."
	clearedBrowsers    = "every browser this person used must sign in again"
	keptBrowsers       = "the browsers this person used stay known"
)

// IssueAdminCode issues userID an admin code, returned to show once, for an
// out-of-band actor only (out_of_band_only before any store call), under
// OpIssueAdminCode. Its one Update clears what in.Lost clears; a refusal
// (ErrSSOLinked for a linked account the stored mode keeps dormant once
// active, or ErrAdminCodeUnredeemable, whose contract is there) writes
// nothing, and a full table is ErrAdminCodesFull before any write. The
// older code stops once the issue commits and stays while its write rolls
// back; a store error once the write staged leaves the user no code.
func (s *Service) IssueAdminCode(ctx context.Context, a Actor, userID int64, in AdminCodeOptions) (IssuedAdminCode, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	return s.issueAdminCode(ctx, a, userID, &codeIssue{opts: in})
}

// issueAdminCode is IssueAdminCode and AdminRelinkOIDC: the checks before
// any store call, then iss's change under userID's per-user lock, its
// events delivered after the release.
func (s *Service) issueAdminCode(ctx context.Context, a Actor, userID int64, iss *codeIssue) (IssuedAdminCode, error) { //nolint:gocritic // hugeParam: as IssueAdminCode
	var box outbox
	defer s.send(&box)
	r, err := s.begin()
	if err != nil {
		return IssuedAdminCode{}, err
	}
	if oobErr := outOfBandOnly(OpIssueAdminCode, a); oobErr != nil {
		return IssuedAdminCode{}, oobErr
	}
	if !iss.opts.Lost.valid() {
		return IssuedAdminCode{}, fmt.Errorf("%w: %q", ErrUnknownLost, iss.opts.Lost)
	}
	if iss.ttl, err = tokenTTL(iss.opts.TTL, defaultAdminCodeTTL, maxAdminCodeTTL); err != nil {
		return IssuedAdminCode{}, err
	}
	shown, digest := admincode.New()
	iss.digest = digest
	if err := s.issueLocked(ctx, &box, a, userID, iss, func(tx Tx, j *journal, w writeActor) error { return s.issueCodeIn(ctx, tx, j, r, w, userID, iss) }); err != nil {
		return IssuedAdminCode{}, err
	}
	iss.out.Code, iss.out.HTTPSOrigin = shown, r.HTTPSOrigin
	return iss.out, nil
}

// codeIssue is one issue: its options, whether it is a relink, the code's
// digest drawn before the Update, and what the Update's last run decided.
type codeIssue struct {
	out    IssuedAdminCode
	opts   AdminCodeOptions
	code   adminCode
	ttl    time.Duration
	digest admincode.Digest
	relink bool
}

// endsSessions is whether the issue's write ends every session of its
// user: a relink's unlink always does, an answer other than LostNothing
// clears them.
func (iss *codeIssue) endsSessions() bool { return iss.relink || iss.opts.Lost != LostNothing }

// issueLocked is an issue under userID's per-user lock, released before it
// returns: its place in the table, then fn's write committed into box
// (commit), then the table settled from the write's outcome in a
// deferred call, a panic included: unstaged keeps the user's older code,
// confirmed makes the new one the user's, and staged, which may have
// committed (storage rule 10), leaves the user no code.
func (s *Service) issueLocked(ctx context.Context, box *outbox, a Actor, userID int64, iss *codeIssue, fn changeFunc) error { //nolint:gocritic // hugeParam: as IssueAdminCode
	unlock, err := s.lockCode(ctx, userID)
	if err != nil {
		return err
	}
	defer unlock()
	if !s.codes.reserve(userID, s.now()) {
		return ErrAdminCodesFull
	}
	var out outcome
	defer func() {
		switch out {
		case unstaged:
			s.codes.abandon(userID)
		case confirmed:
			s.codes.publish(userID, iss.code)
		default:
			s.codes.void(userID)
		}
	}()
	return s.commit(ctx, box, by(a), &out, fn)
}

// issueCodeIn judges the code's kind on the row a relink's unlink leaves,
// so a relinked account's code is a link code only while the stored mode
// keeps it dormant.
func (s *Service) issueCodeIn(ctx context.Context, tx Tx, j *journal, r opRules, w writeActor, userID int64, iss *codeIssue) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its writeActor
	var linked *access.User
	var err error
	if iss.relink {
		if linked, err = s.unlinkTargetIn(ctx, tx, j, w, userID); err != nil {
			return err
		}
	}
	target, err := s.adminTargetIn(ctx, tx, OpIssueAdminCode, w.Actor, userID)
	if err != nil {
		return err
	}
	if linked != nil {
		if writeErr := s.unlinkWriteIn(ctx, tx, j, w.Actor, linked); writeErr != nil {
			return writeErr
		}
		target = linked
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return err
	}
	active := activated(target)
	link, err := codeKind(mode.dormantFor(active), active)
	if err != nil {
		return refuse(err)
	}
	held, err := holdingsIn(ctx, tx, target, s.now())
	if err != nil {
		return err
	}
	actor := eventActor(w.Actor)
	j.addDetail(Event{Kind: EventAdminCodeIssued, At: s.now(), UserID: target.ID, Actor: actor}, string(iss.opts.Lost))
	if iss.code, err = s.clearJudgedIn(ctx, tx, j, r, target, iss, link, r.codePage(), actor); err != nil {
		return err
	}
	bare, err := s.bareSignInIn(ctx, tx, r, &iss.code, target)
	if err != nil {
		return err
	}
	iss.out = issuedOutput(iss, target, held, bare)
	return nil
}

// bareSignInIn reports whether c, the code just issued for u as its
// clearing left u, opens a password sign-in that asks for no second factor
// u holds: its second step under r, once u is active, at the code's page
// (secondStepIn) is not NextSecondFactor. warnNoSecondFactor follows it, so
// a factor the rules would not offer does not hide the warning.
func (s *Service) bareSignInIn(ctx context.Context, tx Tx, r opRules, c *adminCode, u *access.User) (bool, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	if c.link || !c.signsIn(u) {
		return false, nil
	}
	next, err := s.secondStepIn(ctx, tx, r, activated(u), r.offeredAt(c.page), credential{})
	return next != NextSecondFactor, err
}

// clearJudgedIn clears u in lostOrder up to iss's answer, judging each
// answer by answerOnceActiveIn on the row its writes leave, at page, and
// is iss's code once that answer is possible. Else it is
// ErrAdminCodeUnredeemable, whose refusal rolls every write back, with the
// later answers judged too, so its text names every answer that redeems.
// A link code is never refused as unredeemable: answerableIn leaves its
// recovery to the recovery start.
func (s *Service) clearJudgedIn(ctx context.Context, tx Tx, j *journal, r opRules, u *access.User, iss *codeIssue, link bool, page access.Origin, actor EventActor) (adminCode, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	var why string
	var redeem []Lost
	offered := r.offeredAt(page)
	for _, l := range lostOrder {
		if err := s.clearStepIn(ctx, tx, j, u, l, iss.opts.KeepKeys, actor); err != nil {
			return adminCode{}, err
		}
		c := adminCode{expires: s.now().Add(iss.ttl), recovery: u.RecoveryGeneration, user: u.ID, lost: l, page: page, digest: iss.digest, link: link}
		miss, err := s.answerOnceActiveIn(ctx, tx, r, &c, u, offered)
		switch {
		case err != nil:
			return adminCode{}, err
		case l == iss.opts.Lost && miss == "":
			return c, nil
		case l == iss.opts.Lost:
			why = miss
		case miss == "":
			redeem = append(redeem, l)
		}
	}
	return adminCode{}, refuse(unredeemable(why, redeem, iss.relink))
}

// unredeemable is ErrAdminCodeUnredeemable for an issue whose answer misses
// for why: its text names the answers that redeem, else says to change the
// rules.
func unredeemable(why string, redeem []Lost, relink bool) error {
	fix := "change the rules first"
	if len(redeem) > 0 {
		answers := make([]string, len(redeem))
		for i, l := range redeem {
			answers[i] = string(l)
		}
		fix = "answer " + strings.Join(answers, " or ")
	}
	untouched := "nothing was cleared"
	if relink {
		untouched = "nothing was cleared or unlinked"
	}
	return fmt.Errorf("%w: %s; %s (%s)", ErrAdminCodeUnredeemable, why, fix, untouched)
}

// holdings is what an account held before an issue, which its output
// lists.
type holdings struct{ password, totp, passkeys, recovery, keys, invites bool }

func holdingsIn(ctx context.Context, tx Tx, u *access.User, now time.Time) (holdings, error) {
	h := holdings{password: !u.PasswordHash.IsZero()}
	var err error
	if _, h.totp, err = tx.TOTPByUserID(ctx, u.ID); err != nil {
		return holdings{}, err
	}
	if _, h.recovery, err = tx.RecoveryCodeByUserID(ctx, u.ID); err != nil {
		return holdings{}, err
	}
	passkeys, err := tx.PasskeysByUserID(ctx, u.ID)
	if err != nil {
		return holdings{}, err
	}
	keys, err := tx.ListAPIKeysByUserID(ctx, u.ID)
	if err != nil {
		return holdings{}, err
	}
	invites, err := tx.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, now)
	h.passkeys, h.keys = len(passkeys) > 0, len(keys) > 0
	ids := keyIDsOf(keys)
	h.invites = slices.ContainsFunc(invites, func(tok access.OneTimeToken) bool {
		return tok.IssuedByUser == u.ID || tok.IssuedByKey != 0 && slices.Contains(ids, tok.IssuedByKey)
	})
	return h, err
}

// clearStepIn is the clearing table's writes for u inside tx that l adds
// to the answer before it in lostOrder, each removal journalled:
// LostSecondFactor raises u's device generation and clears its factors
// (clearFactorsIn); LostEverything clears its password (clearPasswordIn)
// and raises its recovery generation.
func (s *Service) clearStepIn(ctx context.Context, tx Tx, j *journal, u *access.User, l Lost, keepKeys bool, actor EventActor) error {
	switch l {
	case LostSecondFactor:
		u.DeviceGeneration++
	case LostEverything:
		u.PasswordHash = access.Hash{}
		endRecoveries(u)
	default:
		return nil
	}
	u.UpdatedAt = s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	if l == LostEverything {
		return s.clearPasswordIn(ctx, tx, j, u, keepKeys, actor)
	}
	return s.clearFactorsIn(ctx, tx, j, u, actor)
}

// clearFactorsIn deletes u's TOTP, recovery code and passkeys, with their
// failure records, and ends every session and the pending sign-in of u.
func (s *Service) clearFactorsIn(ctx context.Context, tx Tx, j *journal, u *access.User, actor EventActor) error {
	if err := tx.DeleteTOTP(ctx, u.ID); err != nil {
		return err
	}
	if err := tx.DeleteRecoveryCode(ctx, u.ID); err != nil {
		return err
	}
	if err := tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), []access.Method{access.MethodTOTP, access.MethodRecoveryCode}); err != nil {
		return err
	}
	passkeys, err := tx.DeleteUserPasskeys(ctx, u.ID)
	if err != nil {
		return err
	}
	slices.Sort(passkeys)
	for _, id := range passkeys {
		j.add(Event{Kind: EventPasskeyRemoved, At: s.now(), UserID: u.ID, PasskeyID: id, Actor: actor})
	}
	sessions, err := tx.DeleteUserSessions(ctx, u.ID, "")
	if err != nil {
		return err
	}
	slices.Sort(sessions)
	s.addRevoked(j, u.ID, sessions, actor)
	j.endsPending(u.ID)
	return nil
}

// clearPasswordIn deletes the failure records of u's password, whose hash
// the caller cleared, and, unless keepKeys, u's keys, their tokens and the
// invites u issued (deleteIssued).
func (s *Service) clearPasswordIn(ctx context.Context, tx Tx, j *journal, u *access.User, keepKeys bool, actor EventActor) error {
	if err := tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), []access.Method{access.MethodPassword}); err != nil {
		return err
	}
	if keepKeys {
		return nil
	}
	keys, err := deleteIssued(ctx, tx, u.ID)
	if err != nil {
		return err
	}
	s.addKeysRevoked(j, u.ID, keys, actor)
	return nil
}

// issuedOutput is the output of iss for u, whose write cleared from held
// what its answer clears; bare is bareSignInIn's answer.
func issuedOutput(iss *codeIssue, u *access.User, held holdings, bare bool) IssuedAdminCode {
	lost := iss.opts.Lost
	factors := lost != LostNothing
	out := IssuedAdminCode{ExpiresAt: iss.code.expires, Lost: lost, Link: iss.code.link, Warnings: warnings(iss, u, held, bare)}
	for _, part := range []struct {
		name         string
		held, clears bool
	}{
		{"the password", held.password, lost == LostEverything},
		{"the authenticator app", held.totp, factors},
		{"the passkeys", held.passkeys, factors},
		{"the recovery code", held.recovery, factors},
		{"the API keys", held.keys, lost == LostEverything && !iss.opts.KeepKeys},
		{"the invites", held.invites, lost == LostEverything && !iss.opts.KeepKeys},
	} {
		switch {
		case !part.held:
		case part.clears:
			out.Cleared = append(out.Cleared, part.name)
		default:
			out.Kept = append(out.Kept, part.name)
		}
	}
	if iss.endsSessions() {
		out.Cleared = append(out.Cleared, "every session")
	} else {
		out.Kept = append(out.Kept, "the sessions")
	}
	if factors {
		out.Cleared = append(out.Cleared, clearedBrowsers)
	} else {
		out.Kept = append(out.Kept, keptBrowsers)
	}
	return out
}

// warnings is the output's warnings for iss on u, which held held: u
// disabled or waiting for approval, a sign-in code whose password sign-in
// asks for no second factor (bare, bareSignInIn), and keys kept under
// LostEverything.
func warnings(iss *codeIssue, u *access.User, held holdings, bare bool) []string {
	var w []string
	if !u.Enabled || u.WaitingApproval {
		w = append(w, warnInactive)
	}
	if bare {
		w = append(w, warnNoSecondFactor)
	}
	lost := iss.opts.Lost
	if lost == LostEverything && iss.opts.KeepKeys && held.keys {
		w = append(w, warnKeysKept)
	}
	return w
}
