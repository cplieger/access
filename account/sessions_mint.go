package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// maxUserAgentBytes caps a stored Session.UserAgent.
const maxUserAgentBytes = 256

// draft is a session built before its Update, so Rules.SessionCaps runs
// once and outside any transaction; store fills its user and writes it.
type draft struct {
	token     access.Secret
	presented access.Hash // Client.Presented, the session a full sign-in replaces
	session   access.Session
	// capIdle and capAbsolute are Rules.SessionCaps' answer, zero for none.
	capIdle, capAbsolute time.Duration
}

// newDraft builds the session of op's method that createSession writes for
// c: a 128-bit hex ID, a fresh token, c's transport, the sanitised user
// agent, c's IP, op.multiFactor, AuthTime now, or for MethodOIDC proofTime
// of op.authTime (a passkey operation's fill sets its own), and the positive
// values one Rules.SessionCaps call returns. It first applies a changed
// session policy, waiting for one being applied, so the session that store
// writes takes it.
func (s *Service) newDraft(ctx context.Context, r opRules, c Client, op *sessionOp) draft { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	token, hash := access.GenerateSessionToken()
	id := make([]byte, 16)
	_, _ = rand.Read(id) // crypto/rand.Read never fails (Go 1.24+); it crashes the program instead
	now := s.now()
	authTime := now
	if op.method == access.MethodOIDC {
		authTime = proofTime(op.authTime, now)
	}
	d := draft{token: token, presented: c.Presented, session: access.Session{
		ID:           hex.EncodeToString(id),
		TokenHash:    hash,
		AuthMethod:   op.method,
		UserAgent:    sanitizeUserAgent(c.UserAgent),
		CreatedAt:    now,
		LastActivity: now,
		AuthTime:     authTime,
		MultiFactor:  op.multiFactor,
	}}
	if ip := c.IP(); ip.IsValid() {
		d.session.LastIP = ip.String()
	}
	if r.SessionCaps != nil {
		d.capIdle, d.capAbsolute = r.SessionCaps(ctx, c, op.method)
	}
	d.limit(s.applyPolicyLogged(ctx, true).Timeouts)
	return d
}

// proofTime is the AuthTime of a session a proof signs in or steps up: at,
// when the proof verified the user, never later than now. A provider's at
// is its verified auth_time, zero when it stated none, which
// access.RequireRecentAuth reads as not recent (OpenID Connect Core 1.0 §2:
// auth_time is when the End-User authenticated, not when the token was
// issued); a passkey's is its challenge's issuance (WebAuthn L3 §13.4.3).
func proofTime(at, now time.Time) time.Time {
	if at.After(now) {
		return now
	}
	return at
}

// limit sets d's caps to ts, each lowered to its Rules.SessionCaps value.
// A cap only lowers a limit (access.SessionDeadlines), so no later raise
// lengthens the session past the timeouts of its creation.
func (d *draft) limit(ts access.SessionTimeouts) {
	d.session.IdleCap, d.session.AbsoluteCap = lowered(d.capIdle, ts.Idle), lowered(d.capAbsolute, ts.Absolute)
}

// errSecondFactorApplied is store's refusal of a session whose sign-in
// proved one factor while tx records the second-factor rule on: the
// sign-in began before the rule applied (the standard's rule 1.4). Its
// correct first factor counts no failure, as a refusal after one never does.
var errSecondFactorApplied = fmt.Errorf("account: the second-factor rule applied while this sign-in ran: %w", ErrSecondFactorRequired)

// store writes d's session for userID inside tx, its caps from the session
// policy tx records (newDraft's when none is recorded), so a policy applied
// since newDraft reaches it, and refuses it with errSecondFactorApplied
// while that policy requires a second factor d did not prove. It first deletes the session replace names,
// then, under Rules.MaxSessionsPerUser, the user's least recently active
// sessions until one more fits, and returns both for the caller's
// EventSessionRevoked entries (the zero ref for no replacement).
func (d *draft) store(ctx context.Context, tx Tx, r opRules, userID int64) (replaced access.SessionRef, evicted []string, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	d.session.UserID = userID
	p, set, err := tx.SessionPolicy(ctx)
	if err != nil {
		return access.SessionRef{}, nil, err
	}
	if set {
		if p.RequireSecondFactor && !d.session.MultiFactor {
			return access.SessionRef{}, nil, refuse(errSecondFactorApplied)
		}
		d.limit(p.Timeouts)
	}
	if replaced, err = d.replace(ctx, tx); err != nil {
		return access.SessionRef{}, nil, err
	}
	if r.MaxSessionsPerUser > 0 {
		sessions, err := tx.SessionsByUserID(ctx, userID)
		if err != nil {
			return access.SessionRef{}, nil, err
		}
		slices.SortFunc(sessions, func(a, b access.Session) int {
			return cmp.Or(a.LastActivity.Compare(b.LastActivity), strings.Compare(a.ID, b.ID))
		})
		for i := 0; len(sessions)-i >= r.MaxSessionsPerUser; i++ {
			if err := tx.DeleteSession(ctx, access.SessionRef{ID: sessions[i].ID, UserID: userID}); err != nil {
				return access.SessionRef{}, nil, err
			}
			evicted = append(evicted, sessions[i].ID)
		}
	}
	sess := d.session
	if err := tx.CreateSession(ctx, &sess); err != nil {
		return access.SessionRef{}, nil, err
	}
	return replaced, evicted, nil
}

// replace deletes the session d.presented names, whatever its user, and
// returns it: a fresh sign-in ends the session it was made from, so a
// sniffed token dies with it and an account switch leaves the previous
// account signed out of that browser (ASVS 5.0 V7.2.4).
func (d *draft) replace(ctx context.Context, tx Tx) (access.SessionRef, error) {
	if d.presented.IsZero() {
		return access.SessionRef{}, nil
	}
	old, found, err := sessionByHash(ctx, tx, d.presented)
	if err != nil || !found {
		return access.SessionRef{}, err
	}
	ref := access.SessionRef{ID: old.ID, UserID: old.UserID}
	if err := tx.DeleteSession(ctx, ref); err != nil {
		return access.SessionRef{}, err
	}
	return ref, nil
}

// admission is an anonymous operation's gate: its own refusals, then its
// limiter charge, so a refused input spends no limiter slot. A nil field
// skips its step.
type admission struct {
	// refusals are the answers that need no slot: input rules, store state.
	refusals func() error
	// limit charges the limiter; nil where the operation's begin or its
	// caller charges. The Reservation it returns, if any, is the caller's.
	limit func() (*ratelimit.Reservation, error)
}

func (a *admission) admit() (*ratelimit.Reservation, error) {
	if a.refusals != nil {
		if err := a.refusals(); err != nil {
			return nil, err
		}
	}
	if a.limit == nil {
		return nil, nil
	}
	return a.limit()
}

// requestLimit charges c's IP request limit.
func (s *Service) requestLimit(c Client) func() (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: the request's Client
	return func() (*ratelimit.Reservation, error) { return nil, s.limiter.Request(ratelimit.IPKey(c.IP())) }
}

// ipAttempt reserves an IP-only attempt for c.
func (s *Service) ipAttempt(c Client) func() (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: the request's Client
	return func() (*ratelimit.Reservation, error) {
		return s.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(c.IP())})
	}
}

// sessionOp is one operation that creates a session; createSession runs it.
// Every session the module creates goes through createSession, so no path
// skips a step of its order.
type sessionOp struct {
	gate admission
	// prepare is the work after the admission and outside the Update: a
	// hash, a counted verification, a ceremony's verification. Its error
	// cancels the reservation unless prepare settled it.
	prepare func(res *ratelimit.Reservation) error
	// in runs first in the Update and returns the user to sign in, or nil
	// to commit with no session. A store may re-run it, so it resets
	// whatever it sets outside.
	in func(tx Tx) (*access.User, error)
	// pend, when set, runs after in for its user and decides whether the
	// sign-in completes now: nil and nil do; a pending entry to mint, or a
	// refusal to answer, commits the Update with no session and pend's
	// entries, so a correct first factor's failure reset stands. full is
	// reserve's refusal, and while it is set pend returns no entry.
	pend func(tx Tx, j *journal, u *access.User, full error) (entry *pending, refused, err error)
	// reserve, when set, runs after prepare and holds the place of the
	// pending sign-in a pend that spends a single-use credential mints:
	// complete fills it with pend's entry and releases it on every other
	// answer. nil, nil holds none; a refusal reaches pend as full.
	reserve func() (*pendingSlot, error)
	// replaces is the live pending sign-in pend's entry replaces, taking
	// its place (replaceTicket); zero mints a new one.
	replaces access.Secret
	// bind, when set, runs after pend lets the sign-in complete and writes
	// what the sign-in binds to its user, sess being the session the Update
	// then writes, nil for a user who waits for approval and under
	// credentialOnly.
	bind func(tx Tx, j *journal, u *access.User, sess *access.Session) error
	// fill sets the session fields prepare or op.in decided, after each run
	// of op.in.
	fill func(sess *access.Session)
	// announce adds the operation's own entries for the written session,
	// between EventSessionRevoked and EventSignedIn, in the same run; sess
	// is nil when pend held the sign-in back.
	announce func(j *journal, u *access.User, sess *access.Session)
	// setup is the first owner's creation the operation's Update makes,
	// which runs under Config.FirstOwner with its choice; nil otherwise.
	setup *draftOf
	// authTime is a MethodOIDC operation's verified auth_time, zero when
	// the provider stated none; newDraft reads it for that method only.
	authTime time.Time
	method   access.Method
	// multiFactor is whether the operation's proof is two factors: a
	// passkey, or a password with a second step or an enrolment. A single
	// sign-on operation's fill sets the session's from the decision of its
	// Update instead.
	multiFactor bool
	// credentialOnly commits the operation's writes with no session: a
	// temporary password's replacement is followed by a normal sign-in
	// (OWASP Forgot Password Cheat Sheet, "User Resets Password").
	credentialOnly bool
}

// createSession is signIn for an operation with no pend.
func (s *Service) createSession(ctx context.Context, r opRules, c Client, op *sessionOp) (SignedIn, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	out, err := s.signIn(ctx, r, c, op)
	return out.SignedIn, err
}

// completion is complete's answer: a LoginResult, or the account op.in
// created that waits for approval, which holds no session.
type completion struct {
	waiting *access.User
	LoginResult
}

// signIn is complete for an op whose in creates no account that waits for
// approval.
func (s *Service) signIn(ctx context.Context, r opRules, c Client, op *sessionOp) (LoginResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	out, err := s.complete(ctx, r, c, op)
	return out.LoginResult, err
}

// complete runs op: the admission, prepare, Rules.SessionCaps once with c,
// then one change holding op.in, op.pend, op.bind, op.fill and the session
// write (draft.store). A completed sign-in succeeds the reservation and gets
// deviceCookie's cookie. A sign-in pend holds back, one whose user waits for
// approval and so gets no session, and an op.credentialOnly write cancel it;
// a pend refusal answering as a wrong secret fails it. A prepare error
// cancels it; an Update error, or a commit whose op.in gave no user (the zero
// completion), fails it.
func (s *Service) complete(ctx context.Context, r opRules, c Client, op *sessionOp) (completion, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	res, err := op.admitAndPrepare()
	if err != nil {
		return completion{}, err
	}
	var (
		slot *pendingSlot
		full error
	)
	if op.reserve != nil {
		slot, full = op.reserve()
	}
	defer slot.release()
	d := s.newDraft(ctx, r, c, op)
	user, entry, refused, err := s.writeAsOwner(ctx, r, c, op, &d, full)
	switch {
	case err != nil || user == nil && entry == nil && refused == nil:
		settleFailed(res, err)
		return completion{}, err
	case refused != nil:
		switch {
		case res == nil:
		case errors.Is(refused, ErrInvalidCredentials):
			res.Fail()
		default:
			res.Cancel()
		}
		return completion{}, refused
	case entry != nil || op.sessionless(user):
		if res != nil {
			res.Cancel()
		}
		return s.heldBack(op, slot, user, entry)
	}
	if res != nil {
		res.Succeed()
	}
	return completion{SignedIn: SignedIn{User: user.Clone(), Session: d.session, Token: d.token, DeviceCookie: s.deviceCookie(user.Username, c)}}, nil
}

// writeAsOwner is writeSession, run as Config.FirstOwner's commit when op
// creates the first owner.
func (s *Service) writeAsOwner(ctx context.Context, r opRules, c Client, op *sessionOp, d *draft, full error) (user *access.User, entry *pending, refused, err error) { //nolint:gocritic // hugeParam: as writeSession
	write := func(ctx context.Context) (writeErr error) {
		user, entry, refused, writeErr = s.writeSession(ctx, r, c, op, d, full)
		return writeErr
	}
	if op.setup == nil || s.firstOwner == nil {
		err = write(ctx)
		return user, entry, refused, err
	}
	err = s.owned(ctx, op.setup.choice, write, func() (string, error) {
		if refused != nil {
			return "", refused
		}
		return PersonID(user.ID), nil
	})
	return user, entry, refused, err
}

// settleFailed settles res for a write that answered err: a FirstOwner
// refusal is no failed attempt and cancels it, any other fails it.
func settleFailed(res *ratelimit.Reservation, err error) {
	switch _, hooked := errors.AsType[*OwnerError](err); {
	case res == nil:
	case hooked:
		res.Cancel()
	default:
		res.Fail()
	}
}

// heldBack is complete's answer for a sign-in op.pend held back with entry,
// its ticket stored in slot, in op.replaces' place, or minted; or, with
// entry nil, for user's op.credentialOnly write or user waiting for
// approval.
func (s *Service) heldBack(op *sessionOp, slot *pendingSlot, user *access.User, entry *pending) (completion, error) {
	var (
		minted *Pending
		err    error
	)
	switch {
	case entry == nil && op.credentialOnly:
		return completion{CredentialSet: &CredentialSet{User: user.Clone()}}, nil
	case entry == nil:
		return completion{waiting: user.Clone()}, nil
	case slot != nil:
		minted = entry.answer(slot.fill(*entry, s.now()))
	case !op.replaces.IsZero():
		minted, err = s.replaceTicket(op.replaces, entry)
	default:
		minted, err = s.mintTicket(entry)
	}
	if err != nil {
		return completion{}, err
	}
	return completion{Pending: minted}, nil
}

// deviceCookie is the device cookie a completed sign-in or step-up of
// username from c answers.
func (s *Service) deviceCookie(username string, c Client) access.Secret { //nolint:gocritic // hugeParam: the request's Client
	return s.limiter.DeviceCookie(ratelimit.AccountKey(username), c.Device)
}

// admitAndPrepare runs op's admission, then its prepare, cancelling the
// reservation on a prepare error.
func (op *sessionOp) admitAndPrepare() (*ratelimit.Reservation, error) {
	res, err := op.gate.admit()
	if err != nil || op.prepare == nil {
		return res, err
	}
	if err := op.prepare(res); err != nil {
		if res != nil {
			res.Cancel()
		}
		return nil, err
	}
	return res, nil
}

// writeSession is complete's change, from c's address: op.in, op.pend,
// op.bind and op.fill, then d's session for the user op.in returned, with the
// replacement, the evictions and the entries; or, when op.pend holds the
// sign-in back, the user waits for approval or op.credentialOnly is set,
// op.announce's entries with no session. store's errSecondFactorApplied
// rolls the change back and answers as refused.
func (s *Service) writeSession(ctx context.Context, r opRules, c Client, op *sessionOp, d *draft, full error) (user *access.User, entry *pending, refused, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value and Client
	err = s.change(ctx, byClient(Actor{}, c), func(tx Tx, j *journal) error {
		user, entry, refused = nil, nil, nil
		u, inErr := op.in(tx)
		if inErr != nil || u == nil {
			return inErr
		}
		var holdErr error
		if entry, refused, holdErr = op.hold(tx, j, u, full); holdErr != nil || entry != nil || refused != nil {
			return holdErr
		}
		if completeErr := s.completeIn(ctx, tx, j, r, op, d, u); completeErr != nil {
			return completeErr
		}
		user = u
		return nil
	})
	if errors.Is(err, errSecondFactorApplied) {
		return nil, nil, err, nil
	}
	return user, entry, refused, err
}

// completeIn is writeSession's part after op.pend let u's sign-in complete:
// op.bind, then d's session (storeSession), or for a user who waits for
// approval and an op.credentialOnly write op.announce's entries alone.
func (s *Service) completeIn(ctx context.Context, tx Tx, j *journal, r opRules, op *sessionOp, d *draft, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	sess := &d.session
	if op.sessionless(u) {
		sess = nil
	}
	if op.bind != nil {
		if err := op.bind(tx, j, u, sess); err != nil {
			return err
		}
	}
	if sess != nil {
		return s.storeSession(ctx, tx, j, r, op, d, u)
	}
	if op.announce != nil {
		op.announce(j, u, nil)
	}
	return nil
}

// sessionless reports whether op's change for u commits with no session: u
// waits for approval, or op is credentialOnly.
func (op *sessionOp) sessionless(u *access.User) bool {
	return u.WaitingApproval || op.credentialOnly
}

// hold runs op.pend for u with full, when set, and journals op.announce's
// entries for a sign-in it holds back.
func (op *sessionOp) hold(tx Tx, j *journal, u *access.User, full error) (entry *pending, refused, err error) {
	if op.pend == nil {
		return nil, nil, nil
	}
	if entry, refused, err = op.pend(tx, j, u, full); err != nil || entry == nil && refused == nil {
		return nil, nil, err
	}
	if op.announce != nil {
		op.announce(j, u, nil)
	}
	return entry, refused, nil
}

// storeSession is writeSession's session write for u: op.fill, d's session
// with the replacement and the evictions, and the entries.
func (s *Service) storeSession(ctx context.Context, tx Tx, j *journal, r opRules, op *sessionOp, d *draft, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if op.fill != nil {
		op.fill(&d.session)
	}
	replaced, evicted, err := d.store(ctx, tx, r, u.ID)
	if err != nil {
		return err
	}
	j.created(&d.session)
	if replaced.ID != "" {
		j.addDetail(Event{Kind: EventSessionRevoked, At: s.now(), UserID: replaced.UserID, SessionIDs: []string{replaced.ID}}, LogDetailSignedInAgain)
	}
	if len(evicted) > 0 {
		j.add(Event{Kind: EventSessionRevoked, At: s.now(), UserID: u.ID, SessionIDs: evicted})
	}
	if op.announce != nil {
		op.announce(j, u, &d.session)
	}
	j.add(Event{Kind: EventSignedIn, At: d.session.CreatedAt, UserID: u.ID, Method: op.method, SessionIDs: []string{d.session.ID}})
	return nil
}

// createUser creates user through create, which assigns its ID, and deletes
// the new name's failure records in the same Update, so failures typed
// against the name before it was a user lock nothing. refusals are the
// store refusals create answers (refusedBy).
func (s *Service) createUser(ctx context.Context, tx Tx, user *access.User, create func(context.Context, *access.User) error, refusals ...error) error {
	if err := create(ctx, user); err != nil {
		return refusedBy(err, refusals...)
	}
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), user.Username), countedMethods)
}

// sanitizeUserAgent drops invalid UTF-8, controls, format characters (Cf,
// bidi controls among them) and line or paragraph separators, stopping
// before maxUserAgentBytes on a rune boundary. It drops more than
// lineBreaking: a user agent is not text a person typed, so no invisible
// character in it is legitimate, and one would disguise it where the
// Security page and the security log show it.
func sanitizeUserAgent(ua string) string {
	var b strings.Builder
	for _, r := range ua {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxUserAgentBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
