package account

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admincode"
)

// maxAdminCodes bounds the code table: at most this many users hold a
// place, live or being issued.
const maxAdminCodes = 1024

// adminCode is one live admin code as the table keeps it: never the code,
// only its digest, with what its redemption checks again.
type adminCode struct {
	expires time.Time
	lost    Lost
	// page is the page the issue printed the code for (codePage), where
	// the admin list judges its passkey offer.
	page access.Origin
	// recovery is the user's RecoveryGeneration as the issue's write left
	// it.
	recovery uint64
	user     int64
	digest   admincode.Digest
	link     bool
}

// codePlace is one user's place in the table: its live code, nil while
// the user's first issue is under way, and whether an issue holds it.
// A place that holds no code is always held.
type codePlace struct {
	code    *adminCode
	issuing bool
}

// adminCodes is the in-memory code table, one place per user. Its lock
// guards the maps only and is never held across a store call; the
// per-user lock (Service.codeLocks) orders a user's issue and redemption
// around it. A restart voids every code.
type adminCodes struct {
	places   map[int64]*codePlace
	byDigest map[admincode.Digest]*codePlace
	mu       sync.Mutex
}

func newAdminCodes() *adminCodes {
	return &adminCodes{places: map[int64]*codePlace{}, byDigest: map[admincode.Digest]*codePlace{}}
}

// reserve takes userID's place for an issue, reusing the one it holds; false
// when maxAdminCodes other places are held once the expired codes have
// given theirs back.
func (t *adminCodes) reserve(userID int64, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.places[userID]; ok {
		p.issuing = true
		return true
	}
	if len(t.places) >= maxAdminCodes {
		for id, p := range t.places {
			if !p.issuing && !p.code.expires.After(now) {
				t.dropLocked(id, p)
			}
		}
		if len(t.places) >= maxAdminCodes {
			return false
		}
	}
	t.places[userID] = &codePlace{issuing: true}
	return true
}

// publish ends userID's issue with c in place of the user's older code. c
// is taken by value: a pointer into the issue would keep the shown code
// reachable while the table holds it.
func (t *adminCodes) publish(userID int64, c adminCode) { //nolint:gocritic // hugeParam: the table's own copy, as the doc says
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.places[userID]
	if p.code != nil {
		delete(t.byDigest, p.code.digest)
	}
	p.code, p.issuing = &c, false
	t.byDigest[c.digest] = p
}

// void ends userID's issue leaving the user no code, for an issue whose
// write may have committed without its code.
func (t *adminCodes) void(userID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p := t.places[userID]; p.code != nil {
		delete(t.byDigest, p.code.digest)
	}
	delete(t.places, userID)
}

// abandon ends userID's issue, whose write rolled back, keeping the user's
// older code.
func (t *adminCodes) abandon(userID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.places[userID]
	if p.code == nil {
		delete(t.places, userID)
		return
	}
	p.issuing = false
}

// live is a copy of userID's code while it has not expired at now; nil for
// none.
func (t *adminCodes) live(userID int64, now time.Time) *adminCode {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.places[userID]
	if p == nil || p.code == nil || !p.code.expires.After(now) {
		return nil
	}
	c := *p.code
	return &c
}

// find is a copy of the code found by its digest d while it has not
// expired at now; nil for none. It reads no store.
func (t *adminCodes) find(d admincode.Digest, now time.Time) *adminCode {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.byDigest[d]
	if p == nil || !p.code.expires.After(now) {
		return nil
	}
	c := *p.code
	return &c
}

// spend deletes userID's code, with its place, while its digest is still
// d: a full table may have dropped it once it expired. It runs under
// userID's per-user lock, after the write that redeemed the code, so no
// issue holds the place.
func (t *adminCodes) spend(userID int64, d admincode.Digest) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p := t.places[userID]; p != nil && p.code != nil && p.code.digest == d {
		t.dropLocked(userID, p)
	}
}

func (t *adminCodes) dropLocked(userID int64, p *codePlace) {
	delete(t.byDigest, p.code.digest)
	delete(t.places, userID)
}

// activated is u enabled and not waiting for approval, as an activation
// alone stores it: the standing the issue and the admin list judge u's
// code on, since the code redeems only while u is active (answerIn) and an
// activation keeps its RecoveryGeneration (activates). So a disabled
// owner's code is an owner's.
func activated(u *access.User) *access.User {
	a := u.Clone()
	a.Enabled, a.WaitingApproval = true, false
	return a
}

// codeKind is the kind of code u's account takes while dormant, whether
// the stored mode keeps its local methods dormant (SSOMode.dormantFor): a
// link code then, else a sign-in code. A linked account kept dormant takes
// none: ErrSSOLinked.
func codeKind(dormant bool, u *access.User) (link bool, err error) {
	if !dormant {
		return false, nil
	}
	if !u.OIDC.IsZero() {
		return false, ErrSSOLinked
	}
	return true, nil
}

// current reports whether c is still u's code at now, its kind aside: u
// under the RecoveryGeneration c was issued under, and c unexpired.
func (c *adminCode) current(u *access.User, now time.Time) bool {
	return u.RecoveryGeneration == c.recovery && c.expires.After(now)
}

// kindFits reports whether c is of the kind u's account takes while
// dormant (codeKind).
func (c *adminCode) kindFits(u *access.User, dormant bool) bool {
	link, err := codeKind(dormant, u)
	return err == nil && link == c.link
}

// kindError is a use of a code refused for the code's kind alone, after
// every check ordered before it (answerIn, recoverPend). Such a code is
// deleted, so undoing the mode change, which leaves the code table alone,
// cannot revive it: the holder of the code's per-user lock spends it once
// the use's Update answers this. err is the refusal the operation answers
// in its own form: a redemption's miss, or the recovery's sentinel.
type kindError struct{ err error }

func (k *kindError) Error() string { return k.err.Error() }
func (k *kindError) Unwrap() error { return k.err }

func kindRefused(err error) *kindError {
	k, _ := errors.AsType[*kindError](err)
	return k
}

// signsIn reports whether c, redeemed for u, opens the password sign-in:
// LostNothing, and LostSecondFactor while u holds a password. Every other
// sign-in code opens the set-credential step.
func (c *adminCode) signsIn(u *access.User) bool {
	return c.lost == LostNothing || c.lost == LostSecondFactor && !u.PasswordHash.IsZero()
}

// Why a code's answer is not possible, as an issue's refusal prints it.
const (
	missNoPassword   = "the account holds no password"
	missPassword     = "the rules refuse this account a password sign-in"
	missLocked       = "the password is locked for trusted browsers"
	missNoSecondStep = "the sign-in it opens leaves no second factor to give or enrol"
	missFactorLocked = "the second factors its sign-in asks are locked for trusted browsers"
	missNoMethod     = "the rules leave the set-credential step it opens no method"
	missOwnerPath    = "the enable this owner waits for needs the break-glass path, which neither its credentials nor this code give"
)

// codeUse is one use of a code as answerIn judges it. asOwner judges the
// owner the account is or becomes, whom no mode keeps dormant; every read
// leaves out gone, the credential a removal under judgement takes
// (pathWithIn).
type codeUse struct {
	user    *access.User
	gone    credential
	offered bool
	asOwner bool
}

// answerIn is the one test of whether c redeems for use now, read through
// tx under r, in this order at one reading of the clock: the account
// enabled, not waiting for approval and c current for it; then c of the
// kind the account takes under the stored mode, read only for a current
// code, else a kindError; then its answer possible (answerableIn). A
// refusal is refuse's, of access.ErrTokenInvalid but for the kind's; any
// other error is the store's.
func (s *Service) answerIn(ctx context.Context, tx Tx, r opRules, c *adminCode, use codeUse) ([]access.Method, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	u := use.user
	if !u.Enabled || u.WaitingApproval || !c.current(u, s.now()) {
		return nil, refuse(access.ErrTokenInvalid)
	}
	dormant := false
	if !use.asOwner {
		mode, err := storedMode(ctx, tx)
		if err != nil {
			return nil, err
		}
		dormant = mode.dormantFor(u)
	}
	if !c.kindFits(u, dormant) {
		return nil, refuse(&kindError{err: access.ErrTokenInvalid})
	}
	methods, miss, err := s.answerableIn(ctx, tx, r, c, u, use.offered, use.gone)
	switch {
	case err != nil:
		return nil, err
	case miss != "":
		return nil, refuse(access.ErrTokenInvalid)
	}
	return methods, nil
}

// answerableIn is the test of c's answer for u: the password sign-in it
// opens able to complete (signInMissIn), or a non-empty set-credential
// offer, whose methods it answers, a passkey counted only while offered
// (appMethods). A link code's answer is its single sign-on recovery,
// which its recovery start judges (OIDCStartRecover), so it is always
// possible here. miss is why the answer is not possible, "" when it is.
func (s *Service) answerableIn(ctx context.Context, tx Tx, r opRules, c *adminCode, u *access.User, offered bool, gone credential) (methods []access.Method, miss string, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	switch {
	case c.link:
		return nil, "", nil
	case c.signsIn(u):
		miss, err = s.signInMissIn(ctx, tx, r, u, offered, gone)
		return nil, miss, err
	}
	if methods, err = s.appMethods(ctx, tx, r, u, offered, NextSetCredential, gone); err == nil && len(methods) == 0 {
		miss = missNoMethod
	}
	return methods, miss, err
}

// signInMissIn is why the password sign-in a code opens for u cannot
// complete, "" when it can: the password held, open under the rules
// (passwordOpen) and unlocked in the trusted context, and the second step
// it takes (secondStepIn) offering a method, a passkey only while offered,
// and as a second factor one unlocked there. It judges the trusted locks:
// the redemption leaves the browser a cookie of u, granted or the normal
// one it kept (GrantedCookie), which nameAttempt trusts unless u's Trusted
// window is full.
func (s *Service) signInMissIn(ctx context.Context, tx Tx, r opRules, u *access.User, offered bool, gone credential) (string, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	switch {
	case u.PasswordHash.IsZero():
		return missNoPassword, nil
	case !passwordOpen(ctx, tx, &r.Rules, u):
		return missPassword, nil
	}
	name := failureName(s.failureMAC(), u.ID, u.Username)
	locked, err := lockedIn(ctx, tx, name, access.MethodPassword, true)
	switch {
	case err != nil:
		return "", err
	case locked:
		return missLocked, nil
	}
	next, err := s.secondStepIn(ctx, tx, r, u, offered, gone)
	if err != nil || next == "" {
		return "", err
	}
	methods, err := s.appMethods(ctx, tx, r, u, offered, next, gone)
	switch {
	case err != nil:
		return "", err
	case len(methods) == 0:
		return missNoSecondStep, nil
	case next != NextSecondFactor:
		return "", nil
	}
	open, err := unlockedTrustedIn(ctx, tx, name, methods)
	if err != nil || open {
		return "", err
	}
	return missFactorLocked, nil
}

// unlockedTrustedIn reports whether one of methods, a second step's, is
// past name's locks in the trusted context: a method with no failure count
// (countedMethods) has none.
func unlockedTrustedIn(ctx context.Context, tx Tx, name string, methods []access.Method) (bool, error) {
	for _, m := range methods {
		if !slices.Contains(countedMethods, m) {
			return true, nil
		}
		switch locked, err := lockedIn(ctx, tx, name, m, true); {
		case err != nil:
			return false, err
		case !locked:
			return true, nil
		}
	}
	return false, nil
}

// codePage is the page an issue prints its code for: Rules.HTTPSOrigin,
// parsed once at the issue (Validate admits only an origin that parses),
// or the zero Origin while it is unset, for the relying party's own pages.
func (r *opRules) codePage() access.Origin {
	page, _ := access.ParseOrigin(r.HTTPSOrigin)
	return page
}

// offeredAt is whether a passkey ceremony can start at page, a code's page
// (codePage); the zero page is any of the relying party's own pages.
func (r *opRules) offeredAt(page access.Origin) bool {
	if page.IsZero() {
		return r.passkeysOn
	}
	return r.passkeyOffered(page)
}

// answerOnceActiveIn is c's answer for u as the issue and the admin list
// judge it: answerableIn on u as activated (activated says why), and for an
// inactive owner the enable's own test with c as its code
// (guardOwnerEnable's ownerPathIn), since the code redeems only once that
// enable passes. miss is why c does not redeem once u is active, "" when
// it does.
func (s *Service) answerOnceActiveIn(ctx context.Context, tx Tx, r opRules, c *adminCode, u *access.User, offered bool) (miss string, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	a := activated(u)
	if _, miss, err = s.answerableIn(ctx, tx, r, c, a, offered, credential{}); err != nil || miss != "" || (u.Enabled && !u.WaitingApproval) || !isOwner(a) {
		return miss, err
	}
	path, err := s.ownerPathIn(ctx, tx, r, a, c)
	if err != nil || path {
		return "", err
	}
	return missOwnerPath, nil
}
