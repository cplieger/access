package account

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// Hooks are the test hooks of testHooks; each nil one is skipped.
type Hooks struct {
	WrapHasher          func(Hashing) Hashing
	BetweenSessionCalls func(ctx context.Context)
	FailureSweep        func(ctx context.Context)
	Admitted            func(ctx context.Context)
	BeforeVerify        func(ctx context.Context)
	AfterVerify         func(ctx context.Context)
	NameLockWait        func(ctx context.Context, key string)
	CodeCounted         func(ctx context.Context)
	StepLockWait        func(ctx context.Context)
}

// AsksAbout reports whether a question about userID runs.
func AsksAbout(s *Service, userID int64) bool {
	s.asks.mu.Lock()
	defer s.asks.mu.Unlock()
	return s.asks.running[userID] != nil
}

// WaitForLinks waits until every name asked for so far is looked up and its letter sent.
func WaitForLinks(s *Service) {
	for range cap(s.asked) {
		s.asked <- struct{}{}
	}
	for range cap(s.asked) {
		<-s.asked
	}
}

// FillAsked leaves no room for another name to be looked up, until free.
func FillAsked(s *Service) (free func()) {
	for range cap(s.asked) {
		s.asked <- struct{}{}
	}
	return func() {
		for range cap(s.asked) {
			<-s.asked
		}
	}
}

// GuestNames is how many names new browsers are signing in with.
func GuestNames(s *Service) int {
	s.guests.mu.Lock()
	defer s.guests.mu.Unlock()
	return len(s.guests.at)
}

// Hashing is the hasher boundary WrapHasher wraps.
type Hashing = hashing

// HashPermit is the permit a Hashing's Reserve returns.
type HashPermit = hashPermit

// NewWithHooks is New with h set before the first sweep.
func NewWithHooks(ctx context.Context, cfg Config, h Hooks) (*Service, error) {
	return newService(ctx, cfg, testHooks{
		wrapHasher: h.WrapHasher, betweenSessionCalls: h.BetweenSessionCalls, failureSweep: h.FailureSweep,
		admitted: h.Admitted, beforeVerify: h.BeforeVerify, afterVerify: h.AfterVerify,
		nameLockWait: h.NameLockWait, codeCounted: h.CodeCounted, stepLockWait: h.StepLockWait,
	})
}

// HoldTicket takes ticket's step lock, as a running step of that pending
// sign-in holds it, and answers its release.
func HoldTicket(ctx context.Context, s *Service, ticket masked.Secret) (release func(), err error) {
	return s.steps.Lock(ctx, ticket.Reveal())
}

// SweepFailures runs the failure-record leg once, as the sweep does.
func SweepFailures(ctx context.Context, s *Service) error { return s.sweepFailures(ctx) }

// SweepRegistrations runs the waiting-registration leg once at
// Config.Now, as the sweep does, and returns how many it deleted.
func SweepRegistrations(ctx context.Context, s *Service) int {
	return s.sweepRegistrations(ctx, s.now())
}

// SweepBrowsers runs the known-browser leg once at Config.Now, as the sweep
// does, and returns how many it deleted.
func SweepBrowsers(ctx context.Context, s *Service) int { return s.sweepBrowsers(ctx, s.now()) }

// SweepLog runs the log leg once at Config.Now, as the sweep does.
func SweepLog(ctx context.Context, s *Service) { s.sweepLog(ctx, s.now()) }

// CompleteOIDC runs the callback's completion of flow for claims under the
// current Rules, as OIDCFinish does once the provider verified them, on a
// callback request that carries no cookie and verified as p; a
// session-bound flow is sealed to p's session, as its begin seals it.
func CompleteOIDC(ctx context.Context, s *Service, c Client, p access.Principal, flow wiring.OIDCFlow, claims wiring.OIDCClaims) (OIDCOutcome, error) {
	r, err := s.begin()
	if err != nil {
		return OIDCOutcome{}, err
	}
	if flow.Intent == wiring.OIDCLink || flow.Intent == wiring.OIDCStepUp {
		flow.SessionDigest = sessionDigest(p.SessionTokenHash())
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://app.example/auth/oidc/callback", http.NoBody)
	done, err := s.oidcComplete(ctx, r, c, p, httptest.NewRecorder(), req, flow, claims)
	return done.out, err
}

// PendingState is what a not-linked callback seals into the pending
// cookie.
type PendingState struct {
	// AuthTime is the sealed auth_time; Fresh, when set, makes it s's now
	// and sets Forced, as a confirm's callback seals them.
	AuthTime          time.Time
	Claims            map[string][]string
	UsernameHint      string
	SuggestedUsername string
	Identity          access.OIDCIdentity
	// Session is the token hash of the session cookie the callback's
	// request presented, zero for none.
	Session access.Hash
	Offer   bool
	Forced  bool
	Fresh   bool
}

// PendingCookie is the pending cookie s sets for st on a secure request, as
// a not-linked callback sets it, for a test with no flow to run.
func PendingCookie(t testing.TB, s *Service, st PendingState) *http.Cookie {
	t.Helper()
	p := pendingLink{
		Claims: st.Claims, Offer: st.Offer, Issuer: st.Identity.Issuer, Subject: st.Identity.Subject,
		UsernameHint: st.UsernameHint, Suggested: st.SuggestedUsername, Forced: st.Forced,
	}
	if st.Fresh {
		st.AuthTime, p.Forced = s.now(), true
	}
	if !st.AuthTime.IsZero() {
		at := st.AuthTime.Unix()
		p.AuthTime = &at
	}
	r, err := s.readRules()
	if err != nil {
		t.Fatalf("readRules: %v", err)
	}
	set, _ := wiring.ResolveOIDC(r.OIDC)
	rec := httptest.NewRecorder()
	if err := s.issuePending(t.Context(), rec, set.Binding, st.Session, &p, &Rules{}); err != nil {
		t.Fatalf("issuePending: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("setPending set %d cookies, want 1", len(cookies))
	}
	return cookies[0]
}

// PendingCookieWithout is PendingCookie for st with the sealed member
// named member removed, as an earlier release's cookie lacks it.
func PendingCookieWithout(t testing.TB, s *Service, st PendingState, member string) *http.Cookie {
	t.Helper()
	cookie := PendingCookie(t, s, st)
	members := PendingMembers(t, s, cookie)
	delete(members, member)
	payload, err := json.Marshal(members)
	if err != nil {
		t.Fatalf("marshal the pending members: %v", err)
	}
	if cookie.Value, err = s.pendingSealer.Seal(pendingLinkPurpose, payload, pendingLinkLifetime); err != nil {
		t.Fatalf("seal the pending members: %v", err)
	}
	return cookie
}

// PendingMembers is the JSON object cookie, a pending cookie of s, seals,
// each member as sealed.
func PendingMembers(t testing.TB, s *Service, cookie *http.Cookie) map[string]json.RawMessage {
	t.Helper()
	payload, _, err := s.pendingSealer.Open(pendingLinkPurpose, cookie.Value)
	if err != nil {
		t.Fatalf("open the pending cookie: %v", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(payload, &members); err != nil {
		t.Fatalf("the pending cookie's payload %s: %v", payload, err)
	}
	return members
}

// AttemptOf is the attempt cookie, a pending cookie of s, names; "" when
// it is nil or does not open.
func AttemptOf(s *Service, cookie *http.Cookie) PendingAttempt {
	r := httptest.NewRequest(http.MethodGet, "https://app.example/", http.NoBody)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return AttemptIn(s, r)
}

// AttemptIn is the attempt r's pending cookie of s names; "" when it
// carries none that opens.
func AttemptIn(s *Service, r *http.Request) PendingAttempt {
	p, _ := s.openPending(r)
	return p.Attempt
}

// AllowanceUsed is how many untrusted slots the current interval has taken.
func AllowanceUsed(s *Service) int {
	return int(s.allowance.state.Load() & (1<<allowanceUsedBits - 1))
}

// LeaveAllowance leaves n untrusted slots in the current interval without
// waking the prune: with n 0 the allowance stays spent until a sweep, and
// otherwise the attempt taking the last slot wakes it.
func LeaveAllowance(s *Service, n int) {
	st := s.allowance.state.Load()
	s.allowance.state.Store(st&^(1<<allowanceUsedBits-1) | uint64(MaxUntrustedCounts-n))
}

// StrangersKey is the key under which s hashes a name nobody has.
func StrangersKey(s *Service) string { return s.strangers.Reveal() }

// FailureName is the failure-record name s gives what a person types as
// canonical: its user's, or the name's when no user holds it.
func FailureName(s *Service, canonical string) string {
	u, found, err := lookup(context.Background(), s, func(tx Tx) (*access.User, bool, error) {
		return userByName(context.Background(), tx, canonical)
	})
	if err != nil {
		panic(err)
	}
	return s.failureName(idOf(u, found), canonical)
}

// CurrentKeyActor runs the key-authority check inside tx, for a run of its
// own.
func CurrentKeyActor(ctx context.Context, s *Service, tx Tx, op Operation, ref access.KeyRef, right string) (Actor, *access.Key, error) {
	j := &journal{s: s}
	j.reset(netip.Addr{})
	return s.currentKeyActor(ctx, tx, j, op, ref, right)
}

// RequireHeld runs the credential precondition for method (and the passkey
// passkeyID names) on userID as the store holds it.
func RequireHeld(ctx context.Context, s *Service, userID int64, method access.Method, passkeyID int64) error {
	return s.view(ctx, func(tx Tx) error {
		u, found, err := tx.UserByID(ctx, userID)
		switch {
		case err != nil:
			return err
		case !found:
			return ErrNotFound
		}
		return requireHeld(ctx, tx, u, credential{method: method, passkeyID: passkeyID})
	})
}

// RequireSession is the session-actor precondition.
func RequireSession(p access.Principal) error {
	_, err := requireSession(p)
	return err
}

// EventActorOf is a's identity as events carry it.
func EventActorOf(a Actor) EventActor { return eventActor(a) }

// Deliver hands ev to s's OnEvent the way every committed change does.
func Deliver(s *Service, ev Event) { s.deliver(ev) }

// HoldScopeOf is which holds an event of kind k ends, "kept", "sessions",
// "key", "user_but_keys" or "user", and whether k's row names that right itself.
func HoldScopeOf(k EventKind) (right string, classified bool) {
	for i := range eventKinds {
		if eventKinds[i].kind == k {
			classified = eventKinds[i].ends != holdsUnclassified
		}
	}
	names := map[holdEnd]string{holdsUnclassified: "unclassified", holdsKept: "kept", holdsOfSessions: "sessions", holdsOfKey: "key", holdsButKeys: "user_but_keys", holdsOfUser: "user"}
	return names[holdScopeOf(k)], classified
}

// Begin is the first call of every operation.
func Begin(s *Service) (Rules, error) {
	r, err := s.begin()
	return r.Rules, err
}

// PendingCache is the pending-ceremony cache, for its own tests.
type PendingCache struct{ c *pendingCache }

// PendingPurpose names a begin call.
type PendingPurpose = pendingPurpose

const (
	PurposeAddPasskey        = purposeAddPasskey
	PurposeStepUp            = purposeStepUp
	PurposeSignIn            = purposeSignIn
	PurposeSecondFactor      = purposeSecondFactor
	PurposeEnrolTOTP         = purposeEnrolTOTP
	PurposeEnrolPasskey      = purposeEnrolPasskey
	PurposeDraft             = purposeDraft
	PurposeSetPasskey        = purposeSetPasskey
	PurposeRegistration      = purposeRegistration
	PurposeRegistrationDraft = purposeRegistrationDraft
)

// DropUser drops userID's pending sign-in.
func (p PendingCache) DropUser(userID int64) { p.c.dropUser(userID) }

// Drop drops id's entry.
func (p PendingCache) Drop(id string) { p.c.drop(id) }

func NewPendingCache(maxEntries int) PendingCache { return PendingCache{newPendingCache(maxEntries)} }

// Put stores an entry of purpose for user and returns its ID, or the
// cache's refusal.
func (p PendingCache) Put(purpose PendingPurpose, user access.User, now time.Time) (string, error) {
	return p.c.put(purpose, pending{user: user}, now)
}

// PutToken stores a draft of purpose that spends token.
func (p PendingCache) PutToken(purpose PendingPurpose, token access.Hash, now time.Time) (string, error) {
	v := pending{}
	v.ticket.draft = &draftOf{token: token, via: ViaInvite}
	return p.c.put(purpose, v, now)
}

// PutOnTicket stores a ceremony of purpose for user on ticketID's pending
// sign-in.
func (p PendingCache) PutOnTicket(ticketID string, purpose PendingPurpose, user access.User, now time.Time) (string, bool) {
	return p.c.putOnTicket(ticketID, purpose, pending{user: user, ticketID: masked.NewSecret(ticketID)}, now)
}

// Slot is a place held in an owned list.
type Slot struct{ s *pendingSlot }

// Reserve holds a place for userID's entry of purpose.
func (p PendingCache) Reserve(purpose PendingPurpose, userID int64, now time.Time) (Slot, error) {
	s, err := p.c.reserve(purpose, userID, now)
	return Slot{s}, err
}

// Fill stores user's entry in s's place and returns its ID.
func (s Slot) Fill(user access.User, now time.Time) string { return s.s.fill(pending{user: user}, now) }

// Release gives s's place back unused.
func (s Slot) Release() { s.s.release() }

// Replace stores user's pending sign-in in id's place.
func (p PendingCache) Replace(id string, user access.User, now time.Time) (string, bool) {
	return p.c.replace(id, pending{user: user}, now)
}

// SetMax sets the cap of purpose's list to n.
func (p PendingCache) SetMax(purpose PendingPurpose, n int) {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	p.c.lists[purpose.list()].max = n
}

// Take returns the user stored under id.
func (p PendingCache) Take(id string, purpose PendingPurpose, now time.Time) (access.User, bool) {
	v, ok := p.c.take(id, purpose, now)
	return v.user, ok
}

// Peek reports whether id's entry of purpose is live, leaving it.
func (p PendingCache) Peek(id string, purpose PendingPurpose, now time.Time) bool {
	_, ok := p.c.peek(id, purpose, now)
	return ok
}

func (p PendingCache) Prune(now time.Time) { p.c.prune(now) }

func (p PendingCache) Len() int {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	return len(p.c.byID)
}

// PendingOf is s's own cache.
func PendingOf(s *Service) PendingCache { return PendingCache{s.pending} }

// MintSession creates the session a sign-in would for c and userID,
// through createSession with no admission.
func MintSession(ctx context.Context, s *Service, c Client, userID int64) (access.Session, error) {
	r, err := s.begin()
	if err != nil {
		return access.Session{}, err
	}
	in, err := s.createSession(ctx, r, c, &sessionOp{method: access.MethodPassword, in: func(tx Tx) (*access.User, error) {
		u, found, err := tx.UserByID(ctx, userID)
		if err == nil && !found {
			err = ErrNotFound
		}
		return u, err
	}})
	return in.Session, err
}

// Ticket is a live pending sign-in's entry, as the cache holds it.
type Ticket struct {
	Next      Next
	Methods   []access.Method
	Digest    access.HashKey
	UserID    int64
	Recovered bool
	// Draft is the creation a draft's finish runs, with Username its
	// account's name; "" for an existing user's ticket.
	Draft    CreateVia
	Username string
	// Temporary is a ticket a temporary password minted.
	Temporary bool
	// Bound is a ticket carrying its first step's browser, Known whether the
	// account knew it.
	Bound, Known bool
}

// TicketOf returns the live entry ticket names in s's cache, removing
// nothing.
func TicketOf(s *Service, ticket masked.Secret) (Ticket, bool) {
	s.pending.mu.Lock()
	defer s.pending.mu.Unlock()
	e, ok := s.pending.byID[ticket.Reveal()]
	if !ok || !s.now().Before(e.expires) {
		return Ticket{}, false
	}
	v := e.value
	out := Ticket{
		Next: v.ticket.next, Methods: v.ticket.methods, Digest: v.ticket.digest, UserID: v.user.ID,
		Recovered: v.ticket.recovered != access.HashKey{}, Username: v.user.Username, Temporary: !v.ticket.temporary.IsZero(),
		Bound: v.ticket.binding != ratelimit.Binding{}, Known: v.ticket.binding.Known(),
	}
	if d := v.ticket.draft; d != nil {
		out.Draft = d.via
	}
	return out, true
}

// CountedMethods is the methods with failure records.
func CountedMethods() []access.Method { return countedMethods }

// NewTemporaryPassword draws a temporary password: its shown and canonical forms.
func NewTemporaryPassword() (masked.Secret, string) { return newTemporaryPassword() }

// TemporaryPasswordFrom is the canonical temporary password of eight random bytes.
func TemporaryPasswordFrom(random [temporaryPasswordRandomBytes]byte) string {
	return temporaryPasswordFrom(random)
}

// TemporaryPasswordForm is a presented value's canonical form, and whether it is one.
func TemporaryPasswordForm(presented string) (string, bool) { return temporaryPasswordForm(presented) }

// LockName takes the account lock sign-in takes for username: its user's,
// or its canonical form's when no user holds it.
func LockName(ctx context.Context, s *Service, username string) (unlock func(), err error) {
	canonical, err := canonicalUsername(username)
	if err != nil {
		return nil, err
	}
	return s.names.Lock(ctx, FailureName(s, canonical))
}

// CapsOnto is the fixed end of sess once it goes on under a method whose
// sessions end absolute after their proof, at.
func CapsOnto(sess *access.Session, absolute time.Duration, at time.Time) time.Duration {
	return caps{absolute: absolute}.onto(sess, at).AbsoluteCap
}

// EndOldCookie is endOldCookie, which the Authenticator calls.
func EndOldCookie(ctx context.Context, s *Service, cookie string) (bool, error) {
	return s.endOldCookie(ctx, cookie)
}

// The parts of a known browser's cookie.
var (
	NewBrowserToken = newBrowserToken
	BrowserHash     = browserHash
	NewID           = newID
)

// WriteEventLine writes the line of an event of kind k, and reports whether it has one.
func WriteEventLine(k EventKind, l *slog.Logger) bool {
	line := lineOf(k)
	if line != nil {
		line(l, nil)
	}
	return line != nil
}
