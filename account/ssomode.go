package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// SSOMode is how single sign-on sits beside local sign-in for a non-owner.
// The store holds it ([SSOModeStore]); owners are exempt under every mode.
// A user whose password and passkeys the stored mode forbids is a dormant
// user in this package's docs. A store persists the number, so a value
// never changes meaning.
type SSOMode int

const (
	// SSOAlongside lets every user sign in by SSO or locally.
	SSOAlongside SSOMode = 0
	// SSOForLinked keeps a linked non-owner's local methods dormant.
	SSOForLinked SSOMode = 1
	// SSOOnly keeps every non-owner's local methods dormant.
	SSOOnly SSOMode = 2
)

// SSOModeName is an SSOMode's wire name.
type SSOModeName string

// The wire names, in SSOMode order.
const (
	SSONameAlongside SSOModeName = "alongside"
	SSONameForLinked SSOModeName = "for_linked"
	SSONameOnly      SSOModeName = "only"
)

// Bytes bounds a name in a query and in a document.
func (SSOModeName) Bytes() (lo, hi int) { return 0, 32 }

var ssoModeNames = [...]SSOModeName{SSOAlongside: SSONameAlongside, SSOForLinked: SSONameForLinked, SSOOnly: SSONameOnly}

// Name is the mode's wire name; empty for a value outside the modes.
func (m SSOMode) Name() SSOModeName {
	if m.valid() {
		return ssoModeNames[m]
	}
	return ""
}

// String is the mode's wire name, and "SSOMode(n)" for a value outside the
// modes.
func (m SSOMode) String() string {
	if m.valid() {
		return string(ssoModeNames[m])
	}
	return fmt.Sprintf("SSOMode(%d)", int(m))
}

// ParseSSOMode is the mode a wire name names; false for any other name.
func ParseSSOMode(name SSOModeName) (SSOMode, bool) {
	for m, n := range ssoModeNames {
		if n == name {
			return SSOMode(m), true
		}
	}
	return 0, false
}

func (m SSOMode) valid() bool { return m >= SSOAlongside && m <= SSOOnly }

// dormant reports whether m keeps a user's local methods dormant: never an
// owner's, every other user's under SSOOnly, and a linked one's under
// SSOForLinked.
func (m SSOMode) dormant(owner, linked bool) bool {
	switch {
	case owner:
		return false
	case m == SSOOnly:
		return true
	default:
		return m == SSOForLinked && linked
	}
}

// dormantFor is dormant for u as stored.
func (m SSOMode) dormantFor(u *access.User) bool { return m.dormant(isOwner(u), !u.OIDC.IsZero()) }

// storedMode is the mode tx reads; a store that never set one reads
// SSOAlongside.
func storedMode(ctx context.Context, tx Tx) (SSOMode, error) {
	mode, _, err := tx.SSOMode(ctx)
	return mode, err
}

// requireLocal is the mode check, inside tx, of every operation that signs
// u in, steps it up or adds to it by a local method: refusal when the
// stored mode keeps u's local methods dormant. Each such Update calls it,
// so a sign-in racing ApplySSO commits before the change, and is swept, or
// after it, and is refused.
func requireLocal(ctx context.Context, tx Tx, u *access.User, refusal error) error {
	mode, err := storedMode(ctx, tx)
	switch {
	case err != nil:
		return err
	case mode.dormantFor(u):
		return refuse(refusal)
	}
	return nil
}

// requirePassword is requireLocal for a sign-in by password, which refuses one
// that rests under r too: each is ErrInvalidCredentials.
func requirePassword(ctx context.Context, tx Tx, r *Rules, u *access.User) error {
	if r.passwordRests(u) {
		return refuse(ErrInvalidCredentials)
	}
	return requireLocal(ctx, tx, u, ErrInvalidCredentials)
}

// localAllowed is requireLocal read from the store before an operation
// spends a limiter slot or a ceremony on a refusal its Update would give.
func (s *Service) localAllowed(ctx context.Context, u *access.User) error {
	return s.view(ctx, func(tx Tx) error { return requireLocal(ctx, tx, u, ErrSSOOnly) })
}

// SSO returns the stored mode and whether any ApplySSO has set
// it; a store never set answers SSOAlongside and false.
func (s *Service) SSO(ctx context.Context) (mode SSOMode, set bool, err error) {
	if s.closed.Load() {
		return 0, false, ErrServiceClosed
	}
	return lookup(ctx, s, func(tx Tx) (SSOMode, bool, error) { return tx.SSOMode(ctx) })
}

// Readiness is what a change of the stored mode to a new one would do, read
// by SSOReadiness from the stored state.
type Readiness struct {
	// Refusal is the state refusal the change would answer, nil when it
	// would be made: an error matching ErrOIDCUnavailable for a provider
	// that is off now, or a *PolicyError with ReasonSingleOwner,
	// ReasonRegistrationEnabled or ReasonOwnerNeedsBreakGlass.
	Refusal error
	// LockedOut counts the enabled non-owners the mode would leave with no
	// sign-in: under SSOOnly, those not linked.
	LockedOut int
	// MethodsMadeDormant and MethodsRestored count the enabled accounts
	// holding a password or passkey that the change makes dormant or brings
	// back; each is zero in the direction that does not apply.
	MethodsMadeDormant, MethodsRestored int
	// TemporaryPasswordsWithdrawn counts the dormant temporary passwords of
	// the accounts the change brings back, which it deletes.
	TemporaryPasswordsWithdrawn int
}

// SSOReadiness reports what changing the stored mode to mode would do now,
// for an admin's preview, writing nothing. a is an out-of-band actor, a
// session, or a built-in key with access.RightUsers, its authority
// re-read inside the read; a principal then meets Policy OpListUsers, and
// the request must be secure. Readiness.Refusal is the one ApplySSO would
// give the reader: an owner session's own change, any other reader's
// out-of-band one. Its errors: the admission's, ErrOIDCUnavailable while
// Rules.OIDC is unset, ErrUnknownSSOMode, and a store error.
func (s *Service) SSOReadiness(ctx context.Context, a Actor, mode SSOMode) (Readiness, error) {
	r, err := s.admitReadiness(a, mode)
	if err != nil {
		return Readiness{}, err
	}
	var rd Readiness
	err = s.view(ctx, func(tx Tx) error {
		reader, readErr := s.readerIn(ctx, tx, a)
		if readErr != nil {
			return readErr
		}
		users, readErr := tx.ListUsers(ctx)
		if readErr != nil {
			return readErr
		}
		cur, readErr := storedMode(ctx, tx)
		if readErr != nil {
			return readErr
		}
		rd, readErr = s.readinessIn(ctx, tx, r, users, previewOwner(reader, users), ssoChange{from: cur, to: mode})
		return readErr
	})
	if err != nil {
		return Readiness{}, err
	}
	return rd, nil
}

// admitReadiness is SSOReadiness's checks before any store read: the
// Service and its Rules, a secure request, single sign-on wired, a known
// mode, and the reader as RequireKeyRight admits it under access.RightUsers.
func (s *Service) admitReadiness(a Actor, mode SSOMode) (opRules, error) {
	r, err := s.beginOver(a.secure())
	switch {
	case err != nil:
		return opRules{}, err
	case !wiring.OIDCWired(r.OIDC):
		return opRules{}, ErrOIDCUnavailable
	case !mode.valid():
		return opRules{}, ErrUnknownSSOMode
	case a.isOutOfBand():
		return r, nil
	}
	p, ok := a.Principal()
	if !ok {
		return opRules{}, ErrSessionRequired
	}
	if err := admitKey(p, access.RightUsers, func() error {
		_, sessErr := requireSession(p)
		return sessErr
	}); err != nil {
		return opRules{}, err
	}
	if p.User == nil {
		return opRules{}, ErrSessionRequired
	}
	return r, nil
}

// readerIn is a's authority for an admin read inside tx: a key's re-read
// under access.RightUsers, then Policy OpListUsers for any principal. An
// out-of-band actor asks no Policy.
func (s *Service) readerIn(ctx context.Context, tx Tx, a Actor) (Actor, error) {
	p, ok := a.Principal()
	if !ok {
		return a, nil
	}
	reader := a
	if p.IsAPIKey() {
		var err error
		if reader, _, err = s.keyAuthority(ctx, tx, OpListUsers, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightUsers); err != nil {
			return Actor{}, err
		}
	}
	if err := s.authorize(ctx, Decision{Op: OpListUsers, Actor: reader}); err != nil {
		return Actor{}, refuse(err)
	}
	return reader, nil
}

// previewOwner is the owner whose own ApplySSO a's preview shows: the user, as users
// holds it, of an owner's session or of a key with access.RightSignIn. Every other reader
// gets nil, the out-of-band change's rule.
func previewOwner(a Actor, users []access.User) *access.User {
	if p, ok := a.Principal(); !ok || !p.IsSession() && !a.may(access.RightSignIn) {
		return nil
	}
	if u, ok := storedActor(a, users).user(); ok && isOwner(u) {
		return u
	}
	return nil
}

// ApplySSO stores mode for a, an out-of-band actor, an owner's secure session within a
// recent full sign-in (RequireRecentFullAuth) or an API key with access.RightSignIn, in one
// Update after reading Rules.OIDC.
// It refuses, writing nothing, a session that has ended (ErrSessionGone), a
// principal that is no owner (ReasonNotOwner) and the state refusal
// SSOReadiness reports to a; else it ends each non-owner session the mode
// forbids, withdraws each dormant temporary password it brings back,
// journals EventSSOModeChanged and, once committed, drops the dormant
// users' pending sign-ins. The mode already set writes nothing.
func (s *Service) ApplySSO(ctx context.Context, a Actor, mode SSOMode) error {
	if err := s.beginSSO(a, mode); err != nil {
		return err
	}
	var dormant []int64
	err := s.change(ctx, by(a), func(tx Tx, j *journal) (txErr error) {
		dormant, txErr = s.applySSOIn(ctx, tx, j, a, mode)
		return txErr
	})
	if err != nil {
		return err
	}
	for _, id := range dormant {
		s.pending.dropUser(id)
	}
	return nil
}

// applySSOIn is ApplySSO's write. It returns whom the new mode keeps dormant.
func (s *Service) applySSOIn(ctx context.Context, tx Tx, j *journal, a Actor, mode SSOMode) ([]int64, error) {
	actor, err := s.ssoActorIn(ctx, tx, j, a)
	if err != nil {
		return nil, err
	}
	cur, set, err := tx.SSOMode(ctx)
	if err != nil {
		return nil, err
	}
	// Read again here: a save that takes the provider away while this write
	// waits read the mode from before it.
	now, err := s.loadRulesIn(ctx, tx)
	if err != nil {
		return nil, refuse(err)
	}
	ch := ssoChange{from: cur, to: mode}
	rd, err := s.changeReadinessIn(ctx, tx, now, actor, ch)
	switch {
	case err != nil:
		return nil, err
	case rd.Refusal != nil:
		return nil, refuse(rd.Refusal)
	case set && cur == mode:
		return nil, nil
	}
	if setErr := tx.SetSSOMode(ctx, mode); setErr != nil {
		return nil, setErr
	}
	dormant, err := s.applyModeIn(ctx, tx, j, a, ch)
	if err == nil {
		j.add(Event{Kind: EventSSOModeChanged, At: s.now(), SSOMode: mode, PreviousSSOMode: cur, Actor: eventActor(a)})
	}
	return dormant, err
}

// ssoActorIn is a as tx has it when it is a key, which must present its current secret:
// a mode brings ways in back.
func (s *Service) ssoActorIn(ctx context.Context, tx Tx, j *journal, a Actor) (Actor, error) {
	p, _ := a.Principal()
	if !a.isKey() || p.User == nil {
		return a, nil
	}
	actor, key, err := s.currentKeyActor(ctx, tx, j, OpApplySSO, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, access.RightSignIn)
	if err != nil {
		return Actor{}, err
	}
	return actor, requireCurrentSecret(OpApplySSO, key, p)
}

// beginSSO is the checks of every mode operation before any store read:
// the Service and its Rules, single sign-on wired, a known mode, and the
// actor.
func (s *Service) beginSSO(a Actor, mode SSOMode) error {
	r, err := s.begin()
	switch {
	case err != nil:
		return err
	case !wiring.OIDCWired(r.OIDC):
		return ErrOIDCUnavailable
	case !mode.valid():
		return ErrUnknownSSOMode
	case a.isOutOfBand():
		return nil
	}
	p, _ := a.Principal()
	if !p.Secure {
		return access.ErrHTTPSRequired
	}
	return admitKey(p, access.RightSignIn, func() error {
		if _, err := requireSession(p); err != nil {
			return err
		}
		return s.recentFullAuth(r, p)
	})
}

// ssoChange is a change of the stored mode.
type ssoChange struct{ from, to SSOMode }

// applyModeIn is the change's effect on every user tx reads: the sessions
// of each user the new mode makes dormant that it forbids, and the dormant
// temporary password of each user it brings back. It returns the IDs of
// the users the new mode keeps dormant.
func (s *Service) applyModeIn(ctx context.Context, tx Tx, j *journal, a Actor, ch ssoChange) ([]int64, error) {
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	var dormant []int64
	for i := range users {
		u := &users[i]
		switch was, is := ch.from.dormantFor(u), ch.to.dormantFor(u); {
		case is:
			if err := s.closeMethodsIn(ctx, tx, j, u, !was, eventActor(a)); err != nil {
				return nil, err
			}
			dormant = append(dormant, u.ID)
		case was:
			if err := s.withdrawDormant(ctx, tx, j, u.ID, eventActor(a)); err != nil {
				return nil, err
			}
		}
	}
	return dormant, nil
}

// closeMethodsIn ends the sessions of a u the new mode keeps dormant and, when
// that is new, what u gave, without a session too: whoever knew u's methods may
// have signed out.
func (s *Service) closeMethodsIn(ctx context.Context, tx Tx, j *journal, u *access.User, isNew bool, actor EventActor) error {
	ended, err := endForbiddenSessions(ctx, tx, u)
	if err != nil {
		return err
	}
	s.addRevoked(j, u.ID, ended, actor)
	if !isNew {
		return nil
	}
	return endGrantsIn(ctx, tx, u)
}

// endForbiddenSessions ends, inside tx, each session of u whose AuthMethod
// is a local method, for a u whose local methods the stored mode now keeps
// dormant, and returns their IDs for the caller's entry. AuthMethod is the
// session's latest proof, which a step-up replaces. Each caller drops the
// user's pending sign-ins once its Update commits, the cache being outside
// the store; each completion's own requireLocal stays the guard.
func endForbiddenSessions(ctx context.Context, tx Tx, u *access.User) ([]string, error) {
	sessions, err := tx.SessionsByUserID(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	var ended []string
	for i := range sessions {
		if sessions[i].AuthMethod == access.MethodOIDC {
			continue
		}
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: sessions[i].ID, UserID: u.ID}); err != nil {
			return nil, err
		}
		ended = append(ended, sessions[i].ID)
	}
	return ended, nil
}

// withdrawDormant deletes, inside tx, userID's temporary password when it
// is Dormant, for a change that makes the user's methods usable, and
// journals EventTemporaryPasswordWithdrawn.
func (s *Service) withdrawDormant(ctx context.Context, tx Tx, j *journal, userID int64, actor EventActor) error {
	rec, found, err := tx.TemporaryPasswordByUserID(ctx, userID)
	if err != nil || !found || !rec.Dormant {
		return err
	}
	if err := tx.DeleteTemporaryPassword(ctx, userID); err != nil {
		return err
	}
	j.add(Event{Kind: EventTemporaryPasswordWithdrawn, At: s.now(), UserID: userID, Actor: actor})
	return nil
}

// changeReadinessIn is ApplySSO's read of ch by a on the rows tx reads under
// r: a principal actor's session must be
// live and recent (recentActorIn) and its user an owner as stored (else a
// *PolicyError with ReasonNotOwner, which is no state refusal), and the
// state refusal is that owner's.
func (s *Service) changeReadinessIn(ctx context.Context, tx Tx, r opRules, a Actor, ch ssoChange) (Readiness, error) {
	if !a.isKey() { // ApplySSO has read a key already
		var err error
		if a, err = s.recentActorIn(ctx, tx, r, a, s.recentFullAuth); err != nil {
			return Readiness{}, err
		}
	}
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return Readiness{}, err
	}
	actor, isPrincipal := a.user()
	if isPrincipal && !isOwner(actor) {
		return Readiness{}, refuse(&PolicyError{Op: OpApplySSO, Reason: ReasonNotOwner})
	}
	return s.readinessIn(ctx, tx, r, users, actor, ch)
}

// readinessIn is ch's state refusal and counts over users, the rows tx
// reads; owner is the acting owner, nil for the out-of-band rule.
func (s *Service) readinessIn(ctx context.Context, tx Tx, r opRules, users []access.User, owner *access.User, ch ssoChange) (Readiness, error) {
	var rd Readiness
	var err error
	if rd.Refusal, err = s.stateRefusal(ctx, tx, r, owner, users, ch.to); err != nil {
		return Readiness{}, err
	}
	for i := range users {
		if err := countChange(ctx, tx, r.Rules, &rd, &users[i], ch); err != nil {
			return Readiness{}, err
		}
	}
	return rd, nil
}

// stateRefusal is the change's refusal for a state its owner fixes
// elsewhere, or nil. actor is the acting owner, nil for out of band, when
// the one owner whose break-glass path SSOOnly needs may be any owner.
// SSOAlongside is never refused: it is the way out while the provider is down.
func (s *Service) stateRefusal(ctx context.Context, tx Tx, r opRules, actor *access.User, users []access.User, to SSOMode) (refused, err error) {
	switch {
	case to == SSOAlongside:
		return nil, nil
	case r.oidcOff != nil:
		return r.oidcOff, nil
	case s.singleUser:
		return &PolicyError{Op: OpApplySSO, Reason: ReasonSingleOwner}, nil
	case to != SSOOnly:
		return nil, nil
	case r.Registration != RegistrationOff:
		return &PolicyError{Op: OpApplySSO, Reason: ReasonRegistrationEnabled}, nil
	}
	for i := range users {
		u := &users[i]
		if !isOwner(u) || (actor != nil && u.ID != actor.ID) {
			continue
		}
		path, err := s.breakGlassIn(ctx, tx, r, u)
		if err != nil || path {
			return nil, err
		}
	}
	return &PolicyError{Op: OpApplySSO, Reason: ReasonOwnerNeedsBreakGlass}, nil
}

// countChange adds u to rd's counts for ch.
func countChange(ctx context.Context, tx Tx, r Rules, rd *Readiness, u *access.User, ch ssoChange) error {
	was, is := ch.from.dormantFor(u), ch.to.dormantFor(u)
	if was && !is {
		rec, found, err := tx.TemporaryPasswordByUserID(ctx, u.ID)
		if err != nil {
			return err
		}
		if found && rec.Dormant {
			rd.TemporaryPasswordsWithdrawn++
		}
	}
	if !u.Enabled || was == is {
		return nil
	}
	if is && u.OIDC.IsZero() {
		rd.LockedOut++
	}
	local, err := holdsLocal(ctx, tx, r, u)
	switch {
	case err != nil || !local:
		return err
	case is:
		rd.MethodsMadeDormant++
	default:
		rd.MethodsRestored++
	}
	return nil
}

// holdsLocal reports whether u holds a password or any passkey row the
// counts read (passkeyRows).
func holdsLocal(ctx context.Context, tx Tx, r Rules, u *access.User) (bool, error) {
	if !u.PasswordHash.IsZero() {
		return true, nil
	}
	passkeys, err := passkeyRows(ctx, tx, r, u.ID)
	return len(passkeys) > 0, err
}

// CheckRules reports whether r would pass every operation's Rules check,
// reading stored state through tx, the Update that writes r, so a racing
// write is refused in the save's own transaction. It also refuses, each a
// *RulesError on its field: a right that Config.Rights lacks; a registration
// mode under the stored SSOOnly; no OIDC under a stored mode that needs it;
// rules leaving no owner the break-glass path (noPathField), taking it from
// an enabled owner who holds it, or turning RequireSecondFactor on while one
// lacks it. The no-path refusal comes before the wiring checks, since no
// wiring gives the path such rules leave nobody.
func (s *Service) CheckRules(ctx context.Context, tx Tx, r Rules) error {
	if s.closed.Load() {
		return ErrServiceClosed
	}
	if err := r.Validate(); err != nil {
		return err
	}
	current, err := s.readRules()
	if err != nil {
		return err
	}
	cur, next := operationRules(current.withDefaults()), operationRules(r.withDefaults())
	if field := s.noPathField(cur, next); field != "" {
		return &RulesError{Field: field, Reason: noPathReason}
	}
	if wiringErr := cmp.Or(s.checkWiring(r), s.checkRuleNames(&r)); wiringErr != nil {
		return wiringErr
	}
	if err = s.breakGlassRulesIn(ctx, tx, cur, next); err != nil {
		if _, rulesErr := errors.AsType[*RulesError](err); rulesErr {
			return err
		}
		return storeErr(err)
	}
	mode, err := storedMode(ctx, tx)
	switch {
	case err != nil:
		return storeErr(err)
	case mode != SSOAlongside && !wiring.OIDCWired(r.OIDC):
		return &RulesError{Field: fieldOIDC, Reason: "the stored SSO mode needs the provider; apply alongside first"}
	case mode == SSOOnly && r.Registration != RegistrationOff:
		return &RulesError{Field: fieldRegistration, Reason: "the stored SSO mode only admits no local registration; people join through the identity provider"}
	}
	return nil
}

// checkStoredMode is New's check of the stored mode under r: one other than
// SSOAlongside is refused under a single-user Policy, which no ApplySSO
// could have written, and while r.OIDC is unset, which an app that
// dropped its provider without applying SSOAlongside first leaves. One
// error names each refusal that holds, with its repair.
func (s *Service) checkStoredMode(ctx context.Context, r Rules) error {
	mode, err := read(ctx, s, func(tx Tx) (SSOMode, error) { return storedMode(ctx, tx) })
	switch {
	case err != nil:
		return err
	case mode == SSOAlongside:
		return nil
	}
	var why []string
	if s.singleUser {
		why = append(why, "a single-user Policy admits only alongside")
	}
	if !wiring.OIDCWired(r.OIDC) {
		why = append(why, "single sign-on is not wired (Rules.OIDC is unset); wire the provider and apply alongside")
	}
	if len(why) == 0 {
		return nil
	}
	return errors.New("account: the stored SSO mode is " + mode.String() + ": " + strings.Join(why, "; ") +
		"; or set the stored mode to alongside with the app stopped")
}
