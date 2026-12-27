package account

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// SSOMode is how single sign-on sits beside local sign-in for a non-owner,
// named by its wire name. Config.InitialSSOMode declares it and the store
// holds an owner's choice ([SSOModeStore]); owners are exempt under every
// mode. A user whose password and passkeys the mode in force forbids is a
// dormant user in this package's docs. The zero value is no mode, so a mode
// left unset never reads as one; a store persists the name, so a value
// never changes meaning.
type SSOMode string

const (
	// SSOAlongside lets every user sign in by SSO or locally.
	SSOAlongside SSOMode = "alongside"
	// SSOForLinked keeps a linked non-owner's local methods dormant.
	SSOForLinked SSOMode = "for_linked"
	// SSOOnly keeps every non-owner's local methods dormant.
	SSOOnly SSOMode = "only"
)

func (m SSOMode) valid() bool { return m == SSOAlongside || m == SSOForLinked || m == SSOOnly }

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

// modeSetIn is the mode in force as st reads it, and whether a write stored
// it: the stored mode once set, else the declared initialMode.
func (s *Service) modeSetIn(ctx context.Context, st SSOModeStore) (mode SSOMode, set bool, err error) {
	if mode, err = st.SSOMode(ctx); err != nil {
		return "", false, err
	}
	if mode == "" {
		return s.initialMode, false, nil
	}
	return mode, true, nil
}

// modeIn is modeSetIn's mode.
func (s *Service) modeIn(ctx context.Context, st SSOModeStore) (SSOMode, error) {
	mode, _, err := s.modeSetIn(ctx, st)
	return mode, err
}

// requireLocal is the mode check, inside tx, of every operation that signs
// u in, steps it up or adds to it by a local method: refusal when the
// mode in force keeps u's local methods dormant. Each such Update calls it,
// so a sign-in racing ApplySSO commits before the change, and is swept, or
// after it, and is refused.
func (s *Service) requireLocal(ctx context.Context, tx Tx, u *access.User, refusal error) error {
	mode, err := s.modeIn(ctx, tx)
	switch {
	case err != nil:
		return err
	case mode.dormantFor(u):
		return refuse(refusal)
	}
	return nil
}

// localAllowed is requireLocal read from the store before an operation
// spends a limiter slot or a ceremony on a refusal its Update would give.
func (s *Service) localAllowed(ctx context.Context, u *access.User) error {
	return answer(s.requireLocal(ctx, s.store, u, ErrSSOOnly))
}

// SSO returns the mode in force and whether an ApplySSO stored it; a store
// never set answers Config.InitialSSOMode (SSOAlongside while single
// sign-on is unwired) and false.
func (s *Service) SSO(ctx context.Context) (mode SSOMode, set bool, err error) {
	if s.closed.Load() {
		return "", false, ErrServiceClosed
	}
	mode, set, err = s.modeSetIn(ctx, s.store)
	if err != nil {
		return "", false, storeErr(err)
	}
	return mode, set, nil
}

// Readiness is what a change of the mode in force to a new one would do,
// read by SSOReadiness from the stored state.
type Readiness struct {
	// Refusal is the state refusal the change would answer, nil when it
	// would be made: an error matching ErrOIDCUnavailable for a provider
	// that is off now (ErrOIDCMultiFactorUnset names the setting), or a
	// *PolicyError with ReasonSingleOwner, ReasonRegistrationEnabled or
	// ReasonOwnerNeedsBreakGlass.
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

// SSOReadiness reports what changing the mode in force to mode would do now,
// for an admin's preview, writing nothing. a is an out-of-band actor, a
// session, or a built-in key carrying Config.AdminScope, its authority
// re-read inside the read; a principal then meets Policy OpListUsers, and
// the request must be secure. Readiness.Refusal is the one ApplySSO would
// give the reader: an owner session's own change, any other reader's
// out-of-band one. Its errors: the admission's, ErrOIDCUnavailable while
// Config.OIDC is unset, ErrUnknownSSOMode, and a store error.
func (s *Service) SSOReadiness(ctx context.Context, a Actor, mode SSOMode) (Readiness, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.admitReadiness(a, mode)
	if err != nil {
		return Readiness{}, err
	}
	var rd Readiness
	err = s.update(ctx, func(tx Tx) error {
		reader, readErr := s.readerIn(ctx, tx, a)
		if readErr != nil {
			return readErr
		}
		users, readErr := tx.ListUsers(ctx)
		if readErr != nil {
			return readErr
		}
		cur, readErr := s.modeIn(ctx, tx)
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
// mode, and the reader as RequireKeyScope admits it under AdminScope.
func (s *Service) admitReadiness(a Actor, mode SSOMode) (opRules, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	switch {
	case err != nil:
		return opRules{}, err
	case !wiring.OIDCWired(s.oidc):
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
	if err := s.admitKey(p, s.adminScope, func() error { return requireSession(p) }); err != nil {
		return opRules{}, err
	}
	if p.User == nil {
		return opRules{}, ErrSessionRequired
	}
	return r, nil
}

// readerIn is a's authority for an admin read inside tx: a key's re-read
// under AdminScope, then Policy OpListUsers for any principal. An
// out-of-band actor asks no Policy.
func (s *Service) readerIn(ctx context.Context, tx Tx, a Actor) (Actor, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	p, ok := a.Principal()
	if !ok {
		return a, nil
	}
	reader := a
	if p.IsAPIKey() {
		var err error
		if reader, _, err = s.keyAuthority(ctx, tx, OpListUsers, access.KeyRef{ID: p.KeyID, UserID: p.User.ID}, s.adminScope); err != nil {
			return Actor{}, err
		}
	}
	if err := s.authorize(ctx, Decision{Op: OpListUsers, Actor: reader}); err != nil {
		return Actor{}, refuse(err)
	}
	return reader, nil
}

// previewOwner is the owner whose own ApplySSO a's preview shows: an owner
// session's user as users holds it. Every other reader gets nil, the
// out-of-band change's rule.
func previewOwner(a Actor, users []access.User) *access.User { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	if p, ok := a.Principal(); !ok || !p.IsSession() {
		return nil
	}
	if u, ok := storedActor(a, users).user(); ok && isOwner(u) {
		return u
	}
	return nil
}

// ApplySSO stores mode for a, an out-of-band actor or an owner's secure
// session within a recent full sign-in (RequireRecentFullAuth), in one Update after reading Config.OIDC.
// It refuses, writing nothing, a principal that is no owner (ReasonNotOwner)
// and the state refusal SSOReadiness reports to a; else it ends each
// non-owner session the mode forbids, withdraws each dormant temporary
// password it brings back, journals EventSSOModeChanged and, once
// committed, drops the dormant users' pending sign-ins. The mode already
// set writes nothing.
func (s *Service) ApplySSO(ctx context.Context, a Actor, mode SSOMode) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginSSO(a, mode)
	if err != nil {
		return err
	}
	var dormant []int64
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		dormant = nil
		cur, set, txErr := s.modeSetIn(ctx, tx)
		if txErr != nil {
			return txErr
		}
		ch := ssoChange{from: cur, to: mode}
		rd, txErr := s.changeReadinessIn(ctx, tx, r, a, ch)
		switch {
		case txErr != nil:
			return txErr
		case rd.Refusal != nil:
			return refuse(rd.Refusal)
		case set && cur == mode:
			return nil
		}
		if setErr := tx.SetSSOMode(ctx, mode); setErr != nil {
			return setErr
		}
		if dormant, txErr = s.applyModeIn(ctx, tx, j, a, ch); txErr != nil {
			return txErr
		}
		j.add(Event{Kind: EventSSOModeChanged, At: s.now(), SSOMode: mode, PreviousSSOMode: cur, Actor: eventActor(a)})
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range dormant {
		s.pending.dropUser(id)
	}
	return nil
}

// beginSSO is the checks of every mode operation before any store read:
// the Service and its Rules, single sign-on wired, a known mode, and the
// actor.
func (s *Service) beginSSO(a Actor, mode SSOMode) (opRules, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.begin()
	switch {
	case err != nil:
		return opRules{}, err
	case !wiring.OIDCWired(s.oidc):
		return opRules{}, ErrOIDCUnavailable
	case !mode.valid():
		return opRules{}, ErrUnknownSSOMode
	case a.isOutOfBand():
		return r, nil
	}
	p, _ := a.Principal()
	if !p.Secure {
		return opRules{}, access.ErrHTTPSRequired
	}
	if err := requireSession(p); err != nil {
		return opRules{}, err
	}
	if err := s.recentFullAuth(r, p); err != nil {
		return opRules{}, err
	}
	return r, nil
}

// ssoChange is a change of the mode in force.
type ssoChange struct{ from, to SSOMode }

// applyModeIn is the change's effect on every user tx reads: the sessions
// of each user the new mode makes dormant that it forbids, and the dormant
// temporary password of each user it brings back. It returns the IDs of
// the users the new mode keeps dormant.
func (s *Service) applyModeIn(ctx context.Context, tx Tx, j *journal, a Actor, ch ssoChange) ([]int64, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	var dormant []int64
	for i := range users {
		u := &users[i]
		switch was, is := ch.from.dormantFor(u), ch.to.dormantFor(u); {
		case is:
			ended, endErr := endForbiddenSessions(ctx, tx, u)
			if endErr != nil {
				return nil, endErr
			}
			s.addRevoked(j, u.ID, ended, eventActor(a))
			dormant = append(dormant, u.ID)
		case was:
			if err := s.withdrawDormant(ctx, tx, j, u.ID, eventActor(a)); err != nil {
				return nil, err
			}
		}
	}
	return dormant, nil
}

// endForbiddenSessions ends, inside tx, each session of u whose AuthMethod
// is a local method, for a u whose local methods the mode in force now keeps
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

// changeReadinessIn is ApplySSO's read of ch by a on the rows tx reads and
// r's provider, read before tx opened: a principal actor must be an owner
// as stored (else a *PolicyError with ReasonNotOwner, which is no state
// refusal), and the state refusal is that owner's.
func (s *Service) changeReadinessIn(ctx context.Context, tx Tx, r opRules, a Actor, ch ssoChange) (Readiness, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	users, err := tx.ListUsers(ctx)
	if err != nil {
		return Readiness{}, err
	}
	actor, isPrincipal := storedActor(a, users).user()
	if isPrincipal && !isOwner(actor) {
		return Readiness{}, refuse(&PolicyError{Op: OpApplySSO, Reason: ReasonNotOwner})
	}
	return s.readinessIn(ctx, tx, r, users, actor, ch)
}

// readinessIn is ch's state refusal and counts over users, the rows tx
// reads; owner is the acting owner, nil for the out-of-band rule.
func (s *Service) readinessIn(ctx context.Context, tx Tx, r opRules, users []access.User, owner *access.User, ch ssoChange) (Readiness, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	var rd Readiness
	var err error
	if rd.Refusal, err = s.stateRefusal(ctx, tx, r, owner, users, ch.to); err != nil {
		return Readiness{}, err
	}
	for i := range users {
		if err := s.countChange(ctx, tx, &rd, &users[i], ch); err != nil {
			return Readiness{}, err
		}
	}
	return rd, nil
}

// stateRefusal is the change's refusal for a state its owner fixes
// elsewhere, or nil. actor is the acting owner, nil for out of band, when
// the one owner whose break-glass path SSOOnly needs may be any owner.
func (s *Service) stateRefusal(ctx context.Context, tx Tx, r opRules, actor *access.User, users []access.User, to SSOMode) (refused, err error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	switch {
	case r.oidcOff != nil:
		return r.oidcOff, nil
	case s.singleUser && to != SSOAlongside:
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
func (s *Service) countChange(ctx context.Context, tx Tx, rd *Readiness, u *access.User, ch ssoChange) error {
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
	local, err := s.holdsLocal(ctx, tx, u)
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
func (s *Service) holdsLocal(ctx context.Context, tx Tx, u *access.User) (bool, error) {
	if !u.PasswordHash.IsZero() {
		return true, nil
	}
	passkeys, err := s.passkeyRows(ctx, tx, u.ID)
	return len(passkeys) > 0, err
}

// CheckRules reports whether r would pass every operation's Rules check. It
// also refuses, each a *RulesError on its field: a registration mode while the
// SSO mode in force is SSOOnly; rules holding single sign-on, configured and on
// now (Config.OIDC resolves a provider), off for want of Rules.OIDCMultiFactor
// where the rules in force do not; rules that take the break-glass path from an
// enabled owner who holds it, or turn RequireSecondFactor on while one lacks
// it. An app calls it before it publishes a settings write or a reload; the
// store write applying RequireSecondFactor checks the owners again.
func (s *Service) CheckRules(ctx context.Context, r Rules) error { //nolint:gocritic // hugeParam: as Rules.Validate
	if s.closed.Load() {
		return ErrServiceClosed
	}
	if err := s.checkRules(r); err != nil {
		return err
	}
	current := s.rulesFn()
	if _, on := wiring.ResolveOIDC(s.oidc); on && r.multiFactorUnset() && !current.multiFactorUnset() {
		return &RulesError{Field: fieldOIDCMultiFactor, Reason: "RequireSecondFactor with single sign-on on needs the provider's multi-factor claim"}
	}
	if err := s.breakGlassRulesIn(ctx, s.store, s.operationRules(current.withDefaults()), s.operationRules(r.withDefaults())); err != nil {
		if _, rulesErr := errors.AsType[*RulesError](err); rulesErr {
			return err
		}
		return storeErr(err)
	}
	if r.Registration == RegistrationOff {
		return nil
	}
	mode, err := s.modeIn(ctx, s.store)
	switch {
	case err != nil:
		return storeErr(err)
	case mode == SSOOnly:
		return &RulesError{Field: fieldRegistration, Reason: "the SSO mode only admits no local registration; people join through the identity provider"}
	}
	return nil
}

// checkStoredMode is New's check of the stored mode: a value outside the
// modes is refused, and one other than SSOAlongside under a single-user
// Policy, which no ApplySSO could have written, and while Config.OIDC is
// unset, which an app that dropped its provider without applying
// SSOAlongside first leaves. One error names each refusal that holds, with
// its repair. validateConfig checks the declared mode.
func (s *Service) checkStoredMode(ctx context.Context) error {
	mode, err := s.store.SSOMode(ctx)
	switch {
	case err != nil:
		return storeErr(err)
	case mode == "" || mode == SSOAlongside:
		return nil
	case !mode.valid():
		return fmt.Errorf("account: the stored SSO mode is %q, no mode; with the app stopped, store alongside, for_linked or only, or delete it so Config.InitialSSOMode applies", string(mode))
	}
	var why []string
	if s.singleUser {
		why = append(why, "a single-user Policy admits only alongside")
	}
	if !wiring.OIDCWired(s.oidc) {
		why = append(why, "single sign-on is not wired (Config.OIDC is unset); wire the provider and apply alongside")
	}
	if len(why) == 0 {
		return nil
	}
	return errors.New("account: the stored SSO mode is " + string(mode) + ": " + strings.Join(why, "; ") +
		"; or set the stored mode to alongside with the app stopped")
}

// checkInitialMode is validateConfig's check of Config.InitialSSOMode: a
// value outside the modes, none while Config.OIDC is wired, and one other
// than SSOAlongside while it is unset or under a single-user Policy are
// refused, naming the field.
func checkInitialMode(cfg *Config) error {
	m, wired := cfg.InitialSSOMode, wiring.OIDCWired(cfg.OIDC)
	switch {
	case m != "" && !m.valid():
		return fmt.Errorf("account: Config.InitialSSOMode is %q, no mode; declare SSOAlongside, SSOForLinked or SSOOnly", string(m))
	case m == "" && wired:
		return errors.New("account: Config.InitialSSOMode is unset while Config.OIDC is wired; declare SSOAlongside, SSOForLinked or SSOOnly")
	case m == "" || m == SSOAlongside:
		return nil
	case !wired:
		return fmt.Errorf("account: Config.InitialSSOMode is %s while Config.OIDC is unset; declare SSOAlongside or leave it unset", m)
	case cfg.Policy.SingleUser():
		return fmt.Errorf("account: Config.InitialSSOMode is %s; a single-user Policy admits only SSOAlongside", m)
	}
	return nil
}
