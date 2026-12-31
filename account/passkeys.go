package account

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/urlform"
)

// PasskeyLoginBegin starts a discoverable passkey sign-in at c's page origin,
// Client.Origin, the one the offers read. A modal
// and a conditional (autofill) sign-in begin the same ceremony: the page
// chooses the mediation when it calls the browser. The ceremony is sealed
// into its ID, so a begin holds no entry. A plain c is
// access.ErrHTTPSRequired and passkeys off ErrPasskeysUnavailable; a call past
// those counts against c's IP request limit (*ratelimit.RefusedError). An
// origin the relying party refuses is its *access.OriginError.
func (s *Service) PasskeyLoginBegin(_ context.Context, c Client) (PendingCeremony, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return PendingCeremony{}, err
	}
	var set wiring.PasskeyOps
	gate := admission{
		refusals: func() error {
			var on bool
			if set, on = r.passkeyOps(); !on {
				return ErrPasskeysUnavailable
			}
			return nil
		},
		limit: s.requestLimit(c),
	}
	if _, admitErr := gate.admit(); admitErr != nil {
		return PendingCeremony{}, admitErr
	}
	now := s.now()
	options, state, err := set.BeginLogin(pageOrigin(c), now)
	if err != nil {
		return PendingCeremony{}, err
	}
	return PendingCeremony{ID: s.logins.seal(state, now), Options: options}, nil
}

// PasskeyLoginFinish completes the sign-in ceremonyID began (passkeyLogin)
// and creates a full session for the asserting user, AuthTime the challenge's
// issuance, with a device cookie keeping c.Device's ID when valid for the
// user. Refusals: access.ErrHTTPSRequired, ErrPasskeysUnavailable, c's IP
// request limit (*ratelimit.RefusedError), passkeyLogin's, then, after the
// custody update is stored, access.ErrUnknownCredential for a credential no
// longer held and ErrInvalidCredentials for a disabled or dormant user.
// CloneWarning is the passkey's warning as that update stored it.
func (s *Service) PasskeyLoginFinish(ctx context.Context, c Client, ceremonyID string, body io.Reader) (SignedIn, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return SignedIn{}, err
	}
	var (
		set      wiring.PasskeyOps
		asserted wiring.PasskeyAssertion
		issued   time.Time
	)
	out, err := s.createSession(ctx, r, c, &sessionOp{
		method:      access.MethodPasskey,
		multiFactor: true,
		gate: admission{
			refusals: func() error {
				var on bool
				if set, on = r.passkeyOps(); !on {
					return ErrPasskeysUnavailable
				}
				return nil
			},
			limit: s.requestLimit(c),
		},
		prepare: func(*ratelimit.Reservation) error {
			var verifyErr error
			asserted, issued, verifyErr = s.passkeyLogin(ctx, &set, c, ceremonyID, body)
			return verifyErr
		},
		in: func(tx Tx) (*access.User, error) {
			u, found, readErr := tx.UserByID(ctx, asserted.User.ID)
			switch {
			case readErr != nil:
				return nil, readErr
			case !found || !u.Enabled:
				return nil, refuse(ErrInvalidCredentials)
			}
			if _, credErr := assertedIn(ctx, tx, &asserted, set.ID); credErr != nil {
				return nil, credErr
			}
			return u, requireLocal(ctx, tx, u, ErrInvalidCredentials)
		},
		fill: func(sess *access.Session) { sess.AuthTime = proofTime(issued, sess.CreatedAt) },
	})
	if err != nil {
		return SignedIn{}, err
	}
	out.CloneWarning = asserted.Update.CloneWarning
	return out, nil
}

// passkeyLogin verifies body, the assertion for the sealed sign-in ceremony
// ceremonyID, and records its custody, answering it and when its challenge
// was issued. The use is recorded before the custody and stays when a later
// write fails, and an assertion refused before it leaves the ceremony open.
// An ID that does not open, a used, expired or other ceremony, and one
// begun at another page origin than c's are access.ErrCeremonyInvalid; a
// user holding maxSpentPerUser uses is a *ratelimit.RefusedError.
func (s *Service) passkeyLogin(ctx context.Context, set *wiring.PasskeyOps, c Client, ceremonyID string, body io.Reader) (wiring.PasskeyAssertion, time.Time, error) {
	now := s.now()
	state, use, err := s.logins.open(ceremonyID, now)
	if err != nil {
		return wiring.PasskeyAssertion{}, time.Time{}, err
	}
	ceremony, err := set.OpenLogin(state, pageOrigin(c))
	if err != nil {
		return wiring.PasskeyAssertion{}, time.Time{}, err
	}
	issued := ceremony.Issued()
	asserted, err := set.FinishAssertion(ctx, ceremony, body, s.loginFinder(), now)
	if err != nil {
		return wiring.PasskeyAssertion{}, time.Time{}, err
	}
	verified := s.now()
	if !verified.Before(issued.Add(access.PasskeyCeremonyTimeout)) {
		return wiring.PasskeyAssertion{}, time.Time{}, errLoginExpired
	}
	if err := s.logins.spend(use, asserted.User.ID, verified); err != nil {
		return wiring.PasskeyAssertion{}, time.Time{}, err
	}
	if err := s.recordAssertion(ctx, &asserted, set.ID); err != nil {
		return wiring.PasskeyAssertion{}, time.Time{}, err
	}
	return asserted, issued, nil
}

// PasskeyRegisterBegin starts enrolling a passkey for p's own user at c's
// page origin, for a full session within RecentAuth: a plain c or p is
// access.ErrHTTPSRequired, passkeys off, here or by Rules.MethodUsable,
// ErrPasskeysUnavailable, a dormant user ErrSSOOnly. A user holding a second factor gives proof, spent last
// (verifyProof): a full list's *ratelimit.RefusedError and the origin's
// *access.OriginError answer first and spend nothing, and a passkey proof's
// ceremony is used once, verified or not. The new ceremony replaces the
// user's earlier one.
func (s *Service) PasskeyRegisterBegin(ctx context.Context, c Client, p access.Principal, proof SecondFactorProof) (PendingCeremony, error) {
	r, _, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return PendingCeremony{}, err
	}
	set, on := r.passkeyOps()
	if !on {
		return PendingCeremony{}, ErrPasskeysUnavailable
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return PendingCeremony{}, err
	}
	if modeErr := s.localAllowed(ctx, u); modeErr != nil {
		return PendingCeremony{}, modeErr
	}
	if u, err = read(ctx, s, func(tx Tx) (*access.User, error) {
		if ownErr := requireOwnMethods(ctx, tx, u); ownErr != nil {
			return nil, ownErr
		}
		return passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, nil)
	}); err != nil {
		return PendingCeremony{}, err
	}
	now := s.now()
	slot, err := s.pending.reserve(purposeAddPasskey, u.ID, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	defer slot.release()
	creds, err := s.storedPasskeys(ctx, u)
	if err != nil {
		return PendingCeremony{}, err
	}
	options, ceremony, err := set.BeginRegistration(u, creds, pageOrigin(c), now)
	if err != nil {
		return PendingCeremony{}, err
	}
	held, proofErr := s.proveIfHeld(ctx, r, c, p, u, proof)
	if proofErr != nil {
		return PendingCeremony{}, proofErr
	}
	return PendingCeremony{ID: slot.fill(pending{user: *u, sessionID: p.SessionID, ceremony: ceremony, proof: held}, now), Options: options}, nil
}

// proveIfHeld verifies and commits proof, in its own change on p's live
// session, while u holds a second factor, and answers what it proved for the
// finish to check again; it is nil and nil otherwise, any proof sent unread.
func (s *Service) proveIfHeld(ctx context.Context, r opRules, c Client, p access.Principal, u *access.User, proof SecondFactorProof) (*heldProof, error) {
	held, err := read(ctx, s, func(tx Tx) (bool, error) { return secondFactorHeld(ctx, tx, r, u) })
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, nil
	}
	pr, err := s.verifyProof(ctx, r, c, p, u, proof)
	if err != nil {
		return nil, err
	}
	defer pr.cancel()
	if commitErr := s.commitProof(ctx, byClient(As(p), c), p, &pr); commitErr != nil {
		return nil, commitErr
	}
	return pr.held(), nil
}

// PasskeyRegisterFinish stores the passkey ceremonyID enrols for p's own user,
// named against the user's passkeys (addPasskey), rotates p's session into
// Issued and runs issueRecoveryIn, in one Update. A plain p is
// access.ErrHTTPSRequired, a ceremony another session began
// access.ErrCeremonyInvalid, a credential registered to any user
// ErrDuplicateCredential, a second factor held while the begin's proof no
// longer stands (addAuthorityIn) ErrSecondFactorProofRequired or
// ErrPasskeysUnavailable, and a session no longer live (ownSessionIn)
// ErrSessionGone, each storing nothing.
func (s *Service) PasskeyRegisterFinish(ctx context.Context, p access.Principal, ceremonyID string, body io.Reader) (Registered, error) {
	r, sess, err := s.beginRecentSession(p.Secure, p)
	if err != nil {
		return Registered{}, err
	}
	set, on := r.passkeyOps()
	if !on {
		return Registered{}, ErrPasskeysUnavailable
	}
	now := s.now()
	entry, err := s.takeOwn(ceremonyID, purposeAddPasskey, p, now)
	if err != nil {
		return Registered{}, err
	}
	cred, err := set.FinishRegistration(&entry.user, entry.ceremony, body, now)
	if err != nil {
		return Registered{}, err
	}
	var (
		pk    Passkey
		rot   rotated
		shown masked.Secret
	)
	err = s.issuingChange(ctx, by(As(p)).within(s.recentAuth, r), sess, false, func(tx Tx, j *journal, code *issuable) error {
		u, userErr := s.addAuthorityIn(ctx, tx, r, p, entry.proof)
		if u, userErr = passkeyHolderIn(ctx, tx, r.Rules, set.ID, u, userErr); userErr != nil {
			return userErr
		}
		var addErr error
		if pk.Credential, addErr = s.addPasskey(ctx, tx, &set, u, &cred, ErrDuplicateCredential); addErr != nil {
			return addErr
		}
		if pk.Removable, addErr = s.removable(ctx, tx, r, u, credential{method: access.MethodPasskey, passkeyID: pk.Credential.ID}); addErr != nil {
			return addErr
		}
		var rotErr error
		if rot, rotErr = s.rotate(ctx, tx, p, u.ID); rotErr != nil {
			return rotErr
		}
		j.add(Event{Kind: EventPasskeyAdded, At: pk.Credential.CreatedAt, UserID: u.ID, PasskeyID: pk.Credential.ID, Actor: eventActor(As(p))})
		var issueErr error
		shown, issueErr = s.issueRecoveryIn(ctx, tx, j, r, u, code, eventActor(As(p)))
		return issueErr
	})
	if err != nil {
		return Registered{}, err
	}
	return Registered{Passkey: pk, Issued: Issued{Token: rot.token, Session: rot.session}, RecoveryCode: shown}, nil
}

// addAuthorityIn is p's user as tx reads it when a passkey add may commit:
// p's session live (ownSessionIn), local methods allowed, the account not
// managed at the provider (requireOwnMethods), and, while a second factor is held, the begin's proof still standing (proofStandsIn).
func (s *Service) addAuthorityIn(ctx context.Context, tx Tx, r opRules, p access.Principal, proof *heldProof) (*access.User, error) {
	u, _, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	if modeErr := requireLocal(ctx, tx, u, ErrSSOOnly); modeErr != nil {
		return nil, modeErr
	}
	if ownErr := requireOwnMethods(ctx, tx, u); ownErr != nil {
		return nil, ownErr
	}
	heldNow, err := secondFactorHeld(ctx, tx, r, u)
	if err != nil || !heldNow {
		return u, err
	}
	if standErr := proofStandsIn(ctx, tx, r, u, proof); standErr != nil {
		return nil, standErr
	}
	return u, nil
}

// proofStandsIn is whether proof, an add's begin proof, still proves u's
// second factor as tx reads it under r: the asserted passkey still u's
// record under its relying party's ID (assertedIn) while the rules allow
// passkeys (else ErrPasskeysUnavailable, as proven.commit answers), or the
// TOTP record the code matched, by its CreatedAt, still u's while TOTP is
// on. A nil proof, or one that no longer stands, is
// ErrSecondFactorProofRequired.
func proofStandsIn(ctx context.Context, tx Tx, r opRules, u *access.User, proof *heldProof) error {
	switch {
	case proof == nil:
		return refuse(ErrSecondFactorProofRequired)
	case proof.asserted != nil:
		if !passkeysAllowed(ctx, tx, r.Rules, proof.rpID, u) {
			return refuse(ErrPasskeysUnavailable)
		}
		_, err := assertedIn(ctx, tx, proof.asserted, proof.rpID)
		if errors.Is(err, access.ErrUnknownCredential) {
			return refuse(ErrSecondFactorProofRequired)
		}
		return err
	case !totpOn(r):
		return refuse(ErrSecondFactorProofRequired)
	}
	rec, found, err := tx.TOTPByUserID(ctx, u.ID)
	switch {
	case err != nil:
		return err
	case !found || !rec.CreatedAt.Equal(proof.totp):
		return refuse(ErrSecondFactorProofRequired)
	}
	return nil
}

// StepUpPasskeyBegin starts re-proving p's user at c's page origin with one
// of its passkeys under the current relying party's ID. A plain c or p is
// access.ErrHTTPSRequired, any but a full session ErrSessionRequired, then
// passkeyStepUp's refusals. The ceremony replaces the user's earlier step-up
// ceremony; while its list is full a newcomer is a *ratelimit.RefusedError.
func (s *Service) StepUpPasskeyBegin(ctx context.Context, c Client, p access.Principal) (PendingCeremony, error) {
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return PendingCeremony{}, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return PendingCeremony{}, sessErr
	}
	var u *access.User
	page := pageOrigin(c)
	creds, err := read(ctx, s, func(tx Tx) (creds []access.PasskeyCredential, err error) {
		if u, err = ownUserIn(ctx, tx, p); err != nil {
			return nil, err
		}
		return passkeyStepUp(ctx, tx, &r, u, page)
	})
	if err != nil {
		return PendingCeremony{}, err
	}
	set, _ := r.passkeyOps()
	now := s.now()
	options, ceremony, err := set.BeginReauthentication(u, creds, page, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	id, err := s.pending.put(purposeStepUp, pending{user: *u, sessionID: p.SessionID, ceremony: ceremony}, now)
	if err != nil {
		return PendingCeremony{}, err
	}
	return PendingCeremony{ID: id, Options: options}, nil
}

// StepUpPasskeyFinish completes the step-up ceremonyID began, against the
// passkeys p's user holds now, and rotates p's session to MethodPasskey and
// AuthTime the challenge's issuance, with the browser's cookie in Issued. A
// plain c or p is access.ErrHTTPSRequired, a
// ceremony another session began or freshCeremony refuses
// access.ErrCeremonyInvalid, a dormant user ErrSSOOnly, a passkey removed
// since its assertion verified access.ErrUnknownCredential, and a session
// rotated or ended meanwhile ErrSessionGone.
func (s *Service) StepUpPasskeyFinish(ctx context.Context, c Client, p access.Principal, ceremonyID string, body io.Reader) (Issued, error) {
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return Issued{}, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return Issued{}, sessErr
	}
	set, on := r.passkeyOps()
	if !on {
		return Issued{}, ErrPasskeysUnavailable
	}
	now := s.now()
	entry, err := s.takeOwn(ceremonyID, purposeStepUp, p, now)
	if err != nil {
		return Issued{}, err
	}
	if staleErr := freshCeremony(r, entry.ceremony, now); staleErr != nil {
		return Issued{}, staleErr
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return Issued{}, err
	}
	asserted, err := s.reauthenticate(ctx, &set, u, entry.ceremony, body, now)
	if err != nil {
		return Issued{}, err
	}
	var rot rotated
	err = s.change(ctx, byClient(As(p), c), func(tx Tx, j *journal) error {
		if heldErr := stepUpHeldIn(ctx, tx, p, &asserted, set.ID); heldErr != nil {
			return heldErr
		}
		var rotErr error
		if rot, rotErr = s.rotateOnAt(ctx, tx, c, p, u, access.MethodPasskey, proofTime(entry.ceremony.Issued(), s.now())); rotErr != nil {
			return rotErr
		}
		j.add(Event{
			Kind: EventSteppedUp, At: s.now(), UserID: u.ID, Method: access.MethodPasskey, SessionIDs: []string{rot.session.ID}, Actor: eventActor(As(p)),
			BrowserID: rot.browser.id, NewBrowser: rot.browser.first,
		})
		return nil
	})
	if err != nil {
		return Issued{}, err
	}
	return rot.issued(), nil
}

// passkeyStepUp is the passkey's step-up admission of u at page under r,
// read through tx, which StepUpPasskeyBegin and Methods.StepUp both ask:
// passkeys on (ErrPasskeysUnavailable), u local (ErrSSOOnly), holding a
// passkey under the relying party's ID (ErrNotFound) and page an origin the
// relying party accepts (its *access.OriginError). It answers those passkeys,
// or a refusal or a store error.
func passkeyStepUp(ctx context.Context, tx Tx, r *opRules, u *access.User, page urlform.Origin) ([]access.PasskeyCredential, error) {
	set, on := r.passkeyOps()
	if !on {
		return nil, refuse(ErrPasskeysUnavailable)
	}
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return nil, err
	}
	stored, err := tx.PasskeysByUserID(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	creds := currentRP(stored, set.ID)
	if len(creds) == 0 {
		return nil, refuse(ErrNotFound)
	}
	if err := set.CheckOrigin(page); err != nil {
		return nil, refuse(err)
	}
	return creds, nil
}

// stepUpHeldIn is a passkey step-up's check inside the Update that rotates
// p's session: p's user still stored and local, and the passkey that made
// assertion a still held (assertedIn) under rpID.
func stepUpHeldIn(ctx context.Context, tx Tx, p access.Principal, a *wiring.PasskeyAssertion, rpID string) error {
	cur, err := ownUserIn(ctx, tx, p)
	if err != nil {
		return err
	}
	if modeErr := requireLocal(ctx, tx, cur, ErrSSOOnly); modeErr != nil {
		return modeErr
	}
	_, err = assertedIn(ctx, tx, a, rpID)
	return err
}

// Passkeys returns p's own passkeys as stored, each with whether
// RemovePasskey would remove it, for a full session. It works with passkeys
// off or unwired, so stale passkeys stay listable.
func (s *Service) Passkeys(ctx context.Context, p access.Principal) ([]Passkey, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return nil, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return nil, sessErr
	}
	return read(ctx, s, func(tx Tx) ([]Passkey, error) {
		u, err := ownUserIn(ctx, tx, p)
		if err != nil {
			return nil, err
		}
		creds, err := tx.PasskeysByUserID(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		out := make([]Passkey, len(creds))
		for i := range creds {
			out[i].Credential = creds[i]
			if out[i].Removable, err = s.removable(ctx, tx, r, u, credential{method: access.MethodPasskey, passkeyID: creds[i].ID}); err != nil {
				return nil, err
			}
		}
		return out, nil
	})
}

// RenamePasskey renames p's own passkey id, for a full session, with
// passkeys on or not, to the [access.NormalizeDisplayName] form of name, at
// most 128 code points (a *TextError with Field label); a name that maps to
// empty clears it. A passkey p's user does not hold is ErrNotFound, and a p
// no longer live ErrSessionGone.
func (s *Service) RenamePasskey(ctx context.Context, p access.Principal, id int64, name string) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if _, err := requireSession(p); err != nil {
		return err
	}
	name, err := checkName(TextFieldLabel, name, maxDisplayRunes)
	if err != nil {
		return err
	}
	return s.change(ctx, by(As(p)), func(tx Tx, _ *journal) error {
		return refusedBy(tx.RenamePasskey(ctx, access.PasskeyRef{ID: id, UserID: p.User.ID}, name), ErrNotFound)
	})
}

// RemovePasskey removes p's own passkey id, for a full session within
// RecentAuth, in one Update, with passkeys on or not. A passkey the user
// does not hold is ErrNotFound, a removal leaving no method that signs the
// user in now ErrLastMethod, and one the second-factor guard refuses
// ErrLastSecondFactor, each writing or counting nothing. While the user
// holds a second factor it takes rm.Proof (verifyProof's answers). With
// rm.EndOtherSessions the same write ends the user's other sessions. It
// commits only on p's live session (ErrSessionGone otherwise).
func (s *Service) RemovePasskey(ctx context.Context, c Client, p access.Principal, id int64, rm Removal) error {
	r, _, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return err
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return err
	}
	gone := credential{method: access.MethodPasskey, passkeyID: id}
	held, err := read(ctx, s, func(tx Tx) (bool, error) {
		if guardErr := s.removalGuards(ctx, tx, r, u, gone); guardErr != nil {
			return false, guardErr
		}
		return secondFactorHeld(ctx, tx, r, u)
	})
	if err != nil {
		return err
	}
	var pr proven
	if held {
		if pr, err = s.verifyProof(ctx, r, c, p, u, rm.Proof); err != nil {
			return err
		}
	}
	defer pr.cancel()
	err = s.change(ctx, by(As(p)).within(s.recentAuth, r), func(tx Tx, j *journal) error {
		return s.removePasskeyIn(ctx, tx, j, p, gone, held, &pr, rm.EndOtherSessions)
	})
	pr.settle(err)
	return err
}

// removePasskeyIn is RemovePasskey's change: the guards and the factor held
// re-read in tx on p's live session, the proof committed, then the removal
// and its entry, then with endOthers the user's other sessions. A factor
// bound since the pre-check, which took no proof, refuses.
func (s *Service) removePasskeyIn(ctx context.Context, tx Tx, j *journal, p access.Principal, gone credential, held bool, pr *proven, endOthers bool) error {
	r, err := s.rulesNowIn(ctx, tx)
	if err != nil {
		return err
	}
	cur, _, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return err
	}
	if guardErr := s.removalGuards(ctx, tx, r, cur, gone); guardErr != nil {
		return guardErr
	}
	if heldNow, heldErr := secondFactorHeld(ctx, tx, r, cur); heldErr != nil || heldNow && !held {
		return cmp.Or(heldErr, refuse(ErrSecondFactorProofRequired))
	}
	if commitErr := pr.commit(ctx, s, tx, j, p, cur); commitErr != nil {
		return commitErr
	}
	if delErr := tx.DeletePasskey(ctx, access.PasskeyRef{ID: gone.passkeyID, UserID: cur.ID}); delErr != nil {
		return delErr
	}
	j.add(Event{Kind: EventPasskeyRemoved, At: s.now(), UserID: cur.ID, PasskeyID: gone.passkeyID, Actor: eventActor(As(p))})
	if endOthers {
		return s.endOthersIn(ctx, tx, j, p, cur)
	}
	return endGrantsIn(ctx, tx, cur)
}

// removalGuards are a passkey removal's preconditions inside tx: the
// passkey held, the last-method guard, then the second-factor guard.
func (s *Service) removalGuards(ctx context.Context, tx Tx, r opRules, u *access.User, gone credential) error {
	if err := requireHeld(ctx, tx, u, gone); err != nil {
		return err
	}
	if err := s.guardLastMethod(ctx, tx, r, u, gone); err != nil {
		return err
	}
	return guardSecondFactor(ctx, tx, r, u, gone)
}

// WebAuthnSignals returns the Signal API payloads (WebAuthn L3 §5.1.10)
// for p's own user and the passkeys it holds under the current relying
// party's ID, for a full session, as the passkey engine encoded them.
// Passkeys off is ErrPasskeysUnavailable.
func (s *Service) WebAuthnSignals(ctx context.Context, p access.Principal) (json.RawMessage, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return nil, err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return nil, sessErr
	}
	set, on := r.passkeyOps()
	if !on {
		return nil, ErrPasskeysUnavailable
	}
	var u *access.User
	creds, err := read(ctx, s, func(tx Tx) (creds []access.PasskeyCredential, err error) {
		if u, err = ownUserIn(ctx, tx, p); err != nil {
			return nil, err
		}
		return tx.PasskeysByUserID(ctx, u.ID)
	})
	if err != nil {
		return nil, err
	}
	return set.Signals(u, currentRP(creds, set.ID)), nil
}

// currentRP keeps the passkeys registered under rpID; no authenticator
// answers a ceremony for another.
func currentRP(passkeys []access.PasskeyCredential, rpID string) []access.PasskeyCredential {
	return slices.DeleteFunc(passkeys, func(pk access.PasskeyCredential) bool { return pk.RPID != rpID })
}

// passkeyRows is userID's passkeys as the method counts read them through
// tx: none, with no read, while r.Passkeys is unwired, since no row is then a
// method. Management (list, rename, remove, the delete cascade)
// reads the rows whatever is wired.
func passkeyRows(ctx context.Context, tx Tx, r Rules, userID int64) ([]access.PasskeyCredential, error) {
	if !wiring.PasskeysWired(r.Passkeys) {
		return nil, nil
	}
	return tx.PasskeysByUserID(ctx, userID)
}

// storedPasskeys is u's passkeys as stored, for a ceremony to exclude or
// allow.
func (s *Service) storedPasskeys(ctx context.Context, u *access.User) ([]access.PasskeyCredential, error) {
	return read(ctx, s, func(tx Tx) ([]access.PasskeyCredential, error) { return tx.PasskeysByUserID(ctx, u.ID) })
}

// loginFinder finds a discoverable assertion's account by its WebAuthn user
// handle (WebAuthn L3 §7.2, the identification step).
func (s *Service) loginFinder() wiring.PasskeyFinder {
	return func(ctx context.Context, handle, credentialID []byte) (*access.User, access.PasskeyCredential, bool, error) {
		var (
			u    *access.User
			pk   access.PasskeyCredential
			held bool
		)
		err := s.store.View(ctx, func(tx Tx) (err error) {
			var found bool
			if u, found, err = userByHandle(ctx, tx, handle); err != nil || !found {
				return err
			}
			pk, held, err = credentialIn(ctx, tx, u.ID, credentialID)
			return err
		})
		if err != nil || !held {
			return nil, access.PasskeyCredential{}, false, withoutSentinel(err)
		}
		return u, pk, true, nil
	}
}

// assertFor verifies the assertion in body for c, a reauthentication begun
// for u, against u's passkeys as stored now; it writes nothing.
func (s *Service) assertFor(ctx context.Context, set *wiring.PasskeyOps, u *access.User, c wiring.Ceremony, body io.Reader, now time.Time) (wiring.PasskeyAssertion, error) {
	finder := func(ctx context.Context, _, credentialID []byte) (*access.User, access.PasskeyCredential, bool, error) {
		return s.heldCredential(ctx, u, credentialID)
	}
	return set.FinishAssertion(ctx, c, body, finder, now)
}

// errCeremonyStale is a passkey proof of recent authentication whose
// challenge was issued outside Rules.RecentAuth.
var errCeremonyStale = fmt.Errorf("%w: account: the passkey challenge was issued outside Rules.RecentAuth", access.ErrCeremonyInvalid)

// freshCeremony refuses c, a ceremony that proves recent authentication,
// unless its challenge was issued within r.RecentAuth before now: the user
// verified no earlier than the issuance, so an older challenge may carry an
// older verification (WebAuthn L3 §13.4.3).
func freshCeremony(r opRules, c wiring.Ceremony, now time.Time) error {
	if issued := c.Issued(); issued.Before(now.Add(-r.RecentAuth)) || issued.After(now) {
		return errCeremonyStale
	}
	return nil
}

// reauthenticate is assertFor with the assertion's custody update recorded.
func (s *Service) reauthenticate(ctx context.Context, set *wiring.PasskeyOps, u *access.User, c wiring.Ceremony, body io.Reader, now time.Time) (wiring.PasskeyAssertion, error) {
	a, err := s.assertFor(ctx, set, u, c, body, now)
	if err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	if recErr := s.recordAssertion(ctx, &a, set.ID); recErr != nil {
		return wiring.PasskeyAssertion{}, recErr
	}
	return a, nil
}

// heldCredential answers u and its stored passkey credentialID, found false
// when u holds none. A store error reaches the engine without its sentinel,
// which wraps it as access.ErrAuthBackend.
func (s *Service) heldCredential(ctx context.Context, u *access.User, credentialID []byte) (*access.User, access.PasskeyCredential, bool, error) {
	var (
		pk   access.PasskeyCredential
		held bool
	)
	err := s.store.View(ctx, func(tx Tx) (err error) {
		pk, held, err = credentialIn(ctx, tx, u.ID, credentialID)
		return err
	})
	if err != nil || !held {
		return nil, access.PasskeyCredential{}, false, withoutSentinel(err)
	}
	return u, pk, true, nil
}

// credentialIn is userID's stored passkey credentialID.
func credentialIn(ctx context.Context, tx Tx, userID int64, credentialID []byte) (pk access.PasskeyCredential, held bool, err error) {
	all, err := tx.PasskeysByUserID(ctx, userID)
	if err != nil {
		return access.PasskeyCredential{}, false, err
	}
	i := slices.IndexFunc(all, func(pk access.PasskeyCredential) bool { return bytes.Equal(pk.CredentialID, credentialID) })
	if i < 0 {
		return access.PasskeyCredential{}, false, nil
	}
	return all[i], true, nil
}

// recordAssertion writes a's custody update in one Update (custodyIn) over
// the credential it verified against under rpID (assertedIn), and sets
// a.Update to the update it committed.
func (s *Service) recordAssertion(ctx context.Context, a *wiring.PasskeyAssertion, rpID string) error {
	var stored access.PasskeyLoginUpdate
	err := s.update(ctx, func(tx Tx) error {
		rec, err := assertedIn(ctx, tx, a, rpID)
		if err != nil {
			return err
		}
		stored, err = custodyIn(ctx, tx, a, &rec)
		return err
	})
	if err == nil {
		a.Update = stored
	}
	return err
}

// assertedIn is the credential record a verified against, as tx reads it:
// a's user's passkey with a's record ID, credential ID and public key,
// registered under rpID (WebAuthn L3 §7.2, the credential record the
// ceremony verified). One removed or replaced since is a refused
// access.ErrUnknownCredential, so a revoked passkey proves nothing.
func assertedIn(ctx context.Context, tx Tx, a *wiring.PasskeyAssertion, rpID string) (access.PasskeyCredential, error) {
	held, err := tx.PasskeysByUserID(ctx, a.User.ID)
	if err != nil {
		return access.PasskeyCredential{}, err
	}
	i := slices.IndexFunc(held, func(pk access.PasskeyCredential) bool {
		return pk.ID == a.RecordID && pk.RPID == rpID && bytes.Equal(pk.CredentialID, a.CredentialID) && bytes.Equal(pk.PublicKey, a.PublicKey)
	})
	if i < 0 {
		return access.PasskeyCredential{}, refuse(access.ErrUnknownCredential)
	}
	return held[i], nil
}

// custodyIn writes a's custody update inside tx, merged with rec as tx read
// it, and answers what it wrote: the larger sign count, and a clone warning
// when either holds one or the asserted count is not above rec's, so two
// finishes of one credential that read the same count never lower it, clear
// a warning or hide a repeated count (WebAuthn L3 §7.2, the signCount step).
func custodyIn(ctx context.Context, tx Tx, a *wiring.PasskeyAssertion, rec *access.PasskeyCredential) (access.PasskeyLoginUpdate, error) {
	merged := a.Update
	merged.SignCount = max(rec.SignCount, merged.SignCount)
	merged.CloneWarning = rec.CloneWarning || merged.CloneWarning || wiring.SignCountRegressed(rec.SignCount, a.Update.SignCount)
	return merged, tx.UpdatePasskeyAfterLogin(ctx, a.User.ID, a.CredentialID, merged)
}

// addPasskey stores the registered cred for u inside tx, named by set's
// friendly name for its authenticator against the passkeys the user holds
// there. refusals are the store refusals CreatePasskey answers (refusedBy).
func (s *Service) addPasskey(ctx context.Context, tx Tx, set *wiring.PasskeyOps, u *access.User, cred *access.PasskeyCredential, refusals ...error) (access.PasskeyCredential, error) {
	held, err := tx.PasskeysByUserID(ctx, u.ID)
	if err != nil {
		return access.PasskeyCredential{}, err
	}
	names := make([]string, len(held))
	for i := range held {
		names[i] = held[i].Name
	}
	pk := *cred
	pk.UserID, pk.CreatedAt = u.ID, s.now()
	pk.Name = set.Name(pk.AAGUID, names)
	if err := tx.CreatePasskey(ctx, &pk); err != nil {
		return access.PasskeyCredential{}, refusedBy(err, refusals...)
	}
	return pk, endGrantsIn(ctx, tx, u)
}

// takeOwn takes the pending ceremony id of purpose p's session began, at
// now: one that is unknown, spent, expired or of another purpose is
// access.ErrCeremonyInvalid, and so is one begun on another session, which
// is spent all the same.
func (s *Service) takeOwn(id string, purpose pendingPurpose, p access.Principal, now time.Time) (pending, error) {
	entry, ok := s.pending.take(id, purpose, now)
	if !ok || !entry.ownedBy(&p) {
		return pending{}, access.ErrCeremonyInvalid
	}
	return entry, nil
}

// ownUserIn reads p's user inside tx; one deleted since p was verified is
// a refused ErrSessionGone.
func ownUserIn(ctx context.Context, tx Tx, p access.Principal) (*access.User, error) {
	u, found, err := tx.UserByID(ctx, p.User.ID)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, refuse(ErrSessionGone)
	}
	return u, nil
}
