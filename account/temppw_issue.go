package account

import (
	"context"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/masked"
)

// defaultTemporaryPasswordTTL is a temporary password's lifetime when
// TemporaryPasswordOptions.TTL is zero; tokenTTL caps a set one at seven
// times it.
const defaultTemporaryPasswordTTL = 24 * time.Hour

// TemporaryPasswordOptions are an issue's choices.
type TemporaryPasswordOptions struct {
	// TTL is the password's lifetime: 0 is 24 hours, a negative one
	// ErrTTLNegative and one above 7 days ErrTTLTooLong.
	TTL time.Duration
	// ResetSecondFactor deletes the user's authenticator app, recovery code
	// and passkeys too, for somebody who lost them. Without it they stay, and
	// the sign-in with the temporary password asks for one of them before
	// the new credential is set.
	ResetSecondFactor bool
	// KeepKeys keeps the user's API keys, which the issue otherwise deletes,
	// and the open invites the user or a key of theirs issued, which it
	// otherwise withdraws.
	KeepKeys bool
}

// IssuedTemporaryPassword is what an issue decided, to show its holder's
// admin once.
type IssuedTemporaryPassword struct {
	ExpiresAt time.Time
	// Password is the secret in its displayed form, XXXX-XXXX-XXXX-XXXX.
	Password masked.Secret
	// HTTPSOrigin is Rules.HTTPSOrigin as the issue read it.
	HTTPSOrigin string
	// Dormant is the record's Dormant: the stored mode keeps the user's
	// local methods dormant, so the issue kept them and the secret's one
	// use is the admin link.
	Dormant bool
	// PasswordKept is a Dormant issue that kept a password the user holds.
	PasswordKept bool
	// KeysEnded is how many API keys of the user it ended.
	KeysEnded int
}

// SetTemporaryPassword issues userID a temporary password, returned to show
// once, for an out-of-band actor only (out_of_band_only before any store
// call), under OpSetTemporaryPassword; a linked dormant user is
// ErrSSOLinked, and one whose next step could offer no method under the
// Rules ErrNoUsableMethod, each with nothing written. Its one Update replaces any record, clears the password with
// its locks, keeping the second factor unless ResetSecondFactor, or, for a
// dormant user, keeps all of it (Dormant), applies the options, and ends
// sessions. A kept second factor that is locked or cannot be read is
// ErrSecondFactorUnusable.
func (s *Service) SetTemporaryPassword(ctx context.Context, a Actor, userID int64, in TemporaryPasswordOptions) (IssuedTemporaryPassword, error) {
	r, iss, err := s.prepareIssue(ctx, a, in)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error { return s.issueTemporaryIn(ctx, tx, j, r, a, userID, iss) })
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}

// prepareIssue is an issue's checks before its Update, in order: the
// actor and the lifetime; then the secret, drawn and hashed.
func (s *Service) prepareIssue(ctx context.Context, a Actor, in TemporaryPasswordOptions) (opRules, *tempIssue, error) {
	r, err := s.begin()
	if err != nil {
		return opRules{}, nil, err
	}
	op, err := outOfBandOnly(OpSetTemporaryPassword, a)
	if err != nil {
		return opRules{}, nil, err
	}
	ttl, err := tokenTTL(in.TTL, defaultTemporaryPasswordTTL)
	if err != nil {
		return opRules{}, nil, err
	}
	iss, err := s.newIssue(ctx, op, in, ttl)
	return r, iss, err
}

// newIssue draws and hashes an issue's secret, for the actor by backs.
func (s *Service) newIssue(ctx context.Context, by backing, in TemporaryPasswordOptions, ttl time.Duration) (*tempIssue, error) {
	shown, canonical := newTemporaryPassword()
	hash, err := s.hashes.derive(ctx, by, canonical)
	if err != nil {
		return nil, err
	}
	return &tempIssue{opts: in, ttl: ttl, shown: shown, hash: hash}, nil
}

// issuedTo is a committed issue's answer for userID, whose pending
// sign-ins it drops.
func (s *Service) issuedTo(r *Rules, userID int64, iss *tempIssue) IssuedTemporaryPassword {
	s.pending.dropUser(userID)
	iss.out.Password, iss.out.HTTPSOrigin = iss.shown, r.HTTPSOrigin
	return iss.out
}

// tempIssue is one SetTemporaryPassword: its options, the secret drawn and
// hashed before the Update, and what the committed Update decided.
type tempIssue struct {
	hash  access.Hash
	shown masked.Secret
	out   IssuedTemporaryPassword
	opts  TemporaryPasswordOptions
	ttl   time.Duration
}

// issueTemporaryIn is SetTemporaryPassword's change: the actor's
// authority, the mode's refusal of a linked dormant user, then
// issueWriteIn.
func (s *Service) issueTemporaryIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64, iss *tempIssue) error {
	target, err := s.adminTargetIn(ctx, tx, OpSetTemporaryPassword, a, userID)
	if err != nil {
		return err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return err
	}
	if mode.dormantFor(asEnabled(target)) && !target.OIDC.IsZero() {
		return refuse(ErrSSOLinked)
	}
	return s.issueWriteIn(ctx, tx, j, r, a, target, iss, mode)
}

// asEnabled is u as it is once enabled: an issue judges a disabled account so,
// since a disabled owner is recovered before it is enabled.
func asEnabled(u *access.User) *access.User {
	on := u.Clone()
	on.Enabled = true
	return on
}

// issueWriteIn is an issue's writes for target as tx holds it under the
// stored mode: target with its RecoveryGeneration raised, the record and its
// arm's writes. A target of the sign-in form whose next step could offer no
// method is a refused ErrNoUsableMethod.
func (s *Service) issueWriteIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, target *access.User, iss *tempIssue, mode SSOMode) error {
	dormant := mode.dormantFor(asEnabled(target))
	endRecoveries(target)
	target.UpdatedAt = s.now()
	if err := tx.UpdateUser(ctx, target); err != nil {
		return err
	}
	now := s.stamp()
	rec := access.TemporaryPassword{UserID: target.ID, Hash: iss.hash, CreatedAt: now, ExpiresAt: now.Add(iss.ttl), Dormant: dormant}
	if giver, ok := a.user(); ok {
		rec.GivenBy, rec.GivenUnder = giver.ID, giver.GrantGeneration
	}
	if err := tx.SetTemporaryPassword(ctx, rec); err != nil {
		return err
	}
	iss.out = IssuedTemporaryPassword{ExpiresAt: rec.ExpiresAt, Dormant: dormant, PasswordKept: dormant && !target.PasswordHash.IsZero()}
	actor := eventActor(a)
	j.add(Event{Kind: EventTemporaryPasswordSet, At: s.now(), UserID: target.ID, Actor: actor})
	if err := s.clearLocalIn(ctx, tx, target, dormant, iss.opts.ResetSecondFactor); err != nil {
		return err
	}
	if err := s.revokeForIssueIn(ctx, tx, j, target, iss, actor); err != nil || dormant {
		return err
	}
	return s.openAgainIn(ctx, tx, r, target)
}

// openAgainIn refuses a way back that would lead nowhere: a second factor target kept
// and cannot pass (ErrSecondFactorUnusable), or no method for the new credential. It is
// judged once everything is cleared, since Rules.MethodUsable may read it.
func (s *Service) openAgainIn(ctx context.Context, tx Tx, r opRules, target *access.User) error {
	if stuck, stuckErr := s.keptFactorStuckIn(ctx, tx, r, asEnabled(target)); stuckErr != nil || stuck {
		if stuckErr == nil {
			stuckErr = refuse(ErrSecondFactorUnusable)
		}
		return stuckErr
	}
	next, err := s.methodsWhere(ctx, tx, r, asEnabled(target), r.passkeysOn, NextSetCredential)
	if err != nil || len(next) > 0 {
		return err
	}
	return refuse(ErrNoUsableMethod)
}

// clearLocalIn deletes u's password with its failure records, unless u is
// dormant, so a password an attacker knew stops working, and with factors its
// TOTP and recovery code with theirs, inside tx.
func (s *Service) clearLocalIn(ctx context.Context, tx Tx, u *access.User, dormant, factors bool) error {
	if factors {
		if err := s.deleteSecondFactorIn(ctx, tx, u); err != nil {
			return err
		}
	}
	if dormant {
		return nil
	}
	if !u.PasswordHash.IsZero() {
		u.PasswordHash, u.UpdatedAt = access.Hash{}, s.now()
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
	}
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), []access.Method{access.MethodPassword})
}

// revokeForIssueIn is an issue's revocations inside tx: the passkeys under
// ResetSecondFactor, unless KeepKeys the keys and the invites the user or a key
// issued, then every session, each journalled.
func (s *Service) revokeForIssueIn(ctx context.Context, tx Tx, j *journal, u *access.User, iss *tempIssue, actor EventActor) error {
	if iss.opts.ResetSecondFactor {
		ids, err := tx.DeleteUserPasskeys(ctx, u.ID)
		if err != nil {
			return err
		}
		slices.Sort(ids)
		for _, id := range ids {
			j.add(Event{Kind: EventPasskeyRemoved, At: s.now(), UserID: u.ID, PasskeyID: id, Actor: actor})
		}
	}
	if !iss.opts.KeepKeys {
		withdrawn, err := s.withdrawInvites(ctx, tx, u.ID, actor) // first, while the keys' are there
		if err != nil {
			return err
		}
		keys, err := deleteUserKeys(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		iss.out.KeysEnded = len(keys)
		s.addKeysRevoked(j, u.ID, keys, actor)
		j.add(withdrawn...)
	}
	sessions, err := tx.DeleteUserSessions(ctx, u.ID, "")
	if err != nil {
		return err
	}
	slices.Sort(sessions)
	s.addRevoked(j, u.ID, sessions, actor)
	return nil
}
