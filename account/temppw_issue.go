package account

import (
	"context"
	"slices"
	"time"

	"github.com/cplieger/access"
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
	// RevokePasskeys deletes the user's passkeys, for a lost device that
	// held them.
	RevokePasskeys bool
	// KeepKeys keeps the user's API keys and the tokens they issued, which
	// the issue otherwise deletes.
	KeepKeys bool
}

// IssuedTemporaryPassword is what an issue decided, to show its holder's
// admin once.
type IssuedTemporaryPassword struct {
	ExpiresAt time.Time
	// Password is the secret in its displayed form, XXXX-XXXX-XXXX-XXXX.
	Password access.Secret
	// HTTPSOrigin is Rules.HTTPSOrigin as the issue read it.
	HTTPSOrigin string
	// Dormant is the record's Dormant: the stored mode keeps the user's
	// local methods dormant, so the issue kept them and the secret's one
	// use is the admin link.
	Dormant bool
	// PasswordKept is a Dormant issue that kept a password the user holds.
	PasswordKept bool
	// Counts is what the issue ended, a relink's unlink included.
	Counts RecoveryCounts
}

// SetTemporaryPassword issues userID a temporary password, returned to show
// once, for an out-of-band actor only (out_of_band_only before any store
// call), under OpSetTemporaryPassword; a linked dormant user is
// ErrSSOLinked. Its one Update replaces any record, clears with their locks
// or, for a dormant user, keeps with their locks (Dormant) the password, TOTP
// and recovery code, applies the options, and ends sessions, answering what
// it ended in Counts.
func (s *Service) SetTemporaryPassword(ctx context.Context, a Actor, userID int64, in TemporaryPasswordOptions) (IssuedTemporaryPassword, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, iss, err := s.prepareIssue(ctx, a, in)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error { return s.issueTemporaryIn(ctx, tx, j, a, userID, iss) })
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}

// prepareIssue is an issue's checks before its Update, in order: the
// actor and the lifetime; then the secret, drawn and hashed.
func (s *Service) prepareIssue(ctx context.Context, a Actor, in TemporaryPasswordOptions) (opRules, *tempIssue, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.begin()
	if err != nil {
		return opRules{}, nil, err
	}
	if oobErr := outOfBandOnly(OpSetTemporaryPassword, a); oobErr != nil {
		return opRules{}, nil, oobErr
	}
	ttl, err := tokenTTL(in.TTL, defaultTemporaryPasswordTTL)
	if err != nil {
		return opRules{}, nil, err
	}
	shown, canonical := newTemporaryPassword()
	hash, err := s.hasher.Hash(ctx, canonical)
	if err != nil {
		return opRules{}, nil, err
	}
	return r, &tempIssue{opts: in, ttl: ttl, shown: shown, hash: hash}, nil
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
	shown access.Secret
	out   IssuedTemporaryPassword
	opts  TemporaryPasswordOptions
	ttl   time.Duration
}

// issueTemporaryIn is SetTemporaryPassword's change: the actor's
// authority, the mode's refusal of a linked dormant user, then
// issueWriteIn.
func (s *Service) issueTemporaryIn(ctx context.Context, tx Tx, j *journal, a Actor, userID int64, iss *tempIssue) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	target, err := s.adminTargetIn(ctx, tx, OpSetTemporaryPassword, a, userID)
	if err != nil {
		return err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return err
	}
	if mode.dormantFor(target) && !target.OIDC.IsZero() {
		return refuse(ErrSSOLinked)
	}
	return s.issueWriteIn(ctx, tx, j, a, target, iss, mode)
}

// issueWriteIn is an issue's writes for target as tx holds it under the
// stored mode: target with its RecoveryGeneration raised, the record and its
// arm's writes.
func (s *Service) issueWriteIn(ctx context.Context, tx Tx, j *journal, a Actor, target *access.User, iss *tempIssue, mode SSOMode) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	dormant := mode.dormantFor(target)
	endRecoveries(target)
	target.UpdatedAt = s.now()
	if err := tx.UpdateUser(ctx, target); err != nil {
		return err
	}
	now := s.stamp()
	rec := access.TemporaryPassword{UserID: target.ID, Hash: iss.hash, CreatedAt: now, ExpiresAt: now.Add(iss.ttl), Dormant: dormant}
	if err := tx.SetTemporaryPassword(ctx, rec); err != nil {
		return err
	}
	iss.out = IssuedTemporaryPassword{ExpiresAt: rec.ExpiresAt, Dormant: dormant, PasswordKept: dormant && !target.PasswordHash.IsZero()}
	actor := eventActor(a)
	j.add(Event{Kind: EventTemporaryPasswordSet, At: s.now(), UserID: target.ID, Actor: actor})
	if !dormant {
		if err := s.clearLocalIn(ctx, tx, target); err != nil {
			return err
		}
	}
	counts, err := s.revokeForIssueIn(ctx, tx, j, target, iss.opts, actor)
	iss.out.Counts = counts
	return err
}

// clearLocalIn deletes u's password, TOTP and recovery code with their
// failure records inside tx, so a password an attacker knew stops working.
func (s *Service) clearLocalIn(ctx context.Context, tx Tx, u *access.User) error {
	if !u.PasswordHash.IsZero() {
		u.PasswordHash, u.UpdatedAt = access.Hash{}, s.now()
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
	}
	if err := tx.DeleteTOTP(ctx, u.ID); err != nil {
		return err
	}
	if err := tx.DeleteRecoveryCode(ctx, u.ID); err != nil {
		return err
	}
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.Username), countedMethods)
}

// revokeForIssueIn is an issue's revocations inside tx: the passkeys under
// RevokePasskeys, the keys and their tokens unless KeepKeys, then every
// session, each journalled and counted.
func (s *Service) revokeForIssueIn(ctx context.Context, tx Tx, j *journal, u *access.User, in TemporaryPasswordOptions, actor EventActor) (RecoveryCounts, error) {
	var counts RecoveryCounts
	if in.RevokePasskeys {
		ids, err := tx.DeleteUserPasskeys(ctx, u.ID)
		if err != nil {
			return RecoveryCounts{}, err
		}
		slices.Sort(ids)
		for _, id := range ids {
			j.add(Event{Kind: EventPasskeyRemoved, At: s.now(), UserID: u.ID, PasskeyID: id, Actor: actor})
		}
		counts.Passkeys = len(ids)
	}
	if !in.KeepKeys {
		keys, err := deleteUserKeys(ctx, tx, u.ID)
		if err != nil {
			return RecoveryCounts{}, err
		}
		s.addKeysRevoked(j, u.ID, keys, actor)
		counts.Keys = len(keys)
	}
	sessions, err := s.endSessionsIn(ctx, tx, j, u.ID, "", actor)
	if err != nil {
		return RecoveryCounts{}, err
	}
	counts.Sessions = len(sessions)
	return counts, nil
}
