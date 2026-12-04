package account

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/cplieger/access"
)

// ConfirmIntent is what a confirm of a pending identity renews its proof
// for: the one submit that may use the renewed proof.
type ConfirmIntent string

// The three intents.
const (
	ConfirmLink      ConfirmIntent = "link"       // LinkPendingOIDC from the session that began the confirm
	ConfirmAdminLink ConfirmIntent = "admin_link" // LinkPendingOIDCByAdmin to Username and its current temporary password
	ConfirmCreate    ConfirmIntent = "create"     // CreatePendingOIDC, which needs no confirm
)

// PendingConfirm is what OIDCStartConfirm begins a confirm for. Username is
// the typed account name, for ConfirmAdminLink alone.
type PendingConfirm struct {
	Intent   ConfirmIntent
	Username string
}

func (i ConfirmIntent) valid() bool {
	return i == ConfirmLink || i == ConfirmAdminLink || i == ConfirmCreate
}

// check is ErrConfirmIntentInvalid for an in that names no intent, or whose
// Username is empty for ConfirmAdminLink or set for another.
func (in *PendingConfirm) check() error {
	if !in.Intent.valid() || (in.Intent == ConfirmAdminLink) != (in.Username != "") {
		return ErrConfirmIntentInvalid
	}
	return nil
}

// errAttemptEnded is a pending cookie whose attempt the store no longer
// holds live: superseded, denied, consumed or lapsed.
var errAttemptEnded = fmt.Errorf("%w: the pending attempt ended", ErrNotFound)

// attemptKey is the store key of subject's attempts at the provider binding
// names: one live attempt per identity and client.
func attemptKey(binding []byte, subject string) access.Hash {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%x;%d:%s", len(binding), binding, len(subject), subject)
	return access.NewHash(hex.EncodeToString(h.Sum(nil)))
}

// attemptRef names one pending attempt in the store. A zero hash names
// whichever attempt key holds, so a denial at a callback ends it unchecked.
type attemptRef struct {
	key  access.Hash
	hash access.Hash
}

// attempt is p's attempt in the store.
func (p *pendingLink) attempt() *attemptRef {
	return &attemptRef{key: attemptKey(p.Binding, p.Subject), hash: access.NewHash(access.HexSHA256(p.Attempt))}
}

// live reports whether reads holds a's attempt unexpired at now; a ref
// with a zero hash is live. The record lapses with its cookie's seal, so a
// write that waited past the cookie's lifetime finds it ended.
func (a *attemptRef) live(ctx context.Context, reads PendingAttemptStore, now time.Time) (bool, error) {
	if a.hash.IsZero() {
		return true, nil
	}
	rec, found, err := reads.PendingAttemptByKey(ctx, a.key)
	if err != nil {
		return false, err
	}
	return found && rec.Attempt.Equal(a.hash) && rec.ExpiresAt.After(now), nil
}

// liveIn refuses, inside tx, an attempt that is not live at now with
// errAttemptEnded.
func (a *attemptRef) liveIn(ctx context.Context, tx Tx, now time.Time) error {
	live, err := a.live(ctx, tx, now)
	switch {
	case err != nil:
		return err
	case !live:
		return refuse(errAttemptEnded)
	}
	return nil
}

// endIn deletes the attempt a's key holds, inside tx.
func (a *attemptRef) endIn(ctx context.Context, tx Tx) error {
	return tx.DeletePendingAttempt(ctx, a.key)
}

// consumeIn ends a's attempt inside tx, refusing one that is not live at
// now with errAttemptEnded.
func (a *attemptRef) consumeIn(ctx context.Context, tx Tx, now time.Time) error {
	if err := a.liveIn(ctx, tx, now); err != nil {
		return err
	}
	return a.endIn(ctx, tx)
}

// writeAttempt stores p's attempt, lapsing at exp with its cookie, over any
// older attempt of its identity in one Update, so every older cookie of the
// identity ends. held, a confirm's attempt, must still be live there: of two
// confirms from one cookie, the first to commit wins and the other is
// errAttemptEnded.
func (s *Service) writeAttempt(ctx context.Context, p *pendingLink, held *attemptRef, exp time.Time) error {
	next := p.attempt()
	return s.update(ctx, func(tx Tx) error {
		if held != nil {
			if err := held.liveIn(ctx, tx, s.now()); err != nil {
				return err
			}
		}
		return tx.SetPendingAttempt(ctx, PendingAttempt{Key: next.key, Attempt: next.hash, ExpiresAt: exp})
	})
}

// boundDigest is the digest a confirm for intent binds: the user and its
// session ID for ConfirmLink, the user and its temporary password's stored
// hash for ConfirmAdminLink.
func boundDigest(intent ConfirmIntent, userID int64, value string) []byte {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s;%d;%d:%s", len(intent), intent, userID, len(value), value)
	return h.Sum(nil)
}

// confirmFrame is what a confirm flow seals for its callback: the intent,
// the digest of the pending cookie the confirm began from, and the intent's
// bound digest, empty for ConfirmCreate.
type confirmFrame struct {
	intent ConfirmIntent
	cookie []byte
	bound  []byte
}

// confirmCodes are the frame's one-byte intent codes.
var confirmCodes = map[ConfirmIntent]byte{ConfirmLink: 'l', ConfirmAdminLink: 'a', ConfirmCreate: 'c'}

func (f *confirmFrame) encode() []byte {
	b := append([]byte{confirmCodes[f.intent]}, f.cookie...)
	return append(b, f.bound...)
}

// decodeConfirmFrame reverses encode; false for a frame encode cannot
// write.
func decodeConfirmFrame(b []byte) (confirmFrame, bool) {
	if len(b) == 0 {
		return confirmFrame{}, false
	}
	var f confirmFrame
	for intent, code := range confirmCodes {
		if code == b[0] {
			f.intent = intent
		}
	}
	rest := b[1:]
	if f.intent == "" || len(rest) < sha256.Size {
		return confirmFrame{}, false
	}
	f.cookie, f.bound = rest[:sha256.Size], rest[sha256.Size:]
	want := sha256.Size
	if f.intent == ConfirmCreate {
		want = 0
	}
	if len(f.bound) != want {
		return confirmFrame{}, false
	}
	return f, true
}

// boundTo reports whether p's proof was confirmed for intent, bound to want.
func (p *pendingLink) boundTo(intent ConfirmIntent, want []byte) bool {
	return p.Intent == intent && len(p.Bound) == sha256.Size && bytes.Equal(p.Bound, want)
}
