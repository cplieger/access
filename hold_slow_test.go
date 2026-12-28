package access

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// stuckStore is a recordingStore whose session and key reads, once stuck, do
// not answer before their context ends.
type stuckStore struct {
	*recordingStore
	stuck func() bool
}

func (s *stuckStore) SessionByHash(ctx context.Context, h Hash) (*Session, bool, error) {
	if s.stuck() {
		<-ctx.Done()
		return nil, false, ctx.Err()
	}
	return s.recordingStore.SessionByHash(ctx, h)
}

func (s *stuckStore) SessionByID(ctx context.Context, ref SessionRef) (*Session, bool, error) {
	if s.stuck() {
		<-ctx.Done()
		return nil, false, ctx.Err()
	}
	return s.recordingStore.SessionByID(ctx, ref)
}

// TestHoldEndsWhileTheStoreHangs checks rule 2.10's bounds where a check gets
// no answer: a hold ends at its absolute deadline though a check is under way
// (ASVS 5.0 7.3.2), and otherwise once the check took a whole HoldRecheck.
func TestHoldEndsWhileTheStoreHangs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		left time.Duration // until the session's absolute deadline
		ends time.Duration
		want error
	}{
		{name: "the deadline falls inside the check", left: 20 * time.Second, ends: 20 * time.Second, want: ErrSessionExpired},
		{name: "the check never answers", left: time.Hour, ends: 2 * DefaultHoldRecheck, want: ErrAuthBackend},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newChainFixture(t)
				start := time.Now()
				a := mustAuthenticator(t, &stuckStore{recordingStore: f.store, stuck: func() bool { return time.Since(start) > time.Second }}, Config{})
				token := f.addSession(t, &Session{
					ID: "sess-slow", UserID: f.user.ID, AuthMethod: MethodPassword,
					CreatedAt: start.Add(tt.left - 2*time.Hour), LastActivity: start, AuthTime: start, AbsoluteCap: 2 * time.Hour,
				})
				held, _ := mustHold(t, a, mustAuthenticate(t, a, withSession(bearerRequest(""), token)))
				time.Sleep(tt.ends - time.Nanosecond)
				synctest.Wait()
				wantHeld(t, "just before", held)
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				wantEnded(t, "at the bound", held, tt.want)
			})
		})
	}
}

// TestHoldOfASecretRotatedMeanwhile checks rule 2.10 for a request that
// presented a key's secret before a rotation and is held after it: it is a
// previous secret's by then, so the new secret's first use ends it.
func TestHoldOfASecretRotatedMeanwhile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		p := mustAuthenticate(t, a, bearerRequest(f.key))
		current := rotateKey(t, f.store, f.keyID, f.key, time.Now().Add(time.Hour))
		held, _ := mustHold(t, a, p)
		used(t, a, bearerRequest(current))
		wantKeyRetiredEnd(t, "as RecordUse returns", held, f.keyID)
	})
}
