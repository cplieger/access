package account_test

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// frozenPK is newPK whose Service clock reads at, which starts just after
// the wall clock, so a session the fixture signs in on it is recent, with
// edit applied to its Config.
func frozenPK(t *testing.T, edit func(*account.Config)) (*pkFixture, *atomic.Pointer[time.Time]) {
	t.Helper()
	at := &atomic.Pointer[time.Time]{}
	t0 := time.Now().Add(time.Second)
	at.Store(&t0)
	p := newPK(t, pwOptions{edit: func(c *account.Config) {
		c.Now = func() time.Time { return *at.Load() }
		if edit != nil {
			edit(c)
		}
	}})
	return p, at
}

// passkeyHolder is name's password account with dev enrolled as its one
// passkey.
func passkeyHolder(t *testing.T, p *pkFixture, name string) (*access.User, *accesstest.PasskeyDevice) {
	t.Helper()
	u := passwordUser(t, p.mem, p.hasher, name, goodPassword)
	dev := accesstest.NewPasskeyDevice(t)
	p.enrol(t, u, dev)
	return u, dev
}

// TestSealedLoginCeremony checks that a sealed sign-in ceremony is used once,
// by its first verified assertion (WebAuthn L3 §13.4.3), and that only a
// verified use is kept.
func TestSealedLoginCeremony(t *testing.T) {
	t.Parallel()
	t.Run("a_refused_assertion_leaves_it_open", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		alice, dev := passkeyHolder(t, p, "alice")
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		stranger := accesstest.NewPasskeyDevice(t)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(stranger.Assert(pc.Options))); err == nil || errors.Is(err, access.ErrCeremonyInvalid) {
			t.Fatalf("finish with an unregistered passkey = %v, want the assertion refused", err)
		}
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("finish with alice's passkey after the refusal = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("a_finish_at_another_origin_is_refused", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		alice, dev := passkeyHolder(t, p, "alice")
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		body := dev.Assert(pc.Options)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), onPage(localClient, rejectedOrigin(t)), pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("finish from another page origin = %v, want ErrCeremonyInvalid", err)
		}
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("finish from the begin's page origin after the refusal = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("concurrent_replays_sign_in_once", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		alice, dev := passkeyHolder(t, p, "alice")
		before := len(sessionsOf(t, p.mem, alice.ID))
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		body := dev.Assert(pc.Options)
		const replays = 8
		errs := make([]error, replays)
		var wg sync.WaitGroup
		for i := range replays {
			wg.Go(func() {
				_, errs[i] = p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body))
			})
		}
		wg.Wait()
		signedIn := 0
		for i, err := range errs {
			switch {
			case err == nil:
				signedIn++
			case !errors.Is(err, access.ErrCeremonyInvalid):
				t.Errorf("replay %d = %v, want a sign-in or ErrCeremonyInvalid", i, err)
			}
		}
		if after := len(sessionsOf(t, p.mem, alice.ID)); signedIn != 1 || after != before+1 {
			t.Errorf("%d replays signed in %d times and left %d sessions, want once and %d", replays, signedIn, after, before+1)
		}
	})
	t.Run("an_altered_id_does_not_open", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		_, dev := passkeyHolder(t, p, "alice")
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		mid, repl := len(pc.ID)/2, byte('A')
		if pc.ID[mid] == repl {
			repl = 'B'
		}
		for name, id := range map[string]string{"altered": pc.ID[:mid] + string(repl) + pc.ID[mid+1:], "cut": pc.ID[:len(pc.ID)-4]} {
			if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, id, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, access.ErrCeremonyInvalid) {
				t.Errorf("finish of the %s ID = %v, want ErrCeremonyInvalid", name, err)
			}
		}
	})
	t.Run("another_service_cannot_open_it", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		_, dev := passkeyHolder(t, p, "alice")
		pc, err := newPK(t, pwOptions{}).svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("finish of another Service's ceremony = %v, want ErrCeremonyInvalid", err)
		}
	})
	t.Run("it_opens_across_a_key_change", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		alice, dev := passkeyHolder(t, p, "alice")
		t0 := *at.Load()
		if _, err := p.svc.PasskeyLoginBegin(t.Context(), localClient); err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		late := t0.Add(access.PasskeyCeremonyTimeout - time.Minute)
		at.Store(&late)
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		next := t0.Add(access.PasskeyCeremonyTimeout + time.Second)
		at.Store(&next)
		if _, err := p.svc.PasskeyLoginBegin(t.Context(), localClient); err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("finish of a ceremony sealed before a later begin's key = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("a_used_id_is_refused_before_its_body_is_read", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		_, dev := passkeyHolder(t, p, "alice")
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil {
			t.Fatalf("first finish = %v", err)
		}
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, unreadBody{t}); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("finish of a used ID = %v, want ErrCeremonyInvalid", err)
		}
	})
	t.Run("a_failed_custody_write_still_uses_it", func(t *testing.T) {
		t.Parallel()
		edit, reached := failingCustody()
		p := newPK(t, pwOptions{edit: edit})
		_, dev := passkeyHolder(t, p, "alice")
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		body := dev.Assert(pc.Options)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrAuthBackend) || reached.Load() != 1 {
			t.Fatalf("finish with a failing custody write = %v after %d custody writes, want access.ErrAuthBackend after 1", err, reached.Load())
		}
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) || reached.Load() != 1 {
			t.Errorf("the same finish again = %v after %d custody writes, want ErrCeremonyInvalid and no other write: the verified use outlives the failed write", err, reached.Load())
		}
	})
	t.Run("a_stalled_finish_cannot_sign_in_twice", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		alice, dev := passkeyHolder(t, p, "alice")
		_, bobDev := passkeyHolder(t, p, "bob")
		t0 := *at.Load()
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		body := dev.Assert(pc.Options)
		stall := &stallReader{r: bytes.NewReader(body), reading: make(chan struct{}), release: make(chan struct{})}
		stalled := make(chan error, 1)
		go func() {
			_, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, stall)
			stalled <- err
		}()
		<-stall.reading
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Fatalf("the prompt finish = %+v, %v; want alice signed in", out.User, err)
		}
		for i := range 2 {
			later := t0.Add(time.Duration(i+1)*access.PasskeyCeremonyTimeout + time.Minute)
			at.Store(&later)
			if _, err := p.signIn(t.Context(), t, localClient, bobDev); err != nil {
				t.Fatalf("bob's sign-in %d = %v", i+1, err)
			}
		}
		close(stall.release)
		if err := <-stalled; !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("the stalled finish of the used ceremony = %v, want ErrCeremonyInvalid", err)
		}
	})
	t.Run("an_unused_finish_stalled_past_expiry_is_refused", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		_, dev := passkeyHolder(t, p, "alice")
		t0 := *at.Load()
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		stall := &stallReader{r: bytes.NewReader(dev.Assert(pc.Options)), reading: make(chan struct{}), release: make(chan struct{})}
		stalled := make(chan error, 1)
		go func() {
			_, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, stall)
			stalled <- err
		}()
		<-stall.reading
		expired := t0.Add(access.PasskeyCeremonyTimeout)
		at.Store(&expired)
		close(stall.release)
		if err := <-stalled; !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("a finish that opened before its ceremony's expiry and verified at it = %v, want ErrCeremonyInvalid", err)
		}
	})
	t.Run("a_full_share_in_the_sealing_key_frees_when_it_goes", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		alice, dev := passkeyHolder(t, p, "alice")
		t0 := *at.Load()
		fillShare(t, p, dev)
		begun := t0.Add(10 * time.Second)
		at.Store(&begun)
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		retry := refusedFinish(t, p, pc, dev, t0.Add(keyLife).Sub(begun))
		retried := begun.Add(retry)
		at.Store(&retried)
		if out, err := p.signIn(t.Context(), t, localClient, dev); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("a new sign-in at the refusal's RetryAfter, with no request between = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("a_full_share_in_the_previous_key_frees_when_it_goes", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		alice, dev := passkeyHolder(t, p, "alice")
		_, bobDev := passkeyHolder(t, p, "bob")
		t0 := *at.Load()
		fillShare(t, p, dev)
		changed := t0.Add(access.PasskeyCeremonyTimeout + time.Second)
		at.Store(&changed)
		if _, err := p.signIn(t.Context(), t, localClient, bobDev); err != nil {
			t.Fatalf("bob's sign-in under a new key = %v", err)
		}
		begun := changed.Add(time.Minute)
		at.Store(&begun)
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		retry := refusedFinish(t, p, pc, dev, t0.Add(keyLife).Sub(begun))
		early := begun.Add(retry - time.Nanosecond)
		at.Store(&early)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, ratelimit.ErrRefused) {
			t.Fatalf("the refused ceremony finished again just before its RetryAfter = %v, want a *ratelimit.RefusedError", err)
		}
		retried := begun.Add(retry)
		at.Store(&retried)
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("the refused ceremony finished again at its RetryAfter, with no request between = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("a_full_share_waits_only_for_its_own_oldest_key", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		alice, dev := passkeyHolder(t, p, "alice")
		_, bobDev := passkeyHolder(t, p, "bob")
		t0 := *at.Load()
		if _, err := p.signIn(t.Context(), t, localClient, bobDev); err != nil {
			t.Fatalf("bob's sign-in = %v", err)
		}
		changed := t0.Add(access.PasskeyCeremonyTimeout + time.Second)
		at.Store(&changed)
		fillShare(t, p, dev)
		begun := changed.Add(10 * time.Second)
		at.Store(&begun)
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		refusedFinish(t, p, pc, dev, changed.Add(keyLife).Sub(begun))
		late := changed.Add(keyLife - 500*time.Millisecond)
		at.Store(&late)
		if pc, err = p.svc.PasskeyLoginBegin(t.Context(), localClient); err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		refusedFinish(t, p, pc, dev, 500*time.Millisecond)
		gone := changed.Add(keyLife)
		at.Store(&gone)
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("the refused ceremony finished again when alice's key went = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("a_share_split_across_both_keys_frees_with_the_older", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		alice, dev := passkeyHolder(t, p, "alice")
		t0 := *at.Load()
		if _, err := p.signIn(t.Context(), t, localClient, dev); err != nil {
			t.Fatalf("alice's sign-in under the first key = %v", err)
		}
		changed := t0.Add(access.PasskeyCeremonyTimeout + time.Second)
		at.Store(&changed)
		for i := range share - 1 {
			if _, err := p.signIn(t.Context(), t, localClient, dev); err != nil {
				t.Fatalf("alice's sign-in %d under the second key = %v", i+1, err)
			}
		}
		begun := changed.Add(10 * time.Second)
		at.Store(&begun)
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		retry := refusedFinish(t, p, pc, dev, t0.Add(keyLife).Sub(begun))
		early := begun.Add(retry - time.Nanosecond)
		at.Store(&early)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, ratelimit.ErrRefused) {
			t.Fatalf("the refused ceremony finished again just before the first key went = %v, want a *ratelimit.RefusedError", err)
		}
		retried := begun.Add(retry)
		at.Store(&retried)
		if out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options))); err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("the refused ceremony finished again when the first key went with alice's one use = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("a_clock_step_back_cannot_revive_it", func(t *testing.T) {
		t.Parallel()
		p, at := frozenPK(t, nil)
		_, dev := passkeyHolder(t, p, "alice")
		_, bobDev := passkeyHolder(t, p, "bob")
		t0 := *at.Load()
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		body := dev.Assert(pc.Options)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); err != nil {
			t.Fatalf("first finish = %v", err)
		}
		later := t0.Add(access.PasskeyCeremonyTimeout + time.Minute)
		at.Store(&later)
		if _, err := p.signIn(t.Context(), t, localClient, bobDev); err != nil {
			t.Fatalf("bob's sign-in = %v", err)
		}
		back := t0.Add(time.Minute)
		at.Store(&back)
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("finish of the used ceremony after the clock stepped back = %v, want ErrCeremonyInvalid", err)
		}
	})
	t.Run("one_user_fills_only_its_share", func(t *testing.T) {
		t.Parallel()
		p, _ := frozenPK(t, nil)
		_, dev := passkeyHolder(t, p, "alice")
		bob, bobDev := passkeyHolder(t, p, "bob")
		fillShare(t, p, dev)
		if _, err := p.signIn(t.Context(), t, localClient, dev); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("alice's sign-in past her share = %v, want a *ratelimit.RefusedError", err)
		}
		if out, err := p.signIn(t.Context(), t, localClient, bobDev); err != nil || out.User == nil || out.User.ID != bob.ID {
			t.Errorf("bob's sign-in beside alice's full share = %+v, %v; want bob signed in", out.User, err)
		}
	})
}

// share and keyLife are docs/webauthn.md's: a user holds at most 100 uses,
// and a key seals for one ceremony lifetime, then keeps its uses for one
// more.
const (
	share   = 100
	keyLife = 2 * access.PasskeyCeremonyTimeout
)

// fillShare signs dev's user in share times at p's frozen clock.
func fillShare(t *testing.T, p *pkFixture, dev *accesstest.PasskeyDevice) {
	t.Helper()
	for i := range share {
		if _, err := p.signIn(t.Context(), t, localClient, dev); err != nil {
			t.Fatalf("sign-in %d = %v", i+1, err)
		}
	}
}

// refusedFinish finishes pc with dev's assertion, which must be refused
// for a full share retrying after want, and answers that RetryAfter.
func refusedFinish(t *testing.T, p *pkFixture, pc account.PendingCeremony, dev *accesstest.PasskeyDevice, want time.Duration) time.Duration {
	t.Helper()
	_, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
	refused, ok := errors.AsType[*ratelimit.RefusedError](err)
	if !ok || refused.RetryAfter != want {
		t.Fatalf("finish past the share = %v, want a *ratelimit.RefusedError retrying in %s, when the oldest key holding the uses goes", err, want)
	}
	return refused.RetryAfter
}

// unreadBody is a finish body the test fails on reading.
type unreadBody struct{ t *testing.T }

func (u unreadBody) Read([]byte) (int, error) {
	u.t.Error("the finish read the body of a ceremony it must refuse")
	return 0, io.EOF
}

// stallReader is r whose first read closes reading and waits for release.
type stallReader struct {
	r                *bytes.Reader
	reading, release chan struct{}
	once             sync.Once
}

func (s *stallReader) Read(b []byte) (int, error) {
	s.once.Do(func() {
		close(s.reading)
		<-s.release
	})
	return s.r.Read(b)
}
