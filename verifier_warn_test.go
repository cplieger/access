package access

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/warnlimit"
)

const (
	sessionWarnMsg = "access.session.touch_failed"
	keyWarnMsg     = "access.api_key.touch_failed"
)

// warnAttrs returns the attributes of each captured record whose message
// contains msg, in log order.
func warnAttrs(h *capture.Recorder, msg string) []map[string]slog.Value {
	var out []map[string]slog.Value
	for _, r := range h.Records(msg) {
		attrs := map[string]slog.Value{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value
			return true
		})
		out = append(out, attrs)
	}
	return out
}

// checkWarns requires exactly len(want) WARN records for msg, the i-th
// carrying suppressed want[i], where 0 means no suppressed attribute at all,
// and each naming the store error by its class, never its text (OWASP
// Logging Cheat Sheet, "Data to exclude").
func checkWarns(t *testing.T, h *capture.Recorder, msg string, want ...int64) {
	t.Helper()
	for i, r := range h.Records(msg) {
		if r.Level != slog.LevelWarn {
			t.Errorf("record %d for %q at level %v, want WARN", i, msg, r.Level)
		}
	}
	got := warnAttrs(h, msg)
	if len(got) != len(want) {
		t.Fatalf("%q WARNs = %d, want %d", msg, len(got), len(want))
	}
	for i, attrs := range got {
		v, ok := attrs["suppressed"]
		switch {
		case want[i] == 0 && ok:
			t.Errorf("WARN %d carries suppressed %v, want none", i, v)
		case want[i] != 0 && (!ok || v.Kind() != slog.KindInt64 || v.Int64() != want[i]):
			t.Errorf("WARN %d suppressed = (%v, present %v), want %d", i, v, ok, want[i])
		}
		_, session := attrs["session_id"]
		_, key := attrs["api_key_id"]
		if attrs["error_type"].String() != "*errors.errorString" || session == key {
			t.Errorf("WARN %d attributes = %v, want error_type and one of session_id or api_key_id", i, attrs)
		}
		for k, v := range attrs {
			if strings.Contains(v.String(), errWriteFailed.Error()) {
				t.Errorf("WARN %d attribute %s holds the store error's text", i, k)
			}
		}
	}
}

// warnFixture is one verifier over a store whose every write fails; grant
// authenticates one request and reports an error unless it is granted.
type warnFixture struct {
	clock *testClock
	store *recordingStore
	grant func() error
}

// requestAt authenticates one request with the clock set to at.
func (f warnFixture) requestAt(t *testing.T, at time.Time) {
	t.Helper()
	f.clock.Set(at)
	if err := f.grant(); err != nil {
		t.Fatal(err)
	}
}

// TestActivityWarnRateLimited pins the failed-write WARN's rate limit, per
// verifier: the first failure logs at once, later ones within the interval
// only count, and the first after it logs the count. Serial: it asserts on
// captured logs (C18).
func TestActivityWarnRateLimited(t *testing.T) { //nolint:paralleltest // asserts on captured logs
	sessionSetup := func(t *testing.T, logger *slog.Logger) warnFixture {
		t.Helper()
		a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0}, Config{Logger: logger})
		store.writeFails.Store(math.MaxInt32)
		ctx := t.Context()
		return warnFixture{clock: clock, store: store, grant: func() error {
			if p, err := a.Authenticate(sessionRequest(ctx, token)); err != nil || !p.IsSession() {
				return fmt.Errorf("Authenticate = (%+v, %v), want the session despite the failed write", p, err)
			}
			return nil
		}}
	}
	keySetup := func(t *testing.T, logger *slog.Logger) warnFixture {
		t.Helper()
		a, store, clock, key := clockedKey(t, &Key{ID: 9}, Config{Logger: logger})
		store.writeFails.Store(math.MaxInt32)
		return warnFixture{clock: clock, store: store, grant: func() error {
			r := bearerRequest(key)
			p, err := a.Authenticate(r)
			if err == nil {
				err = a.RecordUse(r.Context(), p)
			}
			if err != nil || p.KeyID != 9 {
				return fmt.Errorf("Authenticate and RecordUse = (%+v, %v), want the key despite the failed touch", p, err)
			}
			return nil
		}}
	}
	for _, tc := range []struct {
		setup func(*testing.T, *slog.Logger) warnFixture
		name  string
		msg   string
	}{
		{name: "session", msg: sessionWarnMsg, setup: sessionSetup},
		{name: "key", msg: keyWarnMsg, setup: keySetup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("100 failures within one interval", func(t *testing.T) {
				logger, h := capture.New()
				f := tc.setup(t, logger)
				for i := range 100 {
					f.requestAt(t, sessionT0.Add(time.Duration(i)*500*time.Millisecond))
				}
				checkWarns(t, h, tc.msg, 0)
				f.requestAt(t, sessionT0.Add(61*time.Second))
				checkWarns(t, h, tc.msg, 0, 99)
				// The count restarts at each WARN.
				f.requestAt(t, sessionT0.Add(122*time.Second))
				checkWarns(t, h, tc.msg, 0, 99, 0)
				for _, at := range []time.Duration{123 * time.Second, 124 * time.Second, 125 * time.Second} {
					f.requestAt(t, sessionT0.Add(at))
				}
				f.requestAt(t, sessionT0.Add(183*time.Second))
				checkWarns(t, h, tc.msg, 0, 99, 0, 3)
			})
			t.Run("failures two minutes apart", func(t *testing.T) {
				logger, h := capture.New()
				f := tc.setup(t, logger)
				f.requestAt(t, sessionT0)
				f.requestAt(t, sessionT0.Add(2*time.Minute))
				checkWarns(t, h, tc.msg, 0, 0)
			})
			t.Run("a failure one interval after the last WARN logs", func(t *testing.T) {
				logger, h := capture.New()
				f := tc.setup(t, logger)
				f.requestAt(t, sessionT0)
				f.requestAt(t, sessionT0.Add(warnlimit.Interval))
				checkWarns(t, h, tc.msg, 0, 0)
			})
			t.Run("failures completing out of order", func(t *testing.T) {
				logger, h := capture.New()
				f := tc.setup(t, logger)
				entered := make(chan chan struct{})
				f.store.beforeWrite = func() {
					release := make(chan struct{})
					entered <- release
					<-release
				}
				done := make(chan error, 2)
				start := func() chan struct{} {
					go func() { done <- f.grant() }()
					return <-entered
				}
				first := start() // its write began at sessionT0
				f.clock.Set(sessionT0.Add(30 * time.Second))
				second := start()
				close(second)
				if err := <-done; err != nil {
					t.Error(err)
				}
				f.clock.Set(sessionT0.Add(40 * time.Second))
				close(first)
				if err := <-done; err != nil {
					t.Error(err)
				}
				checkWarns(t, h, tc.msg, 0)
				f.store.beforeWrite = nil
				f.requestAt(t, sessionT0.Add(91*time.Second))
				checkWarns(t, h, tc.msg, 0, 1)
			})
		})
	}
	t.Run("concurrent first failures", func(t *testing.T) {
		logger, h := capture.New()
		clock := &testClock{at: sessionT0}
		entered, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		// The first failure reads sessionT0 and then stalls, as a goroutine
		// descheduled between reading the clock and taking the lock would.
		l := &warnlimit.Limiter{Now: func() time.Time {
			at := clock.Now()
			if calls.Add(1) == 1 {
				close(entered)
				<-release
			}
			return at
		}}
		fail := func(done chan<- struct{}) {
			l.On(logger).Warn(sessionWarnMsg, "session_id", "s", "error_type", "*errors.errorString")
			close(done)
		}
		firstDone, secondDone := make(chan struct{}), make(chan struct{})
		go fail(firstDone)
		<-entered
		clock.Set(sessionT0.Add(30 * time.Second))
		go fail(secondDone)
		// The second failure cannot finish while the first holds the
		// limiter; the wait gives a limiter that reads its clock outside the
		// lock time to log the second failure first.
		select {
		case <-secondDone:
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		<-firstDone
		<-secondDone
		checkWarns(t, h, sessionWarnMsg, 0)
		clock.Set(sessionT0.Add(61 * time.Second))
		l.On(logger).Warn(sessionWarnMsg, "session_id", "s", "error_type", "*errors.errorString")
		checkWarns(t, h, sessionWarnMsg, 0, 1)
	})
	t.Run("a session and a key failure each log", func(t *testing.T) {
		logger, h := capture.New()
		a, store, clock, token := clockedSession(t, &Session{ID: "s", CreatedAt: sessionT0, LastActivity: sessionT0}, Config{Logger: logger})
		g, err := GenerateAPIKey("ak_")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CreateAPIKey(t.Context(), &Key{ID: 9, UserID: 1, KeyHash: g.Hash, KeyPrefix: g.DisplayPrefix}); err != nil {
			t.Fatal(err)
		}
		store.writeFails.Store(math.MaxInt32)
		mustAuthenticate(t, a, sessionRequest(t.Context(), token))
		clock.Set(sessionT0.Add(time.Second))
		used(t, a, bearerRequest(g.Plaintext.Reveal()))
		checkWarns(t, h, sessionWarnMsg, 0)
		checkWarns(t, h, keyWarnMsg, 0)
		if s, k := warnAttrs(h, sessionWarnMsg), warnAttrs(h, keyWarnMsg); s[0]["session_id"].String() != "s" || k[0]["api_key_id"].Int64() != 9 {
			t.Errorf("WARN ids = (session %v, key %v), want (s, 9)", s[0]["session_id"], k[0]["api_key_id"])
		}
	})
}

// proxyWarnMsg is the unlisted-proxy WARN's message, matched by substring.
const proxyWarnMsg = "access.proxy.untrusted"

// TestUnlistedProxyWarn pins the WARN for a request that reads plain but
// says a proxy took it over HTTPS: once per interval with the latest peer
// and the suppressed count, only when the first X-Forwarded-Proto token is
// https, before the plain request's refusal. Serial: it asserts on captured
// logs (C18).
func TestUnlistedProxyWarn(t *testing.T) { //nolint:paralleltest // asserts on captured logs
	peer := netip.MustParseAddr("192.0.2.1")
	// unlisted models an app that lists no proxy: the peer is the client,
	// and only TLS at this server is secure.
	unlisted := func(r *http.Request) ClientAddr {
		return ClientAddr{Peer: netip.MustParseAddrPort(r.RemoteAddr).Addr(), Direct: true, Secure: r.TLS != nil}
	}
	setup := func(t *testing.T) (*Authenticator, *capture.Recorder, *testClock) {
		t.Helper()
		logger, h := capture.New()
		a := mustAuthenticator(t, newFakeSessionStore(), Config{Logger: logger, ClientAddr: unlisted, Bypass: func() bool { return true }})
		clock := &testClock{at: sessionT0}
		setProxyWarnClock(a, clock)
		return a, h, clock
	}
	request := func(target, proto string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.RemoteAddr = "192.0.2.1:4711"
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		return r
	}
	// check requires len(want) WARNs, the i-th naming peer and carrying
	// suppressed want[i], where 0 means no suppressed attribute.
	check := func(t *testing.T, h *capture.Recorder, want ...int64) {
		t.Helper()
		got := warnAttrs(h, proxyWarnMsg)
		if len(got) != len(want) {
			t.Fatalf("unlisted-proxy WARNs = %d, want %d", len(got), len(want))
		}
		for i, r := range h.Records(proxyWarnMsg) {
			if r.Level != slog.LevelWarn {
				t.Errorf("WARN %d at level %v, want WARN", i, r.Level)
			}
		}
		for i, attrs := range got {
			if p, ok := attrs["peer"]; !ok || p.Any() != peer {
				t.Errorf("WARN %d peer = %v (present %v), want %v", i, p, ok, peer)
			}
			v, ok := attrs["suppressed"]
			switch {
			case want[i] == 0 && ok:
				t.Errorf("WARN %d carries suppressed %v, want none", i, v)
			case want[i] != 0 && (!ok || v.Kind() != slog.KindInt64 || v.Int64() != want[i]):
				t.Errorf("WARN %d suppressed = (%v, present %v), want %d", i, v, ok, want[i])
			}
		}
	}
	refused := func(t *testing.T, a *Authenticator, r *http.Request) {
		t.Helper()
		if _, err := a.Authenticate(r); !errors.Is(err, ErrHTTPSRequired) {
			t.Fatalf("Authenticate(plain) = %v, want ErrHTTPSRequired", err)
		}
	}
	t.Run("once per interval", func(t *testing.T) {
		a, h, clock := setup(t)
		refused(t, a, request("http://app.example/", "https"))
		check(t, h, 0)
		clock.Set(sessionT0.Add(30 * time.Second))
		refused(t, a, request("http://app.example/", "https"))
		check(t, h, 0)
		clock.Set(sessionT0.Add(warnlimit.Interval))
		refused(t, a, request("http://app.example/", "https"))
		check(t, h, 0, 1)
	})
	for _, tc := range []struct {
		name   string
		target string
		proto  string
		warns  bool
	}{
		{name: "a list logs by its first token", target: "http://app.example/", proto: "https, http", warns: true},
		{name: "the token in any case and padded", target: "http://app.example/", proto: " HTTPS ,http", warns: true},
		{name: "a first token http", target: "http://app.example/", proto: "http, https"},
		{name: "a plain claim", target: "http://app.example/", proto: "http"},
		{name: "no header", target: "http://app.example/"},
		{name: "a secure request", target: "https://app.example/", proto: "https"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, h, _ := setup(t)
			r := request(tc.target, tc.proto)
			want := unlisted(r)
			p, err := a.Authenticate(r)
			if want.Secure != (err == nil) {
				t.Errorf("Authenticate(secure %t) = %v, want a grant only for a secure request", want.Secure, err)
			}
			if tc.warns {
				check(t, h, 0)
			} else {
				check(t, h)
			}
			if got := a.ClientAddr(r); got != want {
				t.Errorf("ClientAddr = %+v, want the resolver's %+v", got, want)
			}
			if want.Secure && (!p.Secure || p.IP != want.IP()) {
				t.Errorf("Principal (Secure, IP) = (%v, %v), want the resolver's (true, %v)", p.Secure, p.IP, want.IP())
			}
		})
	}
}
