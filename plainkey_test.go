package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/sessionrule"
)

// home is an app that takes API keys in clear from 192.168.1.0/24, with one key of ben's.
type home struct {
	*Authenticator
	store *fakeSessionStore
	user  *User
	ca    ClientAddr
	asked int // how often Config.PlainKeys was
}

func newHome(t *testing.T) *home {
	t.Helper()
	h := &home{store: newFakeSessionStore(), user: &User{Username: "ben", Enabled: true, Rights: []string{RightUsers, RightAPIKeys, "read"}}}
	h.ca = ClientAddr{Peer: netip.MustParseAddr("192.168.1.30"), Direct: true}
	if err := h.store.CreateUser(t.Context(), h.user); err != nil {
		t.Fatal(err)
	}
	var err error
	h.Authenticator, err = New(h.store, Config{
		ClientAddr: func(*http.Request) ClientAddr { return h.ca },
		PlainKeys: func(c ClientAddr) bool {
			h.asked++
			return c.Direct && netip.MustParsePrefix("192.168.1.0/24").Contains(c.Peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *home) key(t *testing.T, rights ...string) string {
	t.Helper()
	k, err := GenerateAPIKey("home_")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.CreateAPIKey(t.Context(), &Key{UserID: h.user.ID, Label: k.DisplaySuffix, Rights: rights, KeyHash: k.Hash, KeyPrefix: k.DisplayPrefix, KeySuffix: k.DisplaySuffix, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return k.Plaintext.Reveal()
}

func (*home) ask(t *testing.T, edit ...func(*http.Request)) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://192.168.1.20:8080/api/stats", http.NoBody)
	for _, f := range edit {
		f(r)
	}
	return r
}

func bearing(key string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key) }
}

// TestAKeyInClearAtHome: a key that may read works over plain HTTP from the home network,
// and says of itself that it came in clear, so whatever needs HTTPS still refuses it.
func TestAKeyInClearAtHome(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	p, err := h.Authenticate(h.ask(t, bearing(h.key(t, "read"))))
	if err != nil || !p.IsAPIKey() || !p.May("read") || p.Secure || p.IP != h.ca.Peer {
		t.Fatalf("Authenticate = %+v, %v; want ben's key, in clear, from %s", p, err, h.ca.Peer)
	}
	if again, err := h.Recheck(t.Context(), p); err != nil || again.Secure {
		t.Errorf("Recheck = %+v, %v; want the same", again, err)
	}
	if err := RequireRecentAuth(p, time.Hour, time.Now()); err == nil {
		t.Error("a key in clear passes for a recent sign-in")
	}
}

// TestAKeyThatManagesNeedsHTTPS: a key that may manage people or API keys gets an error
// that says why, also one that was given such a right while its request is open.
func TestAKeyThatManagesNeedsHTTPS(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	for _, right := range []string{RightUsers, RightAPIKeys, RightSignIn} {
		_, err := h.Authenticate(h.ask(t, bearing(h.key(t, "read", right))))
		e, ok := ErrorFor(err)
		if !errors.Is(err, ErrKeyNeedsHTTPS) || !errors.Is(err, ErrHTTPSRequired) || !ok || e.Code != CodeHTTPSRequired || e.Reason != "key_manages" || e.Status != http.StatusForbidden || e.Detail == NewError(CodeHTTPSRequired, "", nil).Detail {
			t.Errorf("a key with %s = %v, %+v; want 403 %s with %s and a sentence of its own", right, err, e, CodeHTTPSRequired, "key_manages")
		}
	}
	p, err := h.Authenticate(h.ask(t, bearing(h.key(t, "read"))))
	if err != nil {
		t.Fatal(err)
	}
	h.store.mu.Lock()
	for _, k := range h.store.apiKeys {
		k.Rights = []string{"read", RightUsers}
	}
	h.store.mu.Unlock()
	if _, err := h.Recheck(t.Context(), p); !errors.Is(err, ErrKeyNeedsHTTPS) {
		t.Errorf("once it may manage people Recheck = %v, want ErrKeyNeedsHTTPS", err)
	}
}

// TestAKeyInClearOfSomebodyLetGo: whoever the login service lets in no more is refused with
// their key over plain HTTP as over HTTPS, though the store still has both as they were.
func TestAKeyInClearOfSomebodyLetGo(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	h.store.mu.Lock()
	for _, u := range h.store.users {
		u.OIDC = OIDCIdentity{Issuer: "https://idp.example", Subject: "ben"}
	}
	h.store.mu.Unlock()
	still := func(context.Context, int64, bool) (bool, error) { return false, sessionrule.ErrAway }
	h.still.Store(&still)
	r := h.ask(t, bearing(h.key(t, "read")))
	for _, secure := range []bool{true, false} {
		h.ca.Secure = secure
		if p, err := h.Authenticate(r); !errors.Is(err, ErrAccountDisabled) || failreason.Of(err) != failreason.ProviderWithdrew {
			t.Errorf("over HTTPS %t: Authenticate = %+v, %v; want the key refused as withdrawn", secure, p, err)
		}
	}
}

// TestTheOwnerHearsOfAKeySentInClear: only the script sees the refusal, so the log says
// which key is to be deleted, and never the key.
func TestTheOwnerHearsOfAKeySentInClear(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	logger, logs := capture.New()
	h.cfg.Logger = logger
	key := h.key(t, RightUsers)
	_, _ = h.Authenticate(h.ask(t, bearing(h.key(t, "read"))))
	if n := logs.CountMsg("access.api_key.sent_in_clear"); n != 0 {
		t.Errorf("a key that may read left %d lines, want none", n)
	}
	_, _ = h.Authenticate(h.ask(t, bearing(key)))
	lines := logs.Records("access.api_key.sent_in_clear")
	if len(lines) != 1 {
		t.Fatalf("%d lines, want one", len(lines))
	}
	said := map[string]string{}
	lines[0].Attrs(func(a slog.Attr) bool { said[a.Key] = a.Value.String(); return true })
	if said["key_id"] == "" || said["key_id"] == "0" || said["peer"] != "192.168.1.30" || strings.Contains(fmt.Sprint(said), key) {
		t.Errorf("the line says %v, want the key's ID and the peer", said)
	}
}

// TestWhatElseComesInClear: everything but one key from the home network is refused, and
// nothing is read for it.
func TestWhatElseComesInClear(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit  func(h *home, r *http.Request)
		asked int
	}{
		"nothing":     {edit: func(_ *home, r *http.Request) { r.Header.Del("Authorization") }},
		"basic":       {edit: func(_ *home, r *http.Request) { r.SetBasicAuth("ben", "a password") }},
		"two_headers": {edit: func(_ *home, r *http.Request) { r.Header.Add("Authorization", "Bearer x") }},
		"a_session_beside_it": {edit: func(h *home, r *http.Request) {
			c := h.Cookie()
			r.AddCookie(&http.Cookie{Name: c.CookieName(), Value: "x"})
		}},
		"a_device_beside_it": {edit: func(h *home, r *http.Request) {
			d := h.Cookie().Derive("device", http.SameSiteLaxMode)
			r.AddCookie(&http.Cookie{Name: d.CookieName(), Value: "x"})
		}},
		"from_elsewhere":  {edit: func(h *home, _ *http.Request) { h.ca.Peer = netip.MustParseAddr("203.0.113.9") }, asked: 1},
		"through_a_proxy": {edit: func(h *home, _ *http.Request) { h.ca.Direct = false }, asked: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHome(t)
			r := h.ask(t, bearing(h.key(t, "read")))
			tc.edit(h, r)
			if p, err := h.Authenticate(r); !errors.Is(err, ErrHTTPSRequired) || errors.Is(err, ErrKeyNeedsHTTPS) {
				t.Errorf("Authenticate = %+v, %v; want ErrHTTPSRequired and no more", p, err)
			}
			if h.asked != tc.asked {
				t.Errorf("PlainKeys was asked %d times, want %d", h.asked, tc.asked)
			}
		})
	}
	h := newHome(t)
	h.ca.Peer = netip.MustParseAddr("192.168.1.30")
	if _, err := h.Authenticate(h.ask(t, bearing("home_0123456789abcdef"))); !errors.Is(err, ErrInvalidAPIKey) {
		t.Errorf("a key nobody has = %v, want ErrInvalidAPIKey", err)
	}
	h.ca.Secure = true
	h.asked = 0
	if p, err := h.Authenticate(h.ask(t, bearing(h.key(t, "read", RightUsers)))); err != nil || !p.Secure || h.asked != 0 {
		t.Errorf("over HTTPS a key that manages = %+v, %v, PlainKeys asked %d times; want it as ever", p, err, h.asked)
	}
}

// TestTheBypassStaysOnHTTPS: a bypass opens nothing over plain HTTP, and does not make an
// owner of a key.
func TestTheBypassStaysOnHTTPS(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	h.cfg.Bypass = func() bool { return true }
	if _, err := h.Authenticate(h.ask(t)); !errors.Is(err, ErrHTTPSRequired) {
		t.Errorf("with no key = %v, want ErrHTTPSRequired", err)
	}
	if p, err := h.Authenticate(h.ask(t, bearing(h.key(t, "read")))); err != nil || !p.IsAPIKey() {
		t.Errorf("with a key = %+v, %v; want the key", p, err)
	}
}
