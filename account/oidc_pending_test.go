package account_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// TestPendingCookie_RFC6265bis: a not-linked callback on a secure request
// sets the pending cookie with the __Host- prefix (RFC 6265bis §4.1.3.2:
// Secure, Path=/ and no Domain), HttpOnly, SameSite=Lax, which a top-level
// navigation back from the identity provider sends (RFC 6265bis §5.6.7.1),
// and Max-Age 600.
func TestPendingCookie_RFC6265bis(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
	c := notLinked(t, f.svc, localClient, f.signInFlow(t))
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || c.Path != "/" || c.Domain != "" {
		t.Errorf("pending cookie %+v, want __Host- prefixed, Secure, Path=/ and no Domain", c)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 600 {
		t.Errorf("pending cookie %+v, want HttpOnly, SameSite=Lax and Max-Age 600", c)
	}
}

// TestPendingLifetime: the pending link opens for ten minutes after its
// callback on Config.Now, the clock every other expiry of the Service
// reads, and not after.
func TestPendingLifetime(t *testing.T) {
	t.Parallel()
	var ahead atomic.Int64
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: func(c *account.Config) {
		c.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	}})
	cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
	ahead.Store(int64(10*time.Minute - 5*time.Second))
	if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); err != nil {
		t.Errorf("PendingOIDC just inside ten minutes on Config.Now = %v, want the link", err)
	}
	ahead.Store(int64(10*time.Minute + 5*time.Second))
	if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("PendingOIDC past ten minutes on Config.Now = %v, want ErrNotFound", err)
	}
}

// TestPendingSealer: under one Config.PendingSealer a pending link set
// before a restart opens after it; under the ephemeral sealer a nil one
// gives, it does not.
func TestPendingSealer(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	key, err := access.NewSealer(access.GenerateSealerKey())
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	// One store across the restarts, as a deployment keeps its store: the
	// pending attempt lives there, and one Service runs over it at a time.
	fs := newFaultStore()
	var live *oidcFixture
	service := func(sealer *access.Sealer) *oidcFixture {
		t.Helper()
		if live != nil {
			if err := live.svc.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
		}
		live = newOIDCFixture(t, rig, pwOptions{store: fs, edit: func(c *account.Config) { c.PendingSealer = sealer }})
		return live
	}
	before := service(key)
	cookie := notLinked(t, before.svc, localClient, before.signInFlow(t))
	if v, err := service(key).svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); err != nil || v.Issuer != oidcIssuer {
		t.Errorf("PendingOIDC after a restart under the same PendingSealer = %+v, %v; want the link", v, err)
	}
	if _, err := service(nil).svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("PendingOIDC after a restart under an ephemeral sealer = %v, want ErrNotFound", err)
	}
	ephemeral := service(nil)
	cookie = notLinked(t, ephemeral.svc, localClient, ephemeral.signInFlow(t))
	if _, err := service(nil).svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("an ephemeral sealer's link after a restart = %v, want ErrNotFound", err)
	}
}

// TestPendingTooLarge: a pending link whose cookie a user agent would drop,
// its name and value over 4096 octets (RFC 6265bis §5.6), or that Seal
// refuses sets no cookie, and the callback answers ErrPendingTooLarge with
// no failure redirect and one WARN naming the payload's size. The size
// moves with preferred_username, which the pending link carries as its
// hint with no bound of its own.
func TestPendingTooLarge(t *testing.T) {
	t.Parallel()
	type answer struct {
		err     error
		cookie  *http.Cookie
		target  string
		name    string
		payload int // the WARN's payload_bytes, -1 for no WARN
	}
	// The session cookie's base name is two octets, so the pending
	// cookie's name leaves value lengths of 4096 and 4097 octets in total
	// that a sealed payload reaches: an unpadded base64url length is never
	// 1 mod 4 (RFC 4648 §5).
	callback := func(t *testing.T, hint string) answer {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{PreferredUsername: &hint}), pwOptions{cookie: "ab"})
		cb := f.signInFlow(t)
		rec := httptest.NewRecorder()
		_, target, err := f.svc.OIDCFinish(t.Context(), localClient, cb.p, rec, cb.r, cb.query)
		a := answer{err: err, cookie: pendingCookieOf(f.svc, rec), target: target, payload: -1, name: pendingCookieName(f.svc)}
		recs := f.logs.Records("does not fit its cookie")
		if len(recs) > 1 || len(recs) == 1 && recs[0].Level != slog.LevelWarn {
			t.Fatalf("logs %v, want at most one WARN", recs)
		}
		if len(recs) == 1 {
			recs[0].Attrs(func(at slog.Attr) bool {
				if at.Key == "payload_bytes" {
					a.payload = int(at.Value.Int64())
				}
				return true
			})
		}
		return a
	}
	refused := func(t *testing.T, a answer) {
		t.Helper()
		if !errors.Is(a.err, account.ErrPendingTooLarge) || a.target != "" || a.cookie != nil || a.payload < 0 {
			t.Errorf("callback = %v, redirect %q, pending cookie %v, WARN payload %d; want ErrPendingTooLarge, none, none and one WARN", a.err, a.target, a.cookie, a.payload)
		}
	}
	const sealRefused = 4 << 10
	over := callback(t, strings.Repeat("u", sealRefused))
	if over.payload <= access.MaxSealPayload {
		t.Fatalf("a %d-byte hint gave a %d-byte payload, want one past MaxSealPayload", sealRefused, over.payload)
	}
	overhead := over.payload - sealRefused
	// The value is the unpadded base64url of the nonce, the expiry frame,
	// the payload and the tag, 40 octets besides the payload.
	sealed := func(payload int) int { return ((payload+40)*8 + 5) / 6 }
	// hintFor is the hint whose cookie's name and value are total octets.
	hintFor := func(t *testing.T, total int) string {
		t.Helper()
		for p := overhead; p <= access.MaxSealPayload; p++ {
			if len(over.name)+sealed(p) == total {
				return strings.Repeat("u", p-overhead)
			}
		}
		t.Fatalf("no payload gives a %d-octet cookie named %q", total, over.name)
		return ""
	}
	t.Run("seal_refuses", func(t *testing.T) { refused(t, over) })
	t.Run("cookie_over_4096", func(t *testing.T) {
		t.Parallel()
		a := callback(t, strings.Repeat("u", access.MaxSealPayload-overhead))
		refused(t, a)
		if a.payload != access.MaxSealPayload {
			t.Errorf("payload %d, want MaxSealPayload, which Seal accepts", a.payload)
		}
	})
	t.Run("fits_at_4096", func(t *testing.T) {
		t.Parallel()
		a := callback(t, hintFor(t, 4096))
		if a.err != nil || a.cookie == nil || len(a.cookie.Name)+len(a.cookie.Value) != 4096 {
			t.Errorf("callback = %v, pending cookie %v; want the cookie set, its name and value 4096 octets", a.err, a.cookie)
		}
	})
	t.Run("4097", func(t *testing.T) {
		t.Parallel()
		refused(t, callback(t, hintFor(t, 4097)))
	})
}

// TestLinkPendingChargesNothing: the link from a session charges no
// request window, so a signed-in user on an address whose anonymous budget
// the pending reads spent still links the identity they showed.
func TestLinkPendingChargesNothing(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{limiter: func(c *ratelimit.Config) { c.Request = ratelimit.Rate{Limit: 1, Window: time.Hour} }})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	pr, _ := f.signedInVia(t, u, access.MethodPassword)
	pending := linkCookie(t, f.svc, f.rig.identity(), pr)
	pendingView(t, f.svc, localClient, pending)
	if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), pending)); !errors.Is(err, ratelimit.ErrRefused) {
		t.Fatalf("a second PendingOIDC from the address = %v, want refused: the fixture needs the window spent", err)
	}
	r := pendingRequest(t.Context(), pending)
	r.RemoteAddr = netip.AddrPortFrom(localClient.IP(), 4000).String()
	if _, _, err := f.svc.LinkPendingOIDC(t.Context(), pr, httptest.NewRecorder(), r); err != nil {
		t.Errorf("LinkPendingOIDC from an address whose window is spent = %v, want linked", err)
	}
}

// TestPendingLinkViewHoldsNoSubject: neither a not-linked callback's
// outcome nor the pending view holds the identity's subject, the value
// that names the account at the provider (OpenID Connect Core 1.0 §2);
// only the sealed cookie carries it.
func TestPendingLinkViewHoldsNoSubject(t *testing.T) {
	t.Parallel()
	const subject = "pending-subject-7f3a"
	f := newOIDCFixture(t, rigFor(t, subject), pwOptions{rules: provisioningOn()})
	mustOwner(t, f.mem, "root")
	passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
	out, cookie, err := finishPending(t, f.svc, localClient, f.signInFlow(t))
	if err != nil || out.Kind != account.OutcomeNotLinked || cookie == nil {
		t.Fatalf("OIDCFinish = %+v, %v, pending cookie %v; want NotLinked", out, err, cookie)
	}
	view := pendingView(t, f.svc, localClient, cookie)
	for name, v := range map[string]any{"OIDCOutcome": out, "PendingLinkView": view} {
		if got := textsIn(reflect.ValueOf(v)); slices.Contains(got, subject) {
			t.Errorf("%s holds the subject: %q", name, got)
		}
	}
	for field := range reflect.TypeFor[account.PendingLinkView]().Fields() {
		if field.Type == reflect.TypeFor[access.OIDCIdentity]() || field.Name == "Subject" {
			t.Errorf("PendingLinkView.%s can carry the subject", field.Name)
		}
	}
}

// textsIn is every string v reaches through structs, pointers, slices,
// arrays, maps and interfaces.
func textsIn(v reflect.Value) []string {
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return textsIn(v.Elem())
	case reflect.Struct:
		var out []string
		for _, field := range v.Fields() {
			out = append(out, textsIn(field)...)
		}
		return out
	case reflect.Slice, reflect.Array:
		var out []string
		for i := range v.Len() {
			out = append(out, textsIn(v.Index(i))...)
		}
		return out
	case reflect.Map:
		var out []string
		for it := v.MapRange(); it.Next(); {
			out = append(out, textsIn(it.Key())...)
			out = append(out, textsIn(it.Value())...)
		}
		return out
	}
	return nil
}

// TestPendingInviteVersusOffer: with provisioning off, an invite's pending
// link still offers its creation and a name for it, and a provisioning offer
// offers neither, since CreatePendingOIDC would refuse it.
func TestPendingInviteVersusOffer(t *testing.T) {
	t.Parallel()
	t.Run("offer", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{}, account.Rules{Provisioning: account.Provisioning{Enabled: true}})
		live.set(account.Rules{})
		if v := pendingView(t, f.svc, localClient, cookie); v.CanCreate || v.SuggestedUsername != "" {
			t.Errorf("pending link %+v of an offer with provisioning off, want no creation and no suggested name", v)
		}
	})
	t.Run("invite", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		mustOwner(t, f.mem, "root")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil)))
		if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate || v.SuggestedUsername != accesstest.DefaultIdPUsername+"_2" {
			t.Errorf("pending link %+v of an invite with provisioning off, want the creation and the name %s_2", v, accesstest.DefaultIdPUsername)
		}
	})
}
