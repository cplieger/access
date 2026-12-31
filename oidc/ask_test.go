package oidc_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/sealed"
)

// asker is somebody who signed in through an IdP that is asked about people
// later.
type asker struct {
	idp  *accesstest.IdP
	p    *oidc.Provider
	ops  wiring.OIDCOps
	key  wiring.OIDCKey
	last url.Values // the request the sign-in went to the provider with
	now  *atomic.Int64
}

// newAsker signs in at an IdP of o, whose caller reads groups.
func newAsker(t *testing.T, o accesstest.IdPOptions, edit ...func(*oidc.Config)) *asker {
	t.Helper()
	a := &asker{now: &atomic.Int64{}}
	a.now.Store(time.Now().Unix())
	o.Now = func() time.Time { return time.Unix(a.now.Load(), 0) }
	a.idp = accesstest.NewIdP(t, o)
	cfg := configFor(a.idp)
	cfg.Now, cfg.LastingKeys = o.Now, sealed.NewEphemeral()
	for _, e := range edit {
		e(&cfg)
	}
	a.p = mustProvider(t, cfg)
	var ok bool
	if a.ops, ok = wiring.ResolveOIDC(oidc.Method(a.p)); !ok || a.ops.Ask == nil {
		t.Fatal("a provider with LastingKeys has no Ask")
	}
	begin := signIn
	begin.Claims = []string{"groups"}
	got := newBrowser(t).run(a.idp, a.p, begin)
	if got.err != nil {
		t.Fatalf("the sign-in = %v", got.err)
	}
	a.key = got.claims.Key
	if auth := a.idp.Authorizations(); len(auth) > 0 {
		a.last = auth[len(auth)-1]
	}
	return a
}

// ask asks with the key a holds, and keeps the next one.
func (a *asker) ask(t *testing.T) wiring.OIDCAnswer {
	t.Helper()
	return a.ops.Ask(t.Context(), a.key.Sealed, []string{"groups"}, func(k wiring.OIDCKey) error { a.key = k; return nil })
}

var family1 = accesstest.IdPOptions{LastingKeys: true, Groups: []string{"family"}}

// OpenID Connect Core 1.0 §12 and RFC 6749 §6: each answer brings the claims of
// that moment, and another key that the next question is asked with.
func TestAskAboutSomebody(t *testing.T) {
	t.Parallel()
	a := newAsker(t, family1)
	if !slices.Contains(strings.Fields(a.last.Get("scope")), "offline_access") || a.key.Sealed == "" {
		t.Fatalf("the sign-in asked for %q and brought the key %q, want offline_access asked for and a key", a.last.Get("scope"), a.key.Sealed)
	}
	for range 3 {
		before := a.key.Sealed
		got := a.ask(t)
		if got.Outcome != wiring.OIDCGood || !got.Sent || got.Claims.Name() != accesstest.DefaultIdPEmail || !slices.Equal(got.Claims.Strings["groups"], []string{"family"}) || a.key.Sealed == before {
			t.Fatalf("Ask = %+v, key changed %t; want the person with their groups and another key", got, a.key.Sealed != before)
		}
	}
	a.idp.Change(map[string]any{"groups": []string{"guests"}})
	if got := a.ask(t); got.Outcome != wiring.OIDCGood || !slices.Equal(got.Claims.Strings["groups"], []string{"guests"}) {
		t.Errorf("after a change of groups Ask = %+v, want the new ones", got)
	}
	a.idp.Change(map[string]any{"groups": nil})
	if got := a.ask(t); got.Outcome != wiring.OIDCGood || len(got.Claims.Strings["groups"]) != 0 {
		t.Errorf("out of every group Ask = %+v, want none", got)
	}
	a.idp.Change(map[string]any{"email": nil, "preferred_username": nil})
	if got := a.ask(t); got.Outcome != wiring.OIDCGone {
		t.Errorf("without a name any more Ask = %+v, want gone", got)
	}
	a.idp.Forget()
	if got := a.ask(t); got.Outcome != wiring.OIDCRefused || got.Code != "invalid_grant" || got.Status != http.StatusBadRequest {
		t.Errorf("for somebody switched off Ask = %+v, want a refusal", got)
	}
}

// answers is a Refresh that answers status and body, after how the read services
// do: PROVIDERS are named at each case.
func answers(status int, body string) func(http.ResponseWriter, *http.Request, http.Handler) {
	return func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// What a refusal means is each service's own: read in their code and pages on 30
// December 2026.
func TestAskIsRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		answer func(http.ResponseWriter, *http.Request, http.Handler)
		want   wiring.OIDCOutcome
		code   string
	}{
		"most":                       {answers(400, `{"error":"invalid_grant"}`), wiring.OIDCRefused, "invalid_grant"},
		"auth0_deleted":              {answers(403, `{"error":"invalid_grant"}`), wiring.OIDCRefused, "invalid_grant"},
		"pocket_id_out_of_the_group": {answers(403, `{"error":"access_denied"}`), wiring.OIDCDenied, "access_denied"},
		"entra_wants_the_person":     {answers(400, `{"error":"interaction_required"}`), wiring.OIDCRefused, "interaction_required"},
		"zitadel_switched_off":       {answers(400, `{"error":"invalid_request","error_description":"Errors.User.NotActive"}`), wiring.OIDCDenied, "invalid_request"},
		"zitadel_used_key":           {answers(400, `{"error":"invalid_request","error_description":"Errors.OIDCSession.RefreshTokenInvalid"}`), wiring.OIDCRefused, "invalid_request"},
		"zitadel_unreadable_key":     {answers(400, `{"error":"invalid_request","error_description":"Errors.User.RefreshToken.Invalid"}`), wiring.OIDCNoAnswer, "invalid_request"},
		"kanidm_unreadable_key":      {answers(400, `{"error":"invalid_request"}`), wiring.OIDCNoAnswer, "invalid_request"},
		"dex_source_down":            {answers(500, `{"error":"invalid_request"}`), wiring.OIDCNoAnswer, "invalid_request"},
		"a_refusal_with_500":         {answers(500, `{"error":"invalid_grant"}`), wiring.OIDCNoAnswer, "invalid_grant"},
		"too_many":                   {answers(429, `{"error":"access_denied"}`), wiring.OIDCNoAnswer, "access_denied"},
		"zitadel_without_the_grant":  {answers(400, `{"error":"unauthorized_client"}`), wiring.OIDCNotSetUp, "unauthorized_client"},
		"grant_not_ticked":           {answers(400, `{"error":"unsupported_grant_type"}`), wiring.OIDCNotSetUp, "unsupported_grant_type"},
		"another_client_secret":      {answers(401, `{"error":"invalid_client"}`), wiring.OIDCNoAnswer, "invalid_client"},
		"a_code_of_its_own":          {answers(400, `{"error":"<b>so what</b>"}`), wiring.OIDCNoAnswer, "other"},
		"a_page_in_place_of_json":    {answers(502, `<html>bad gateway</html>`), wiring.OIDCNoAnswer, ""},
		"a_token_without_a_token":    {answers(200, `{"token_type":"Bearer"}`), wiring.OIDCNoAnswer, ""},
		"a_token_nobody_signed":      {answers(200, `{"access_token":"x","token_type":"Bearer","id_token":"e30.e30.x"}`), wiring.OIDCNoAnswer, ""},
		"a_redirect_to_somebody_else": {func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}, wiring.OIDCNoAnswer, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := family1
			o.Refresh = tc.answer
			a := newAsker(t, o)
			if got := a.ask(t); got.Outcome != tc.want || got.Code != tc.code || !got.Sent {
				t.Errorf("Ask = %+v, want outcome %d with code %q", got, tc.want, tc.code)
			}
		})
	}
}

// RFC 6749 §6: a refresh brings what the scopes of the sign-in give. A rule that
// reads a claim nobody read then has no answer from this key, whatever it brings.
func TestAClaimThatNobodyReadAtTheSignIn(t *testing.T) {
	t.Parallel()
	a := newAsker(t, family1)
	if got := a.ops.Ask(t.Context(), a.key.Sealed, []string{"groups", "roles"}, func(wiring.OIDCKey) error { return nil }); got.Outcome != wiring.OIDCUnusable || got.Sent {
		t.Errorf("Ask = %+v, want nothing sent", got)
	}
	if got := a.ask(t); got.Outcome != wiring.OIDCGood {
		t.Errorf("for the claims of the sign-in Ask = %+v, want good", got)
	}
}

// Keycloak 26.8.4 refuses the scope of somebody without the role offline_access at
// the token endpoint, and spends the code: seen at a real one on 30 December 2026.
func TestAScopeThatTheTokenEndpointRefuses(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, family1)
	var asked atomic.Int64
	var refused atomic.Bool
	refused.Store(true)
	cfg := configFor(idp)
	cfg.LastingKeys = sealed.NewEphemeral()
	cfg.HTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/token" {
			return idp.Client().Transport.RoundTrip(r)
		}
		asked.Add(1)
		if !refused.Load() { // Keycloak gives a key without the scope too
			resp, err := idp.Client().Transport.RoundTrip(r)
			if err != nil {
				return nil, err
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(strings.NewReader(strings.Replace(string(body), "{", `{"refresh_token":"of the stay",`, 1)))
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
			return resp, err
		}
		rec := httptest.NewRecorder()
		answers(400, `{"error":"not_allowed","error_description":"Offline tokens not allowed for the user or client"}`)(rec, r, nil)
		return rec.Result(), nil
	})}
	p := mustProvider(t, cfg)
	b := newBrowser(t)
	if got := b.run(idp, p, signIn); !errors.Is(got.err, access.ErrOIDCExchange) || asked.Load() != 1 {
		t.Fatalf("the sign-in = %v after %d tries of the code, want it refused after one", got.err, asked.Load())
	}
	header := http.Header{}
	for _, c := range b.jar.Cookies(b.app) {
		header.Add("Cookie", c.Name+"="+c.Value)
	}
	authURL, _, err := b.begin(p, signIn, header)
	if err != nil || strings.Contains(authURL, "offline_access") {
		t.Errorf("that browser's next sign-in = %v at %s, want no such scope", err, authURL)
	}
	refused.Store(false)
	cb, loc := b.authorize(idp, authURL)
	if got := b.finish(p, cb, loc.String()); got.err != nil || got.claims.Key.Sealed != "" {
		t.Errorf("it = %v with a key %t, want signed in with none: that one ends with the stay at Keycloak", got.err, got.claims.Key.Sealed != "")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// OpenID Connect Core 1.0 §12.2: the ID token of a later answer is about the same
// person, and so is what UserInfo says (§5.3.2).
func TestAnAnswerAboutSomebodyElse(t *testing.T) {
	t.Parallel()
	a := newAsker(t, family1)
	a.idp.Change(map[string]any{"sub": "somebody-else"})
	if got := a.ask(t); got.Outcome != wiring.OIDCNoAnswer {
		t.Errorf("Ask = %+v, want no answer", got)
	}
}

// RFC 6749 §10.4: a key used twice can be taken for a stolen one, so a question is
// sent once, whatever happens to its answer, and in the way of the sign-in.
func TestAskIsSentOnce(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		lost, inBody bool
	}{"answered": {}, "lost": {lost: true}, "client_in_the_body": {inBody: true}, "client_in_the_body_lost": {inBody: true, lost: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var sent atomic.Int32
			o := family1
			o.Refresh = func(w http.ResponseWriter, r *http.Request, own http.Handler) {
				sent.Add(1)
				if _, _, basic := r.BasicAuth(); basic == tc.inBody {
					t.Errorf("the client is named in the header %t, want %t", basic, !tc.inBody)
				}
				if tc.lost {
					own.ServeHTTP(httptest.NewRecorder(), r)
					panic(http.ErrAbortHandler)
				}
				own.ServeHTTP(w, r)
			}
			a := newAsker(t, o, func(c *oidc.Config) {
				if tc.inBody {
					c.HTTPClient.Transport = noHeader{c.HTTPClient.Transport}
				}
			})
			before := a.key
			got := a.ask(t)
			want := wiring.OIDCGood
			if tc.lost {
				want = wiring.OIDCNoAnswer
			}
			if got.Outcome != want || !got.Sent || sent.Load() != 1 || tc.lost && a.key != before {
				t.Errorf("Ask = %+v after %d requests, want outcome %d after one", got, sent.Load(), want)
			}
		})
	}
}

// noHeader is a provider's side that refuses a client named in the header, as one
// that is set to client_secret_post does.
type noHeader struct{ next http.RoundTripper }

func (n noHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && r.Header.Get("Authorization") != "" {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.WriteString(`{"error":"invalid_client"}`)
		res := w.Result()
		res.Request = r
		return res, nil
	}
	return n.next.RoundTrip(r)
}

// The next key is kept before anything of the answer is looked at: the one before
// is used up. One that cannot be kept is no answer.
func TestAskKeepsTheNextKeyFirst(t *testing.T) {
	t.Parallel()
	o := family1
	o.AtUserInfo = []string{"email", "email_verified", "preferred_username", "groups"}
	a := newAsker(t, o)
	first := a.key
	if got := a.ops.Ask(t.Context(), a.key.Sealed, []string{"groups"}, func(k wiring.OIDCKey) error { a.key = k; return errors.New("full") }); got.Outcome != wiring.OIDCNoAnswer || a.key == first {
		t.Errorf("with a store that fails Ask = %+v, want no answer after the key was offered", got)
	}
	if got := a.ask(t); got.Outcome != wiring.OIDCGood || !slices.Equal(got.Claims.Strings["groups"], []string{"family"}) {
		t.Errorf("with the key that was offered Ask = %+v, want the person", got)
	}
}

// NIST SP 800-57 Part 1 Rev. 5 section 5.3.4: a provider that keeps to one key has
// it sealed under the app's new key with the next question, before the app lets its
// key before go. The end that the provider stated for it stays.
func TestAskSealsAKeyAgain(t *testing.T) {
	t.Parallel()
	keys, err := sealed.OpenKeyFile(t.Context(), filepath.Join(t.TempDir(), "keys", "sealing.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	if err := keys.Create(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The token states another end than the provider, which wins.
	theOne := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1893628800}`)) + ".c2ln"
	o, says := family1, `,"refresh_token":"`+theOne+`","refresh_token_expires_in":3600`
	o.Refresh = func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		w.Header().Set("Content-Type", "application/json")
		if says == "down" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, `{"access_token":"a","token_type":"Bearer"`+says+`}`)
	}
	a := newAsker(t, o, func(c *oidc.Config) { c.LastingKeys = keys.Sealer() })
	a.now.Store(1_700_000_000)
	a.ask(t)
	says = `,"refresh_token":"` + theOne + `"`
	first := a.key.Sealed
	if a.ask(t); a.key.Sealed != first {
		t.Error("a key under the app's key of today was written again")
	}
	idle := sealed.ResealHook{
		Pending: func(context.Context, sealed.ResealInput) (sealed.ResealPending, error) {
			return sealed.ResealPending{}, nil
		},
		Reseal: func(context.Context, sealed.ResealInput) (int, error) { return 0, nil },
	}
	if code := sealed.RunRotateKey(t.Context(), sealed.RotateInput{KeyFile: keys, Hooks: map[string]sealed.ResealHook{"app": idle}}, nil, io.Discard, io.Discard); code != 0 {
		t.Fatalf("the change of the key ended with %d", code)
	}
	says = "down"
	if got := a.ask(t); got.Outcome != wiring.OIDCNoAnswer || a.key.Sealed == first {
		t.Fatalf("Ask = %+v, sealed again %t; want no answer, and the key sealed again all the same", got, a.key.Sealed != first)
	}
	says = "" // RFC 6749 section 6: no key in the answer, so the one there is goes on
	if !a.key.Until.Equal(time.Unix(1_700_003_600, 0)) {
		t.Errorf("it ends at %v now, want the end the provider stated", a.key.Until)
	}
	again := a.key.Sealed
	if a.ask(t); a.key.Sealed != again {
		t.Error("it was sealed a second time")
	}
	says = `,"refresh_token_expires_in":7200`
	if a.ask(t); !a.key.Until.Equal(time.Unix(1_700_007_200, 0)) {
		t.Errorf("it ends at %v, want the later end the provider states of it now", a.key.Until)
	}
	says = `,"refresh_token":"another"`
	if a.ask(t); !a.key.Until.IsZero() {
		t.Errorf("another key ends at %v, want none stated", a.key.Until)
	}
}

// Where a claim stands is each service's own. A place that stated it at the
// sign-in and is silent now says nothing about the person.
func TestAskReadsEachClaimWhereItStands(t *testing.T) {
	t.Parallel()
	noToken := func(w http.ResponseWriter, r *http.Request, own http.Handler) { // an answer without an ID token, which Core §12.2 allows
		rec := httptest.NewRecorder()
		own.ServeHTTP(rec, r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, strings.Replace(rec.Body.String(), `"id_token"`, `"none"`, 1))
	}
	down := func(asked *atomic.Bool, status int, was http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if asked.Load() {
				http.Error(w, "down", status)
				return
			}
			was(w, r)
		}
	}
	person := family(`,"email":"accesstest@example.com","email_verified":true`)
	withGroups := family(`,"email":"accesstest@example.com","email_verified":true,"groups":["family"]`)
	for name, tc := range map[string]struct {
		o      func(o *accesstest.IdPOptions, later *atomic.Bool)
		change map[string]any
		want   wiring.OIDCOutcome
		groups []string
	}{
		"entra_groups_in_the_token_alone": {
			o: func(o *accesstest.IdPOptions, _ *atomic.Bool) { o.UserInfoHandler = person }, want: wiring.OIDCGood, groups: []string{"family"},
		},
		"entra_more_than_200_groups": {
			o:      func(o *accesstest.IdPOptions, _ *atomic.Bool) { o.UserInfoHandler = person },
			change: map[string]any{"groups": nil, "_claim_names": map[string]string{"groups": "src1"}}, want: wiring.OIDCNoAnswer,
		},
		"authelia_old_groups_in_the_token": {
			o: func(o *accesstest.IdPOptions, later *atomic.Bool) {
				o.UserInfoHandler = family(`,"email":"accesstest@example.com","email_verified":true,"groups":[]`)
			},
			want: wiring.OIDCGood,
		},
		"at_userinfo_alone": {
			o: func(o *accesstest.IdPOptions, _ *atomic.Bool) {
				o.AtUserInfo, o.UserInfoHandler = asAuthelia, withGroups
			}, want: wiring.OIDCGood, groups: []string{"family"},
		},
		"userinfo_is_down_and_had_them": {
			o: func(o *accesstest.IdPOptions, later *atomic.Bool) {
				o.AtUserInfo, o.UserInfoHandler = asAuthelia, down(later, http.StatusBadGateway, withGroups)
			}, want: wiring.OIDCNoAnswer,
		},
		"userinfo_is_down_and_had_none": { // the ID token may repeat the groups of the sign-in
			o: func(o *accesstest.IdPOptions, later *atomic.Bool) {
				o.UserInfoHandler = down(later, http.StatusBadGateway, person)
			}, want: wiring.OIDCNoAnswer,
		},
		"userinfo_is_not_for_this_app": {
			o: func(o *accesstest.IdPOptions, later *atomic.Bool) {
				o.UserInfoHandler = down(later, http.StatusForbidden, person)
			}, want: wiring.OIDCGood, groups: []string{"family"},
		},
		"entra_only_says_that_there_are_groups": {
			o:      func(o *accesstest.IdPOptions, _ *atomic.Bool) { o.UserInfoHandler = person },
			change: map[string]any{"groups": nil, "hasgroups": true}, want: wiring.OIDCNoAnswer,
		},
		"no_token_and_it_had_them": {
			o: func(o *accesstest.IdPOptions, _ *atomic.Bool) { o.Refresh, o.UserInfoHandler = noToken, person }, want: wiring.OIDCNoAnswer,
		},
		"no_token_and_userinfo_has_them": {
			o: func(o *accesstest.IdPOptions, _ *atomic.Bool) { o.Refresh, o.UserInfoHandler = noToken, withGroups }, want: wiring.OIDCGood, groups: []string{"family"},
		},
		"zitadel_roles_are_an_object": {
			o: func(o *accesstest.IdPOptions, _ *atomic.Bool) {
				o.Groups = map[string]any{"staff": map[string]string{"1": "x"}, "admin": map[string]string{"1": "x"}}
			},
			want:   wiring.OIDCGood,
			groups: []string{"admin", "staff"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o, later := family1, &atomic.Bool{}
			tc.o(&o, later)
			a := newAsker(t, o)
			later.Store(true)
			a.idp.Change(tc.change)
			if got := a.ask(t); got.Outcome != tc.want || tc.want == wiring.OIDCGood && !slices.Equal(got.Claims.Strings["groups"], tc.groups) {
				t.Errorf("Ask = %+v, want outcome %d with groups %v", got, tc.want, tc.groups)
			}
		})
	}
}

// A key that states when it is taken is not sent outside that time (RFC 7519
// §4.1.4, §4.1.5).
func TestKeyTimes(t *testing.T) {
	t.Parallel()
	jwt := func(claims string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".c2ln"
	}
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }
	for name, tc := range map[string]struct {
		key, more   string
		from, until time.Time
	}{
		"nothing_to_read":        {key: "opaque"},
		"rauthy":                 {key: jwt(`{"nbf":1893456000,"exp":1893628800}`), from: at(1893456000), until: at(1893628800)},
		"keycloak_without_end":   {key: jwt(`{"exp":0}`)},
		"the_last_year_there_is": {key: jwt(`{"exp":253402300799}`), until: at(253402300799)},
		"a_broken_one":           {key: jwt(`{"nbf":"soon"}`)},
		"longer_than_time_goes":  {key: "opaque", more: `,"refresh_token_expires_in":1e30`, until: at(1_700_000_000 + 10_000*366*24*3600)},
		"google_says_it":         {key: "opaque", more: `,"refresh_token_expires_in":3600`, until: at(1_700_003_600)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := family1
			o.Refresh = func(w http.ResponseWriter, r *http.Request, own http.Handler) {
				rec := httptest.NewRecorder()
				own.ServeHTTP(rec, r)
				body := rec.Body.String()
				i := strings.Index(body, `"refresh_token":"`) + len(`"refresh_token":"`)
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, body[:i]+tc.key+body[i+strings.IndexByte(body[i:], '"'):len(body)-1]+tc.more+"}")
			}
			a := newAsker(t, o)
			a.now.Store(1_700_000_000)
			a.ask(t)
			if !a.key.From.Equal(tc.from) || !a.key.Until.Equal(tc.until) {
				t.Errorf("the key is taken from %v until %v, want %v and %v", a.key.From, a.key.Until, tc.from, tc.until)
			}
		})
	}
}

// Who brings no key is not asked about, and a key of another entry opens nothing.
func TestNoKeyToAskWith(t *testing.T) {
	t.Parallel()
	if a := newAsker(t, accesstest.IdPOptions{Groups: []string{"family"}}); a.key.Sealed != "" || slices.Contains(strings.Fields(a.last.Get("scope")), "offline_access") {
		t.Errorf("at a provider that lists no such scope: asked for %q and got a key %t, want neither", a.last.Get("scope"), a.key.Sealed != "")
	}
	idp := accesstest.NewIdP(t, family1)
	quiet, _ := wiring.ResolveOIDC(oidc.Method(mustProvider(t, configFor(idp))))
	if quiet.Ask != nil {
		t.Error("a provider without LastingKeys can be asked")
	}
	a, b := newAsker(t, family1), newAsker(t, family1)
	if got := b.ops.Ask(t.Context(), a.key.Sealed, nil, nil); got.Outcome != wiring.OIDCUnusable || got.Sent {
		t.Errorf("Ask with a key of another provider = %+v, want it unusable and not sent", got)
	}
}

// A provider can list offline_access and refuse it to this client: the browser it
// refused goes without it next time, and no other one. An error in a callback is
// what a visitor writes, so it decides for them alone.
func TestAScopeThatIsRefused(t *testing.T) {
	t.Parallel()
	a := newAsker(t, family1)
	asks := func(b *browser) bool { // whether a sign-in begun there now asks for the scope
		t.Helper()
		header := http.Header{}
		for _, c := range b.jar.Cookies(b.app) {
			header.Add("Cookie", c.Name+"="+c.Value)
		}
		authURL, _, err := b.begin(a.p, signIn, header)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(strings.Fields(u.Query().Get("scope")), "offline_access")
	}
	for code, want := range map[string]bool{"access_denied": true, "invalid_scope": false, "not_allowed": false} { // the last is Keycloak's word
		b := newBrowser(t)
		authURL, _, err := b.begin(a.p, signIn, nil)
		if err != nil {
			t.Fatal(err)
		}
		cb, loc := b.authorize(a.idp, authURL)
		if got := b.finish(a.p, access.OIDCCallback{State: cb.State, Error: code}, loc.String()); got.err == nil {
			t.Fatal("a refused sign-in finished")
		}
		if asks(b) != want {
			t.Errorf("after %s that browser's next sign-in asks for the scope = %t, want %t", code, !want, want)
		}
		if !asks(newBrowser(t)) {
			t.Errorf("after %s another browser's sign-in does not ask for the scope", code)
		}
	}
}
