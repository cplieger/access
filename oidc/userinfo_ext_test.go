package oidc_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
)

// asAuthelia are the claims Authelia's ID token leaves out by default:
// https://www.authelia.com/integration/openid-connect/openid-connect-1.0-claims/
var asAuthelia = []string{"email", "email_verified", "preferred_username", "groups"}

// userInfoSays is a UserInfo endpoint that answers body as kind.
func userInfoSays(status int, kind, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// family is a UserInfo answer about the IdP's person with members beside sub.
func family(members string) http.HandlerFunc {
	return userInfoSays(http.StatusOK, "application/json", `{"sub":"`+accesstest.DefaultIdPSubject+`"`+members+`}`)
}

// runNeeding is a whole sign-in through an IdP of o whose caller reads needed,
// with what the provider logged.
func runNeeding(t *testing.T, o accesstest.IdPOptions, needed ...string) (finished, *accesstest.IdP, string) {
	t.Helper()
	idp := accesstest.NewIdP(t, o)
	var logs bytes.Buffer
	cfg := configFor(idp)
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	begin := signIn
	begin.Claims = needed
	return newBrowser(t).run(idp, mustProvider(t, cfg), begin), idp, logs.String()
}

// TestUserInfoFillsTheGaps: OpenID Connect Core 1.0 §5.4: what the scopes
// profile and email ask for comes from the UserInfo endpoint where an access
// token is issued. The ID token's own statements stand, and one it makes is
// never asked for.
func TestUserInfoFillsTheGaps(t *testing.T) {
	t.Parallel()
	groups := []string{"family"}
	for name, tc := range map[string]struct {
		o        accesstest.IdPOptions
		needed   []string
		want     string // email, whether it is verified, preferred_username, groups
		requests int
	}{
		"all_in_the_token": {o: accesstest.IdPOptions{Groups: groups}, needed: []string{"groups"}, want: "accesstest@example.com true accesstest [family]"},
		"nothing_needed":   {o: accesstest.IdPOptions{Groups: groups, AtUserInfo: []string{"groups"}}, want: "accesstest@example.com true accesstest []"},
		"only_there":       {o: accesstest.IdPOptions{Groups: groups, AtUserInfo: asAuthelia}, needed: []string{"groups"}, want: "accesstest@example.com true accesstest [family]", requests: 1},
		"a_name_alone":     {o: accesstest.IdPOptions{AtUserInfo: asAuthelia}, want: "accesstest@example.com true accesstest []", requests: 1},
		"nowhere":          {o: accesstest.IdPOptions{}, needed: []string{"groups"}, want: "accesstest@example.com true accesstest []", requests: 1},
		"an_empty_list_is_an_answer": {
			o: accesstest.IdPOptions{Groups: []string{}, UserInfoHandler: family(`,"groups":["family"]`)}, needed: []string{"groups"}, want: "accesstest@example.com true accesstest []",
		},
		"another_shape_is_an_answer": {
			o: accesstest.IdPOptions{Groups: 7, UserInfoHandler: family(`,"groups":["family"]`)}, needed: []string{"groups"}, want: "accesstest@example.com true accesstest []",
		},
		"null_is_none": {
			o: accesstest.IdPOptions{Claims: map[string]any{"groups": nil}, UserInfoHandler: family(`,"groups":["family"]`)}, needed: []string{"groups"}, want: "accesstest@example.com true accesstest [family]", requests: 1,
		},
		"the_token_wins": {
			o:      accesstest.IdPOptions{UserInfoHandler: family(`,"email":"other@example.com","email_verified":true,"preferred_username":"other","groups":["family"]`)},
			needed: []string{"groups"}, want: "accesstest@example.com true accesstest [family]", requests: 1,
		},
		"no_word_for_the_tokens_address": {
			o:    accesstest.IdPOptions{EmailVerified: false, AtUserInfo: []string{"preferred_username"}, UserInfoHandler: family(`,"email":"accesstest@example.com","email_verified":true,"preferred_username":"kim"`)},
			want: "accesstest@example.com false kim []", requests: 1,
		},
		"nor_the_token_for_its": {
			o:    accesstest.IdPOptions{EmailVerified: true, AtUserInfo: []string{"email", "preferred_username"}, UserInfoHandler: family(`,"email":"boss@example.com"`)},
			want: "boss@example.com false  []", requests: 1,
		},
		"nor_for_a_rule_on_it": {
			o:      accesstest.IdPOptions{Claims: map[string]any{"email_verified": nil}, UserInfoHandler: family(`,"email":"accesstest@example.com","email_verified":"true"`)},
			needed: []string{"email_verified"}, want: "accesstest@example.com false accesstest []",
		},
		"what_no_rule_reads_stays_out": {
			o:    accesstest.IdPOptions{AtUserInfo: asAuthelia, UserInfoHandler: family(`,"preferred_username":"kim","groups":["family"]`)},
			want: " false kim []", requests: 1,
		},
		"the_type_with_a_charset": {
			o:      accesstest.IdPOptions{UserInfoHandler: userInfoSays(http.StatusOK, "application/json; charset=utf-8", `{"sub":"`+accesstest.DefaultIdPSubject+`","groups":["family"]}`)},
			needed: []string{"groups"}, want: "accesstest@example.com true accesstest [family]", requests: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, idp, logs := runNeeding(t, tc.o, tc.needed...)
			if f.err != nil {
				t.Fatalf("Finish: %v", f.err)
			}
			if got := fmt.Sprint(f.claims.Email, " ", f.claims.EmailVerified, " ", f.claims.PreferredUsername, " ", f.claims.Strings["groups"]); got != tc.want {
				t.Errorf("claims = %s, want %s", got, tc.want)
			}
			if n := idp.UserInfoRequests(); n != tc.requests || logs != "" {
				t.Errorf("%d UserInfo requests, logs %q; want %d and nothing logged", n, logs, tc.requests)
			}
		})
	}
}

// TestUserInfoSaysNothingOfTheSignIn: OpenID Connect Core 1.0 §2: when and how
// strongly somebody signed in is the ID token's to say. A rule that reads it is
// no reason to ask, and an answer that states it changes nothing.
func TestUserInfoSaysNothingOfTheSignIn(t *testing.T) {
	t.Parallel()
	says := family(`,"amr":["mfa"],"acr":"gold","auth_time":1,"iss":"https://elsewhere.example","groups":["family"]`)
	f, idp, _ := runNeeding(t, accesstest.IdPOptions{UserInfoHandler: says}, "amr", "acr", "auth_time")
	if f.err != nil || idp.UserInfoRequests() != 0 {
		t.Errorf("rules on amr, acr and auth_time: %v after %d UserInfo requests, want none", f.err, idp.UserInfoRequests())
	}
	f, idp, _ = runNeeding(t, accesstest.IdPOptions{UserInfoHandler: says}, "amr", "acr", "groups")
	if f.err != nil || idp.UserInfoRequests() != 1 {
		t.Fatalf("a rule on groups: %v after %d UserInfo requests, want one", f.err, idp.UserInfoRequests())
	}
	bad, _, _ := runNeeding(t, accesstest.IdPOptions{OmitAuthTime: true, UserInfoHandler: family(`,"auth_time":"yesterday","amr":7,"groups":["family"]`)}, "groups")
	if bad.err != nil || bad.claims.HasAuthTime || !slices.Equal(bad.claims.Strings["groups"], []string{"family"}) {
		t.Errorf("a token without auth_time and an answer that states one = %+v, %v; want the groups and no time", bad.claims, bad.err)
	}
	c := f.claims
	if c.Strings["amr"] != nil || c.Strings["acr"] != nil || c.AuthTime.Unix() == 1 || c.Identity.Issuer != idp.Issuer() || !slices.Equal(c.Strings["groups"], []string{"family"}) {
		t.Errorf("claims = %+v, want the groups alone from UserInfo", c)
	}
}

// TestUserInfoWithoutAnAnswer: an answer that is none (OpenID Connect Core 1.0
// §5.3.2 to §5.3.4) is not used at all. A claim a rule reads is then not known,
// so the flow fails as a provider that is down; a name alone is only logged.
// Neither says what the access token was.
func TestUserInfoWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	const good = `"groups":["family"],"preferred_username":"kim"`
	for name, tc := range map[string]struct {
		says   http.HandlerFunc
		status int
	}{
		"401":            {says: userInfoSays(http.StatusUnauthorized, "application/json", `{`+good+`}`), status: 401},
		"500":            {says: userInfoSays(http.StatusInternalServerError, "text/plain", "down"), status: 500},
		"another_person": {says: userInfoSays(http.StatusOK, "application/json", `{"sub":"somebody else",`+good+`}`)},
		"no_person":      {says: userInfoSays(http.StatusOK, "application/json", `{`+good+`}`)},
		"a_number":       {says: userInfoSays(http.StatusOK, "application/json", `{"sub":7,`+good+`}`)},
		"twice":          {says: family(`,"sub":"somebody else",` + good)},
		"a_signed_one":   {says: userInfoSays(http.StatusOK, "application/jwt", `{"sub":"`+accesstest.DefaultIdPSubject+`",`+good+`}`)},
		"a_page":         {says: userInfoSays(http.StatusOK, "text/html", `{"sub":"`+accesstest.DefaultIdPSubject+`",`+good+`}`)},
		"no_type":        {says: userInfoSays(http.StatusOK, "", `{"sub":"`+accesstest.DefaultIdPSubject+`",`+good+`}`)},
		"no_json":        {says: userInfoSays(http.StatusOK, "application/json", "down")},
		"a_wrong_type":   {says: family(`,"email":7,` + good)},
		"too_long":       {says: family(`,` + good + `,"more":"` + strings.Repeat("x", 1<<20) + `"`)},
		"elsewhere": {says: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, status: 302},
		"cut_off": {says: func(w http.ResponseWriter, _ *http.Request) {
			panic(http.ErrAbortHandler)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var bearer atomic.Pointer[string]
			says := func(w http.ResponseWriter, r *http.Request) {
				token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				bearer.Store(&token)
				tc.says(w, r)
			}
			f, idp, logs := runNeeding(t, accesstest.IdPOptions{AtUserInfo: asAuthelia, UserInfoHandler: says}, "groups")
			de, down := errors.AsType[*access.OIDCDiscoveryError](f.err)
			if !down || de.Status != tc.status || !errors.Is(f.err, access.ErrOIDCDiscovery) || f.claims.Strings["groups"] != nil {
				t.Errorf("a rule on groups: Finish = %+v, %v; want an OIDCDiscoveryError of status %d and no groups", f.claims, f.err, tc.status)
			}
			said := logs + fmt.Sprintf("%+v", f.err)
			if down {
				said += fmt.Sprintf("%+v", de.Unwrap())
			}
			if token := *bearer.Load(); token == "" || strings.Contains(said, token) || strings.Contains(f.err.Error(), idp.Issuer()) {
				t.Errorf("the error %v or the logs %q carry the access token or the endpoint", f.err, logs)
			}
			f, _, logs = runNeeding(t, accesstest.IdPOptions{AtUserInfo: asAuthelia, UserInfoHandler: says})
			if f.err != nil || f.claims.Email != "" || f.claims.PreferredUsername != "" || f.claims.Identity.Subject != accesstest.DefaultIdPSubject {
				t.Errorf("no rule: Finish = %+v, %v; want the person without a name", f.claims, f.err)
			}
			if strings.Count(logs, "level=WARN") != 1 || strings.Contains(logs, *bearer.Load()) {
				t.Errorf("logs %q, want one WARN without the access token", logs)
			}
		})
	}
}

// TestUserInfoAtAnotherAddress: the provider's document says where UserInfo is
// (Discovery 1.0 §3), query included, and what a transport says of a failure
// there reaches no log and no error text.
func TestUserInfoAtAnotherAddress(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/people/me" || r.URL.RawQuery != "tenant=canary-7" || r.Header.Get("Authorization") == "" {
			t.Errorf("UserInfo asked at %s", r.URL)
		}
		family(`,"preferred_username":"kim","groups":["family"]`)(w, r)
	}))
	o := accesstest.IdPOptions{AtUserInfo: asAuthelia, UserInfoEndpoint: srv.URL + "/people/me?tenant=canary-7"}
	if f, _, _ := runNeeding(t, o, "groups"); f.err != nil || !slices.Equal(f.claims.Strings["groups"], []string{"family"}) {
		t.Fatalf("Finish = %+v, %v; want the groups of the other address", f.claims, f.err)
	}
	srv.Close()
	f, _, _ := runNeeding(t, o, "groups")
	if !errors.Is(f.err, access.ErrOIDCDiscovery) || strings.Contains(f.err.Error(), "canary-7") || strings.Contains(f.err.Error(), "people") {
		t.Errorf("Finish with the address gone = %v, want ErrOIDCDiscovery without it", f.err)
	}
	if cause, kept := errors.AsType[*url.Error](f.err); kept {
		t.Errorf("the cause is %v, want the transport's error without the address asked", cause)
	}
	if f, _, logs := runNeeding(t, o); f.err != nil || !strings.Contains(logs, "reason=") || strings.Contains(logs, "canary-7") || strings.Contains(logs, strings.TrimPrefix(srv.URL, "http://")) {
		t.Errorf("without a rule: %v, logs %q; want a WARN without the address", f.err, logs)
	}
}

// TestUserInfoEndpointFromTheDocument: OpenID Connect Discovery 1.0 §3
// recommends the member, so a provider may name none, and nothing is asked then.
// One outside the https rule refuses the document.
func TestUserInfoEndpointFromTheDocument(t *testing.T) {
	t.Parallel()
	for name, endpoint := range map[string]string{"plain_http": "http://idp.example/userinfo", "relative": "/userinfo", "with_a_password": "https://u:p@idp.example/userinfo", "a_port_alone": "https://:443/userinfo", "a_fragment": "https://idp.example/userinfo#me"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := accesstest.NewIdP(t, accesstest.IdPOptions{UserInfoEndpoint: endpoint, TLS: true})
			if _, err := oidc.NewProvider(t.Context(), configFor(idp)); !errors.Is(err, access.ErrOIDCProviderInvalid) || !strings.Contains(err.Error(), "userinfo_endpoint") || strings.Contains(err.Error(), endpoint) {
				t.Errorf("NewProvider = %v, want ErrOIDCProviderInvalid naming userinfo_endpoint and not its value", err)
			}
		})
	}
}
