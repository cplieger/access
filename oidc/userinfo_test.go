package oidc_test

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
)

// answering changes the answer of the UserInfo endpoint.
type answering struct {
	next   http.RoundTripper
	change func(*http.Response)
	body   string // in place of the answer's own, when not empty
	asked  int
}

func (a *answering) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := a.next.RoundTrip(r)
	if err == nil && strings.HasSuffix(r.URL.Path, "/userinfo") {
		a.asked++
		if a.change != nil {
			a.change(res)
		}
		if a.body != "" {
			_ = res.Body.Close()
			res.Body = io.NopCloser(strings.NewReader(a.body))
		}
	}
	return res, err
}

// TestUserInfo_FillsWhatTheIDTokenLeavesOut: OpenID Connect Core 1.0 §5.4
// lets a provider put the profile claims only into the UserInfo answer.
func TestUserInfo_FillsWhatTheIDTokenLeavesOut(t *testing.T) {
	t.Parallel()
	bare := map[string]any{"preferred_username": nil, "email": nil, "email_verified": nil}
	about := map[string]any{"preferred_username": "eve", "email": "eve@example.com", "email_verified": true, "groups": []string{"titles"}, "auth_time": 1, "amr": []string{"pwd"}, "name": "Eve"}
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{Claims: bare, UserInfo: about})
	cfg := configFor(idp)
	cfg.UserInfo, cfg.Groups = true, true
	f := newBrowser(t).run(idp, mustProvider(t, cfg), signIn)
	if f.err != nil {
		t.Fatal(f.err)
	}
	c := f.claims
	if c.PreferredUsername != "eve" || c.Email != "eve@example.com" || !c.EmailVerified || !slices.Equal(c.Strings["groups"], []string{"titles"}) || c.Identity.Subject != accesstest.DefaultIdPSubject {
		t.Errorf("claims = %+v", c)
	}
	if c.AuthTime.Unix() == 1 || c.Strings["amr"] != nil || c.Strings["name"] != nil {
		t.Errorf("taken over although it says how somebody signed in, or nobody asked: %+v", c)
	}
}

// TestUserInfo_TheIDTokenCountsFirst: what is signed is not replaced, and
// nothing is asked when nothing is missing.
func TestUserInfo_TheIDTokenCountsFirst(t *testing.T) {
	t.Parallel()
	about := map[string]any{"preferred_username": "admin", "email": "x@example.com", "groups": []string{"admins"}}
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{UserInfo: about})
	for name, tc := range map[string]struct {
		userInfo, groups bool
		asked            int
	}{"off": {}, "nothing missing": {userInfo: true}, "groups missing": {userInfo: true, groups: true, asked: 1}} {
		cfg := configFor(idp)
		client := *cfg.HTTPClient
		a := &answering{next: client.Transport}
		client.Transport = a
		cfg.HTTPClient, cfg.UserInfo, cfg.Groups = &client, tc.userInfo, tc.groups
		f := newBrowser(t).run(idp, mustProvider(t, cfg), signIn)
		if f.err != nil || a.asked != tc.asked {
			t.Errorf("%s: asked %d times, %v, want %d", name, a.asked, f.err, tc.asked)
		}
		if f.claims.PreferredUsername != accesstest.DefaultIdPUsername || f.claims.Email != accesstest.DefaultIdPEmail {
			t.Errorf("%s: claims = %+v", name, f.claims)
		}
	}
	// Whoever proves it once more needs no more than who they are.
	cfg := configFor(idp)
	client := *cfg.HTTPClient
	a := &answering{next: client.Transport}
	client.Transport = a
	cfg.HTTPClient, cfg.UserInfo, cfg.Groups = &client, true, true
	req := signIn
	req.Intent, req.SessionID, req.SessionDigest, req.UserID = wiring.OIDCStepUp, "1", bytes.Repeat([]byte{1}, 32), 1
	if f := newBrowser(t).run(idp, mustProvider(t, cfg), req); f.err != nil || a.asked != 0 {
		t.Errorf("a step-up: asked %d times, %v", a.asked, f.err)
	}
}

// TestUserInfo_SignedGroupsStay: a name that is missing does not open the
// way for other groups.
func TestUserInfo_SignedGroupsStay(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{Groups: []string{"titles"}, Claims: map[string]any{"preferred_username": nil}, UserInfo: map[string]any{"preferred_username": "eve", "groups": []string{"admins"}}})
	cfg := configFor(idp)
	cfg.UserInfo, cfg.Groups = true, true
	f := newBrowser(t).run(idp, mustProvider(t, cfg), signIn)
	if f.err != nil || f.claims.PreferredUsername != "eve" || !slices.Equal(f.claims.Strings["groups"], []string{"titles"}) {
		t.Errorf("claims = %+v, %v", f.claims, f.err)
	}
}

// TestUserInfo_AnotherSubEndsTheSignIn: Core 1.0 §5.3.2, "the sub Claim in
// the UserInfo Response MUST be verified to exactly match the sub Claim in
// the ID Token".
func TestUserInfo_AnotherSubEndsTheSignIn(t *testing.T) {
	t.Parallel()
	for name, sub := range map[string]any{"another": "somebody-else", "missing": nil, "no text": 7, "longer": accesstest.DefaultIdPSubject + "x"} {
		idp := accesstest.NewIdP(t, accesstest.IdPOptions{Claims: map[string]any{"preferred_username": nil}, UserInfo: map[string]any{"sub": sub, "preferred_username": "eve"}})
		cfg := configFor(idp)
		cfg.UserInfo = true
		if f := newBrowser(t).run(idp, mustProvider(t, cfg), signIn); !errors.Is(f.err, access.ErrOIDCTokenInvalid) {
			t.Errorf("%s: %v", name, f.err)
		}
	}
}

// TestUserInfo_AFailureCostsNobodyTheSignIn: the claims are missing, the log
// says why without the token or the address, and the person is still known.
func TestUserInfo_AFailureCostsNobodyTheSignIn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*http.Response)
		body   string
		none   bool
		log    string
	}{
		"no endpoint": {none: true, log: "names no UserInfo endpoint"},
		"refused":     {change: func(r *http.Response) { r.StatusCode = 403 }, log: "answered 403"},
		"redirect": {change: func(r *http.Response) {
			r.StatusCode = 302
			r.Header.Set("Location", "https://evil.example/")
		}, log: "answered 302"},
		"signed":     {change: func(r *http.Response) { r.Header.Set("Content-Type", "application/jwt") }, log: "not JSON"},
		"no object":  {body: `["sub"]`, log: "not one JSON object"},
		"twice":      {body: `{"sub":"a","sub":"b"}`, log: "not one JSON object"},
		"wrong kind": {body: `{"sub":"` + accesstest.DefaultIdPSubject + `","preferred_username":["eve"]}`, log: "wrong kind"},
		"too large":  {body: strings.Repeat(" ", 1<<20+1), log: "larger than 1 MiB"},
	} {
		o := accesstest.IdPOptions{Claims: map[string]any{"preferred_username": nil}, UserInfo: map[string]any{"preferred_username": "eve"}}
		if tc.none {
			o.UserInfo = nil
		}
		idp := accesstest.NewIdP(t, o)
		cfg := configFor(idp)
		client := *cfg.HTTPClient
		client.Transport = &answering{next: client.Transport, change: tc.change, body: tc.body}
		var log bytes.Buffer
		cfg.HTTPClient, cfg.UserInfo, cfg.Logger = &client, true, slog.New(slog.NewTextHandler(&log, nil))
		f := newBrowser(t).run(idp, mustProvider(t, cfg), signIn)
		if f.err != nil || f.claims.PreferredUsername != "" || f.claims.Identity.Subject != accesstest.DefaultIdPSubject {
			t.Errorf("%s: %+v, %v", name, f.claims, f.err)
		}
		if s := log.String(); !strings.Contains(s, tc.log) || strings.Contains(s, "/userinfo") || strings.Contains(s, "Bearer ") {
			t.Errorf("%s: the log says %q", name, s)
		}
	}
}
