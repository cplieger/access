package webauthn_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/webauthn"
)

// TestRPConfigForURL checks the relying party one public URL gives. Its ID is
// the URL's host, since a passkey is scoped to the RP ID and an origin may use
// its own effective domain (WebAuthn Level 3 §4, "RP ID"), and its one origin
// is the URL's origin, scheme, host and port as a browser serializes it
// (WHATWG URL §4.2 "origin"), so New accepts it and CheckOrigin admits that
// origin and no other (WebAuthn Level 3 §13.4.9). A path, query or fragment
// names no part of an origin.
func TestRPConfigForURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, url, id, origin string
		refused               []string // origins of the same host the relying party refuses
	}{
		{name: "default_port", url: "https://app.example", id: "app.example", origin: "https://app.example", refused: []string{"https://app.example:8443"}},
		{name: "own_port_path_query_fragment", url: "https://app.example:8443/base/?tab=1#top", id: "app.example", origin: "https://app.example:8443", refused: []string{"https://app.example"}},
		{name: "case_and_default_port_folded", url: "HTTPS://App.Example:443/", id: "app.example", origin: "https://app.example"},
		{name: "subdomain", url: "https://auth.app.example", id: "auth.app.example", origin: "https://auth.app.example", refused: []string{"https://other.auth.app.example"}},
		{name: "localhost_over_https", url: "https://localhost:8443", id: "localhost", origin: "https://localhost:8443", refused: []string{"http://localhost"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := webauthn.RPConfigForURL(tc.url, "Example")
			if err != nil {
				t.Fatalf("RPConfigForURL(%q) = %v", tc.url, err)
			}
			want := webauthn.RPConfig{ID: tc.id, DisplayName: "Example", Origins: []string{tc.origin}}
			if cfg.ID != want.ID || cfg.DisplayName != want.DisplayName || !slices.Equal(cfg.Origins, want.Origins) || cfg.AllowSubdomains {
				t.Fatalf("RPConfigForURL(%q) = %+v, want %+v", tc.url, cfg, want)
			}
			rp, err := webauthn.New(cfg)
			if err != nil {
				t.Fatalf("New(%+v) = %v", cfg, err)
			}
			if err := rp.CheckOrigin(origin(t, tc.origin)); err != nil {
				t.Errorf("CheckOrigin(%s) = %v, want the public URL's origin admitted", tc.origin, err)
			}
			for _, other := range tc.refused {
				if err := rp.CheckOrigin(origin(t, other)); err == nil {
					t.Errorf("CheckOrigin(%s) = nil, want an origin other than the public URL's refused", other)
				}
			}
		})
	}
}

// TestRPConfigForURLNoRelyingParty checks the public URLs no passkey can run
// at: plain http, since the security standard's rule 1.9 gives passkeys
// exact https origins only, at localhost too, which WebAuthn alone would
// admit as a secure context; and an IP address or a host that is not a valid
// domain string, which is no RP ID (WebAuthn Level 3 §4). Each matches
// ErrNoRelyingParty, the app's cue to run without passkeys, and a host
// refused as an RP ID also states ValidateRPID's reason.
func TestRPConfigForURLNoRelyingParty(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, url string
		illegalID bool
	}{
		{name: "plain_http", url: "http://app.example:8080"},
		{name: "plain_http_localhost", url: "http://localhost:8080"},
		{name: "ipv4", url: "https://192.168.1.5:8443", illegalID: true},
		{name: "ipv6", url: "https://[2001:db8::1]:8443", illegalID: true},
		{name: "single_label", url: "https://nas:8443", illegalID: true},
		{name: "underscore_label", url: "https://my_nas.example", illegalID: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := webauthn.RPConfigForURL(tc.url, "Example")
			if !errors.Is(err, webauthn.ErrNoRelyingParty) {
				t.Fatalf("RPConfigForURL(%q) = %+v, %v; want ErrNoRelyingParty", tc.url, cfg, err)
			}
			if got := errors.Is(err, webauthn.ErrIllegalRPID); got != tc.illegalID {
				t.Errorf("RPConfigForURL(%q) matches ErrIllegalRPID = %t, want %t", tc.url, got, tc.illegalID)
			}
			if _, isURL := errors.AsType[*webauthn.URLError](err); isURL {
				t.Errorf("RPConfigForURL(%q) = %v, a *URLError for a usable URL", tc.url, err)
			}
		})
	}
}

// TestRPConfigForURLRefusesInput checks the inputs that are no usable public
// URL: not an absolute http or https URL with a host (RFC 3986 §4.3), one
// whose origin access.ParseOrigin refuses, and one carrying user information,
// which RFC 3986 §3.2.1 deprecates for a password and which no origin holds.
// Each is a *URLError, never ErrNoRelyingParty, and its message holds no
// byte of the user information.
func TestRPConfigForURLRefusesInput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, url string
		origin    bool // the refusal wraps the origin's *access.OriginError
	}{
		{name: "empty", url: ""},
		{name: "no_scheme", url: "app.example"},
		{name: "scheme_relative", url: "//app.example"},
		{name: "other_scheme", url: "ftp://app.example"},
		{name: "opaque", url: "https:app.example"},
		{name: "no_host", url: "https:///base"},
		{name: "control_byte", url: "https://app.example/\x7f"},
		{name: "user_and_password", url: "https://owner:hunter2-secret@app.example"},
		{name: "user_only", url: "https://owner-secret@app.example"},
		{name: "trailing_dot", url: "https://app.example./", origin: true},
		{name: "empty_label", url: "https://app..example", origin: true},
		{name: "non_ascii", url: "https://bücher.example", origin: true},
		{name: "bad_port", url: "https://app.example:99999", origin: true},
		{name: "empty_port", url: "https://app.example:", origin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := webauthn.RPConfigForURL(tc.url, "Example")
			ue, ok := errors.AsType[*webauthn.URLError](err)
			if !ok || errors.Is(err, webauthn.ErrNoRelyingParty) {
				t.Fatalf("RPConfigForURL(%q) = %+v, %v; want a *URLError alone", tc.url, cfg, err)
			}
			if _, isOrigin := errors.AsType[*access.OriginError](err); isOrigin != tc.origin {
				t.Errorf("RPConfigForURL(%q) = %v, wraps an *access.OriginError = %t, want %t", tc.url, err, isOrigin, tc.origin)
			}
			if strings.Contains(ue.Error(), "secret") || strings.Contains(ue.Error(), "hunter2") {
				t.Errorf("RPConfigForURL(%q) = %q, which repeats the user information", tc.url, ue.Error())
			}
		})
	}
}

func origin(t *testing.T, raw string) access.Origin {
	t.Helper()
	o, err := access.ParseOrigin(raw)
	if err != nil {
		t.Fatalf("access.ParseOrigin(%q): %v", raw, err)
	}
	return o
}
