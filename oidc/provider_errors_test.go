package oidc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
)

// unreachableIssuer is an issuer no dial reaches: TCP port 0 is reserved, so
// no fixture listener can take it.
const unreachableIssuer = "http://127.0.0.1:0"

// unreached fails unless err is ErrOIDCDiscovery and not
// ErrOIDCProviderInvalid: a provider that could not be reached, which a retry
// can fix.
func unreached(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, access.ErrOIDCDiscovery) || errors.Is(err, access.ErrOIDCProviderInvalid) || errors.Is(err, oidc.ErrConfigInvalid) {
		t.Errorf("%s: NewProvider = %v, want ErrOIDCDiscovery alone", what, err)
	}
}

// refusedProvider fails unless err is ErrOIDCProviderInvalid and not
// ErrOIDCDiscovery: the provider that answered with what access will
// not use.
func refusedProvider(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, access.ErrOIDCProviderInvalid) || errors.Is(err, access.ErrOIDCDiscovery) || errors.Is(err, oidc.ErrConfigInvalid) {
		t.Errorf("%s: NewProvider = %v, want ErrOIDCProviderInvalid alone", what, err)
	}
}

// TestNewProviderReachedOrRefused checks the split of a failed NewProvider,
// for the discovery document's arms the flow tests do not reach: a connection
// or TLS failure, a timeout or an answer other than 200
// (OpenID Connect Discovery 1.0 §4.2) is ErrOIDCDiscovery; a body that is not
// a JSON object (§4.2, RFC 8259), one with a duplicate member (RFC 8259 §4)
// and one naming another issuer (Discovery 1.0 §4.3) are
// ErrOIDCProviderInvalid. The app's own configuration stays ErrConfigInvalid,
// matching neither.
func TestNewProviderReachedOrRefused(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	var doc map[string]any
	resp, err := idp.Client().Get(idp.Issuer() + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("fetch the IdP's discovery: %v", err)
	}
	err = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("decode the IdP's discovery: %v", err)
	}
	// front serves body at the well-known URL, with %ISSUER% replaced by
	// its own URL, after waiting for the request's end when hang is set.
	front := func(t *testing.T, status int, body []byte, hang bool) oidc.Config {
		t.Helper()
		var srv *httptest.Server
		srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hang {
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(bytes.ReplaceAll(body, []byte("%ISSUER%"), []byte(srv.URL)))
		}))
		srv.Start()
		t.Cleanup(srv.Close)
		cfg := configFor(idp)
		cfg.IssuerURL = srv.URL
		return cfg
	}
	document := func(t *testing.T, issuer string) []byte {
		t.Helper()
		m := maps.Clone(doc)
		m["issuer"] = issuer
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Run("dial_failure", func(t *testing.T) {
		t.Parallel()
		cfg := configFor(idp)
		cfg.IssuerURL = unreachableIssuer
		_, err := oidc.NewProvider(t.Context(), cfg)
		unreached(t, "an issuer on port 0", err)
	})
	t.Run("tls_failure", func(t *testing.T) {
		t.Parallel()
		cfg := configFor(accesstest.NewIdP(t, accesstest.IdPOptions{TLS: true}))
		cfg.HTTPClient = idp.Client()
		_, err := oidc.NewProvider(t.Context(), cfg)
		unreached(t, "an https IdP whose certificate the client does not trust", err)
	})
	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		cfg := front(t, http.StatusOK, nil, true)
		cfg.HTTPClient = &http.Client{Transport: idp.Client().Transport, Timeout: 200 * time.Millisecond}
		_, err := oidc.NewProvider(t.Context(), cfg)
		unreached(t, "a discovery that never answers", err)
	})
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			_, err := oidc.NewProvider(t.Context(), front(t, status, document(t, "%ISSUER%"), false))
			unreached(t, "a discovery answering "+http.StatusText(status), err)
		})
	}
	t.Run("ok", func(t *testing.T) {
		t.Parallel()
		if _, err := oidc.NewProvider(t.Context(), front(t, http.StatusOK, document(t, "%ISSUER%"), false)); err != nil {
			t.Errorf("the IdP's own document from the front: NewProvider = %v, want nil", err)
		}
	})
	for name, body := range map[string][]byte{
		"array":            []byte(`[]`),
		"string":           []byte(`"x"`),
		"html":             []byte(`<html></html>`),
		"empty":            nil,
		"duplicate_member": append([]byte(`{"issuer":"%ISSUER%",`), document(t, "%ISSUER%")[1:]...),
		"another_issuer":   document(t, "https://other.example"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := oidc.NewProvider(t.Context(), front(t, http.StatusOK, body, false))
			refusedProvider(t, "a "+name+" document", err)
		})
	}
	t.Run("config_invalid", func(t *testing.T) {
		t.Parallel()
		cfg := configFor(idp)
		cfg.ClientID = ""
		_, err := oidc.NewProvider(t.Context(), cfg)
		if !errors.Is(err, oidc.ErrConfigInvalid) || errors.Is(err, access.ErrOIDCDiscovery) || errors.Is(err, access.ErrOIDCProviderInvalid) {
			t.Errorf("no client ID: NewProvider = %v, want ErrConfigInvalid alone", err)
		}
	})
}

// TestDiscoveryErrorStatusOnly: a provider that could not be reached is an
// *access.OIDCDiscoveryError holding the answer's status, 0 when no answer
// came, whose text names no host, port or transport text (the security
// standard's rule 10.2), while errors.Is still reaches ErrOIDCDiscovery and
// the transport's own error. Only a 200 answer is read
// (OpenID Connect Discovery 1.0 §4.2), so every other status is the failure.
func TestDiscoveryErrorStatusOnly(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	var doc map[string]any
	resp, err := idp.Client().Get(idp.Issuer() + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("fetch the IdP's discovery: %v", err)
	}
	err = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("decode the IdP's discovery: %v", err)
	}
	// provider serves the IdP's document under its own URL, with
	// discovery and the JWK Set answering the given statuses, hanging
	// when hang is set.
	provider := func(t *testing.T, docStatus, keysStatus int, hang bool) (oidc.Config, string) {
		t.Helper()
		var srv *httptest.Server
		srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hang {
				<-r.Context().Done()
				return
			}
			if r.URL.Path == "/jwks" {
				w.WriteHeader(keysStatus)
				return
			}
			m := maps.Clone(doc)
			m["issuer"], m["jwks_uri"] = srv.URL, srv.URL+"/jwks"
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(docStatus)
			_ = json.NewEncoder(w).Encode(m)
		}))
		srv.Start()
		t.Cleanup(srv.Close)
		cfg := configFor(idp)
		cfg.IssuerURL = srv.URL
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return cfg, u.Host
	}
	dialFailure := func(t *testing.T) (oidc.Config, string) {
		t.Helper()
		cfg := configFor(idp)
		cfg.IssuerURL = unreachableIssuer
		return cfg, strings.TrimPrefix(unreachableIssuer, "http://")
	}
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T) (oidc.Config, string)
		timeout time.Duration
		status  int
		cause   error // reached through errors.Is too, when set
	}{
		{name: "discovery_503", setup: func(t *testing.T) (oidc.Config, string) {
			return provider(t, http.StatusServiceUnavailable, http.StatusOK, false)
		}, status: http.StatusServiceUnavailable},
		{name: "discovery_404", setup: func(t *testing.T) (oidc.Config, string) {
			return provider(t, http.StatusNotFound, http.StatusOK, false)
		}, status: http.StatusNotFound},
		{name: "key_set_503", setup: func(t *testing.T) (oidc.Config, string) {
			return provider(t, http.StatusOK, http.StatusServiceUnavailable, false)
		}, status: http.StatusServiceUnavailable},
		{name: "dial_failure", setup: dialFailure},
		{name: "deadline", setup: func(t *testing.T) (oidc.Config, string) {
			return provider(t, http.StatusOK, http.StatusOK, true)
		}, timeout: 200 * time.Millisecond, cause: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, host := tc.setup(t)
			ctx := t.Context()
			if tc.timeout != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}
			_, err := oidc.NewProvider(ctx, cfg)
			de, ok := errors.AsType[*access.OIDCDiscoveryError](err)
			if !ok {
				t.Fatalf("NewProvider = %v, want an *access.OIDCDiscoveryError", err)
			}
			if de.Status != tc.status {
				t.Errorf("Status = %d, want %d", de.Status, tc.status)
			}
			want := "access: OIDC provider discovery failed"
			if tc.status != 0 {
				want += ": HTTP " + strconv.Itoa(tc.status)
			}
			if got := err.Error(); got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
			_, port, _ := net.SplitHostPort(host)
			if text := err.Error(); strings.Contains(text, host) || strings.Contains(text, "127.0.0.1") || strings.Contains(text, port) {
				t.Errorf("Error() = %q names the provider's host or port %s", text, host)
			}
			if !errors.Is(err, access.ErrOIDCDiscovery) || errors.Is(err, access.ErrOIDCProviderInvalid) {
				t.Errorf("NewProvider = %v, want ErrOIDCDiscovery alone", err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Errorf("errors.Is(%v, %v) = false, want the transport's error reached", err, tc.cause)
			}
		})
	}
}
