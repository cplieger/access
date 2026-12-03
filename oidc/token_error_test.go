package oidc_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"golang.org/x/oauth2"
)

// chainTexts is the text of err and of every error it wraps, each printed
// with %v and %#v.
func chainTexts(err error) []string {
	var out []string
	walk := []error{err}
	for len(walk) > 0 {
		e := walk[0]
		walk = walk[1:]
		if e == nil {
			continue
		}
		out = append(out, e.Error(), fmt.Sprintf("%#v", e))
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			walk = append(walk, u.Unwrap())
		case interface{ Unwrap() []error }:
			walk = append(walk, u.Unwrap()...)
		}
	}
	return out
}

// tokenEcho is a token endpoint that answers every call with answer, which
// receives what the client sent: the code, the PKCE verifier and the client
// secret, so an answer can echo them.
type tokenEcho struct {
	answer func(w http.ResponseWriter, sent []string)
	mu     sync.Mutex
	sent   []string
}

func (e *tokenEcho) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	sent := []string{r.PostForm.Get("code"), r.PostForm.Get("code_verifier"), r.PostForm.Get("client_secret")}
	if _, secret, ok := r.BasicAuth(); ok {
		sent = append(sent, secret)
	}
	if h := r.Header.Get("Authorization"); h != "" {
		sent = append(sent, strings.TrimPrefix(h, "Basic "))
	}
	e.mu.Lock()
	e.sent = append(e.sent, sent...)
	e.mu.Unlock()
	e.answer(w, sent)
}

func (e *tokenEcho) secrets() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, s := range e.sent {
		if s != "" {
			out = append(out, s, url.QueryEscape(s))
		}
	}
	return out
}

// RFC 6749 §5.2: a token endpoint's refusal carries an error code from a
// fixed set beside free text, error_description and error_uri, which a
// provider can fill with the code, the verifier or the client secret it
// received. The exchange error keeps the answer's status and an allowed code
// alone, so neither its text nor any error it wraps holds the provider's
// text, the body, the endpoint's URL or what the client sent.
func TestExchangeErrorCarriesNoProviderText(t *testing.T) {
	t.Parallel()
	const secret = "provider-text-7f3a"
	echo := func(sent []string) string {
		return secret + " " + strings.Join(sent, " ") + " " + base64.StdEncoding.EncodeToString([]byte(strings.Join(sent, ":")))
	}
	jsonAnswer := func(status int, body func(sent []string) string) func(http.ResponseWriter, []string) {
		return func(w http.ResponseWriter, sent []string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body(sent)))
		}
	}
	oauthError := func(code string) func(sent []string) string {
		return func(sent []string) string {
			return fmt.Sprintf(`{"error":%q,"error_description":%q,"error_uri":%q}`, code, echo(sent), "https://idp.example/e?"+secret)
		}
	}
	for _, tc := range []struct {
		answer func(http.ResponseWriter, []string)
		name   string
		code   string
		status int
	}{
		{name: "invalid_grant_400", answer: jsonAnswer(http.StatusBadRequest, oauthError("invalid_grant")), status: 400, code: "invalid_grant"},
		{name: "invalid_client_401", answer: jsonAnswer(http.StatusUnauthorized, oauthError("invalid_client")), status: 401, code: "invalid_client"},
		{name: "invalid_request", answer: jsonAnswer(http.StatusBadRequest, oauthError("invalid_request")), status: 400, code: "invalid_request"},
		{name: "unauthorized_client", answer: jsonAnswer(http.StatusBadRequest, oauthError("unauthorized_client")), status: 400, code: "unauthorized_client"},
		{name: "unsupported_grant_type", answer: jsonAnswer(http.StatusBadRequest, oauthError("unsupported_grant_type")), status: 400, code: "unsupported_grant_type"},
		{name: "invalid_scope", answer: jsonAnswer(http.StatusBadRequest, oauthError("invalid_scope")), status: 400, code: "invalid_scope"},
		{name: "code_outside_the_set", answer: jsonAnswer(http.StatusBadRequest, oauthError(secret)), status: 400, code: "other"},
		{name: "error_beside_200", answer: jsonAnswer(http.StatusOK, oauthError("invalid_grant")), status: 200, code: "invalid_grant"},
		{name: "server_error_body", answer: func(w http.ResponseWriter, sent []string) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("<pre>" + echo(sent) + "</pre>"))
		}, status: 500},
		{name: "form_encoded_error", answer: func(w http.ResponseWriter, sent []string) {
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(url.Values{"error": {"invalid_grant"}, "error_description": {echo(sent)}}.Encode()))
		}, status: 400, code: "invalid_grant"},
		{name: "redirect_body", answer: func(w http.ResponseWriter, sent []string) {
			w.Header().Set("Location", "https://elsewhere.example/token?"+secret)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusTemporaryRedirect)
			_, _ = w.Write([]byte(echo(sent)))
		}, status: 307},
		{name: "unparseable_200", answer: jsonAnswer(http.StatusOK, func(sent []string) string { return echo(sent) + "{" }), status: 0},
		{name: "no_access_token", answer: jsonAnswer(http.StatusOK, func(sent []string) string { return fmt.Sprintf(`{"token_type":%q}`, echo(sent)) }), status: 0},
		{name: "connection_dropped", answer: func(w http.ResponseWriter, _ []string) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}, status: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := &tokenEcho{answer: tc.answer}
			srv := httptest.NewServer(e)
			t.Cleanup(srv.Close)
			endpoint := srv.URL + "/token?tenant=" + secret
			idp := accesstest.NewIdP(t, accesstest.IdPOptions{TokenEndpoint: endpoint})
			f := newBrowser(t).run(idp, mustProvider(t, configFor(idp)), signIn)
			if !errors.Is(f.err, access.ErrOIDCExchange) {
				t.Fatalf("Finish = %v, want ErrOIDCExchange", f.err)
			}
			var ee *access.OIDCExchangeError
			if !errors.As(f.err, &ee) || ee.Status != tc.status || ee.Code != tc.code {
				t.Errorf("Finish = %#v, want an *OIDCExchangeError with Status %d and Code %q", f.err, tc.status, tc.code)
			}
			var re *oauth2.RetrieveError
			var ue *url.Error
			var ne net.Error
			if errors.As(f.err, &re) || errors.As(f.err, &ue) || errors.As(f.err, &ne) {
				t.Errorf("Finish = %#v wraps the client's own error, which holds the answer or the URL", f.err)
			}
			leaks := append([]string{secret, srv.URL, endpoint, idp.ClientSecret()}, e.secrets()...)
			for _, text := range chainTexts(f.err) {
				for _, leak := range leaks {
					if strings.Contains(text, leak) {
						t.Errorf("the exchange error's chain holds %q in %q", leak, text)
					}
				}
			}
		})
	}
}
