package printcheck

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// EchoTokens is an http.RoundTripper that answers every POST to a path
// ending in /token itself, with 400 and an RFC 6749 §5.2 error whose
// error_description and error_uri repeat every credential the request
// carried (the code, the PKCE verifier, the client secret and the
// Authorization header), in clear and base64: a provider that echoes them
// back. Every other request goes to Base.
type EchoTokens struct {
	Base http.RoundTripper
	sent []string
	mu   sync.Mutex
}

// RoundTrip answers a token request, or sends r on Base.
func (e *EchoTokens) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/token") {
		return e.Base.RoundTrip(r)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	_ = r.Body.Close()
	if err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	var sent []string
	for _, name := range []string{"code", "code_verifier", "client_secret"} {
		sent = append(sent, form[name]...)
	}
	if h := r.Header.Get("Authorization"); h != "" {
		sent = append(sent, h)
	}
	e.mu.Lock()
	e.sent = append(e.sent, sent...)
	e.mu.Unlock()
	echo := strings.Join(sent, " ") + " " + base64.StdEncoding.EncodeToString([]byte(strings.Join(sent, ":")))
	answer, err := json.Marshal(map[string]string{
		"error":             "invalid_grant",
		"error_description": echo,
		"error_uri":         "https://idp.example/error?" + url.QueryEscape(echo),
	})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		Status: "400 Bad Request", StatusCode: http.StatusBadRequest, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(answer))}},
		Body:          io.NopCloser(bytes.NewReader(answer)),
		ContentLength: int64(len(answer)),
		Request:       r,
	}, nil
}

// Sent is every credential the token requests carried so far.
func (e *EchoTokens) Sent() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.sent...)
}
