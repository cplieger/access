package printcheck

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestEchoTokens: a token request is answered with an RFC 6749 §5.2 error
// repeating each credential it carried, and every other request reaches
// the provider.
func TestEchoTokens(t *testing.T) {
	t.Parallel()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "from the provider")
	}))
	t.Cleanup(provider.Close)
	e := &EchoTokens{Base: provider.Client().Transport}
	client := &http.Client{Transport: e}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"code-7c1"}, "code_verifier": {"verifier-9e2"}, "client_secret": {"secret-4d8"}}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, provider.URL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("client", "secret-4d8")
	resp, err := client.Do(r)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	sent := []string{"code-7c1", "verifier-9e2", "secret-4d8", r.Header.Get("Authorization")}
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), `"error":"invalid_grant"`) {
		t.Errorf("token answer = %d %s, want 400 invalid_grant", resp.StatusCode, body)
	}
	for _, v := range sent {
		if !strings.Contains(string(body), v) {
			t.Errorf("token answer %s does not repeat %q", body, v)
		}
	}
	if got := e.Sent(); !slices.Equal(got, sent) {
		t.Errorf("Sent = %q, want %q", got, sent)
	}
	resp, err = client.Get(provider.URL + "/token")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "from the provider" {
		t.Errorf("GET /token answered %q, want the provider's answer", body)
	}
}
