package oidc

import (
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access/oidc/internal/bodycap"
)

// SetDefaultHTTPTimeout shortens the timeout a client without one gets, until
// t's cleanup. The caller must not run in parallel with a test that builds a
// Provider.
func SetDefaultHTTPTimeout(t testing.TB, d time.Duration) {
	old := defaultHTTPTimeout
	defaultHTTPTimeout = d
	t.Cleanup(func() { defaultHTTPTimeout = old })
}

// ProviderHTTPClient returns the client p makes its outbound calls with.
func ProviderHTTPClient(p *Provider) *http.Client { return p.cfg.HTTPClient }

// DirectTransport is the transport a nil Config.HTTPClient gets, built
// from base as it is from http.DefaultTransport.
func DirectTransport(base http.RoundTripper) *http.Transport { return directTransport(base) }

// BaseTransport returns the transport under the body cap of a client p built.
func BaseTransport(c *http.Client) http.RoundTripper {
	capped, _ := c.Transport.(bodycap.Transport)
	return capped.Next
}

// ErrResponseTooLarge is the body cap's error.
var ErrResponseTooLarge = bodycap.ErrTooLarge

// MaxInviteHashBytes is the longest invite hash a flow accepts.
const MaxInviteHashBytes = maxInviteHashBytes
