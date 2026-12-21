package account_test

import (
	"net/http"
	"testing"
)

// TestMain hides http.DefaultTransport's CloseIdleConnections from
// httptest.Server.Close, which calls it on every close. A parallel test's
// answer with no body is back in the pool before its caller has it, so such a
// close failed that call with "http: CloseIdleConnections called"
// (golang/go#69002). Every client here whose Transport is nil sends through
// DefaultTransport.
func TestMain(m *testing.M) {
	http.DefaultTransport = struct{ http.RoundTripper }{http.DefaultTransport}
	m.Run()
}
