package oidc_test

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
)

// The net/http docs: http.DefaultTransport uses a proxy as HTTP_PROXY,
// HTTPS_PROXY and NO_PROXY direct. access reads no environment variable
// (README), so the transport a nil HTTPClient gets keeps DefaultTransport's
// settings with Proxy nil, and a client the app built keeps its own meaning.
func TestNilClientFallbackHasNoProxy(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	base := oidc.BaseTransport(oidc.ProviderHTTPClient(mustProvider(t, configFor(idp))))
	tr, ok := base.(*http.Transport)
	if !ok {
		t.Fatalf("a nil HTTPClient's transport is %T, want *http.Transport", base)
	}
	def, _ := http.DefaultTransport.(*http.Transport)
	if tr == def {
		t.Error("a nil HTTPClient's transport is http.DefaultTransport, want a copy")
	}
	if tr.Proxy != nil {
		t.Error("a nil HTTPClient's transport sets Proxy, want nil")
	}
	if tr.TLSHandshakeTimeout != def.TLSHandshakeTimeout || tr.IdleConnTimeout != def.IdleConnTimeout || tr.ForceAttemptHTTP2 != def.ForceAttemptHTTP2 {
		t.Errorf("a nil HTTPClient's transport has TLSHandshakeTimeout %v, IdleConnTimeout %v, ForceAttemptHTTP2 %v, want http.DefaultTransport's", tr.TLSHandshakeTimeout, tr.IdleConnTimeout, tr.ForceAttemptHTTP2)
	}

	cfg := configFor(idp)
	cfg.HTTPClient = &http.Client{}
	if got := oidc.BaseTransport(oidc.ProviderHTTPClient(mustProvider(t, cfg))); got != http.DefaultTransport {
		t.Errorf("a given client with a nil Transport gets %T, want http.DefaultTransport, as net/http reads it", got)
	}

	other := oidc.DirectTransport(roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, net.ErrClosed }))
	if other == nil || other.Proxy != nil {
		t.Errorf("over a DefaultTransport that is no *http.Transport, the transport is %+v, want one with Proxy nil", other)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const proxyChildEnv = "ACCESS_OIDC_PROXY_CHILD"

// The net/http docs: ProxyFromEnvironment proxies an https request through
// HTTPS_PROXY and never one to localhost or a loopback address, so the
// provider here is reached by a DNS name. A child of this test binary runs
// with every proxy variable naming a recording listener: discovery through a
// nil HTTPClient, and discovery, the key set and the token exchange through
// the transport a nil HTTPClient gets, never reach it.
func TestNilClientDialsDirect(t *testing.T) {
	if os.Getenv(proxyChildEnv) != "" {
		nilClientChild(t)
		return
	}
	t.Parallel()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var (
		mu   sync.Mutex
		seen []string
	)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			_ = c.Close()
			mu.Lock()
			seen = append(seen, strings.TrimSpace(line))
			mu.Unlock()
		}
	}()
	proxy := "http://" + l.Addr().String()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run", "^TestNilClientDialsDirect$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(),
		proxyChildEnv+"=1",
		"GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"),
		"HTTPS_PROXY="+proxy, "https_proxy="+proxy, "HTTP_PROXY="+proxy, "http_proxy="+proxy,
		"NO_PROXY=", "no_proxy=",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("child: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Errorf("the proxy saw %q, want no connection", seen)
	}
}

func nilClientChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := oidc.NewProvider(ctx, oidc.Config{IssuerURL: "https://idp.example", ClientID: "c", RedirectURL: appCallback, Name: "Authelia"}); err == nil {
		t.Error("NewProvider for a host that does not resolve = nil error, want a failed discovery")
	}

	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: "https://idp.example"})
	reach, _ := idp.Client().Transport.(*http.Transport)
	tr := oidc.DirectTransport(http.DefaultTransport)
	tr.DialContext = reach.DialContext
	tr.TLSClientConfig = reach.TLSClientConfig
	cfg := configFor(idp)
	cfg.HTTPClient = &http.Client{Transport: tr}
	if f := newBrowser(t).run(idp, mustProvider(t, cfg), signIn); f.err != nil {
		t.Errorf("Finish: %v", f.err)
	}
}
