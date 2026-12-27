package accesstest

import (
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest/fixturestore"
)

// kitProxy is the one proxy the resolvers under test trust.
var kitProxy = netip.MustParseAddr("10.0.0.2")

// factsOf reads a request's facts as a resolver trusting proxy would, with
// the trust decision left to access.MapClient: the client is the rightmost
// X-Forwarded-For entry that is not proxy, whichever peer sent it.
func factsOf(r *http.Request, proxy netip.Addr) access.ClientFacts {
	var f access.ClientFacts
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		f.Peer = ap.Addr().Unmap()
	}
	f.TrustedPeer = proxy.IsValid() && f.Peer == proxy
	f.TLS = r.TLS != nil
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto"} {
		f.Forwarding = f.Forwarding || len(r.Header.Values(name)) > 0
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for _, hop := range slices.Backward(hops) {
		if a, err := netip.ParseAddr(strings.TrimSpace(hop)); err == nil && a.Unmap() != proxy {
			f.Forwarded = a
			break
		}
	}
	proto := r.Header.Values("X-Forwarded-Proto")
	f.ForwardedHTTPS = len(proto) == 1 && strings.EqualFold(strings.TrimSpace(proto[0]), "https")
	return f
}

func mapResolver(proxy netip.Addr) func(*http.Request) access.ClientAddr {
	return func(r *http.Request) access.ClientAddr { return access.MapClient(factsOf(r, proxy)) }
}

// defaultResolver is the resolver access.Config's nil ClientAddr means.
func defaultResolver(t *testing.T) func(*http.Request) access.ClientAddr {
	a, err := access.New(fixturestore.New(), access.Config{})
	if err != nil {
		t.Fatalf("access.New: %v", err)
	}
	return a.ClientAddr
}

func TestResolverKitPassesMapClient(t *testing.T) {
	t.Parallel()
	ResolverKit(t, mapResolver(kitProxy), kitProxy)
}

func TestResolverKitPassesDefault(t *testing.T) {
	t.Parallel()
	ResolverKit(t, defaultResolver(t), netip.Addr{})
}

// resolverVariantEnv names the broken resolver TestResolverKitVariant runs
// the kit on.
const resolverVariantEnv = "ACCESSTEST_RESOLVER_KIT_VARIANT"

// resolverVariants are resolvers that each make one mistake the kit names,
// with the kit subtests that must fail on it.
var resolverVariants = map[string]struct {
	tune  func(f *access.ClientFacts, r *http.Request)
	fails []string
}{
	// Every peer that sends X-Forwarded-For is believed.
	"trusts-every-forwarder": {
		tune: func(f *access.ClientFacts, _ *http.Request) {
			if f.Forwarded.IsValid() {
				f.TrustedPeer = true
			}
		},
		fails: []string{"forged_headers/x_forwarded_for", "loopback_tunnel"},
	},
	// X-Forwarded-Proto: https is believed from any peer.
	"proto-from-any-peer": {
		tune:  func(f *access.ClientFacts, _ *http.Request) { f.TLS = f.TLS || f.ForwardedHTTPS },
		fails: []string{"untrusted_proto_https", "loopback_tunnel"},
	},
	// The proxy's own TLS hop is read as the client's.
	"proxy-hop-as-client": {
		tune: func(f *access.ClientFacts, _ *http.Request) {
			if f.TrustedPeer {
				f.ForwardedHTTPS = f.TLS
			}
		},
		fails: []string{"proxy_forwards_client/over_https", "proxy_forwards_client/plain_over_tls_hop"},
	},
	// A trusted proxy is read as a direct client.
	"proxy-as-direct": {
		tune:  func(f *access.ClientFacts, _ *http.Request) { f.TrustedPeer = false; f.Forwarding = false },
		fails: []string{"proxy_forwards_client/over_https", "proxy_no_client/no_header", "proxy_no_client/trusted_hops_only", "mapped_proxy"},
	},
	// The leftmost X-Forwarded-For entry, which the client wrote, is read
	// as the client.
	"leftmost-hop": {
		tune: func(f *access.ClientFacts, r *http.Request) {
			for hop := range strings.SplitSeq(r.Header.Get(hdrXFF), ",") {
				if a, err := netip.ParseAddr(strings.TrimSpace(hop)); err == nil && a.Unmap() != kitProxy {
					f.Forwarded = a
					return
				}
			}
		},
		fails: []string{"proxy_forwards_client/spoofed_chain"},
	},
	// A forwarding header from an untrusted peer is not reported.
	"hides-untrusted-forwarding": {
		tune:  func(f *access.ClientFacts, _ *http.Request) { f.Forwarding = false },
		fails: []string{"forged_headers/forwarded", "forged_headers/x_forwarded_for", "forged_headers/x_real_ip", "loopback_tunnel", "untrusted_proto_https"},
	},
}

// TestResolverKitVariant runs the kit on the variant resolverVariantEnv
// names; it does nothing in a normal run.
func TestResolverKitVariant(t *testing.T) {
	name := os.Getenv(resolverVariantEnv)
	if name == "" {
		return
	}
	v, ok := resolverVariants[name]
	if !ok {
		t.Fatalf("unknown variant %q", name)
	}
	ResolverKit(t, func(r *http.Request) access.ClientAddr {
		f := factsOf(r, kitProxy)
		v.tune(&f, r)
		return access.MapClient(f)
	}, kitProxy)
}

// TestResolverKitRedCheck proves each kit case can fail: a child run over
// every broken resolver exits non-zero with its named subtests failing.
func TestResolverKitRedCheck(t *testing.T) {
	t.Parallel()
	for _, name := range slices.Sorted(maps.Keys(resolverVariants)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := rerun(t, "TestResolverKitVariant", resolverVariantEnv+"="+name)
			if _, ok := errors.AsType[*exec.ExitError](err); !ok {
				t.Fatalf("the child run = %v, want a non-zero exit\n%s", err, out)
			}
			failed := reported(out, "FAIL")
			for _, p := range resolverVariants[name].fails {
				if !slices.Contains(failed, "TestResolverKitVariant/"+p) {
					t.Errorf("TestResolverKitVariant/%s did not fail\n%s", p, out)
				}
			}
		})
	}
}
