package accesswire_test

import (
	"crypto/tls"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire"
)

// RFC 9700 section 4.13 and RFC 7239 section 8.1: only what a proxy of the app's own
// wrote is believed, and every doubt reads as no direct client over no encryption.
func TestClientAddr(t *testing.T) {
	t.Parallel()
	const proxy, beside, stranger = "192.0.2.1", "192.0.2.9", "203.0.113.5"
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")}
	at := netip.MustParseAddr
	for name, tc := range map[string]struct {
		peer    string
		headers http.Header
		tls     bool
		want    access.ClientAddr
	}{
		"nobody_between":                    {stranger, nil, true, access.ClientAddr{Peer: at(stranger), Direct: true, Secure: true}},
		"nobody_between_in_clear":           {stranger, nil, false, access.ClientAddr{Peer: at(stranger), Direct: true}},
		"a_stranger_who_says_who_they_are":  {stranger, http.Header{"X-Forwarded-For": {"127.0.0.1"}, "X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(stranger)}},
		"a_stranger_with_a_scheme_alone":    {stranger, http.Header{"X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(stranger)}},
		"a_stranger_with_an_empty_header":   {stranger, http.Header{"X-Forwarded-For": {""}}, false, access.ClientAddr{Peer: at(stranger)}},
		"a_stranger_with_x_real_ip":         {stranger, http.Header{"X-Real-Ip": {"127.0.0.1"}}, true, access.ClientAddr{Peer: at(stranger), Secure: true}},
		"a_stranger_with_forwarded":         {stranger, http.Header{"Forwarded": {"for=127.0.0.1;proto=https"}}, false, access.ClientAddr{Peer: at(stranger)}},
		"the_proxy":                         {proxy, http.Header{"X-Forwarded-For": {stranger}, "X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(proxy), Forwarded: at(stranger), Secure: true}},
		"the_proxy_was_called_in_clear":     {proxy, http.Header{"X-Forwarded-For": {stranger}, "X-Forwarded-Proto": {"http"}}, true, access.ClientAddr{Peer: at(proxy), Forwarded: at(stranger)}},
		"the_proxy_does_not_say_how":        {proxy, http.Header{"X-Forwarded-For": {stranger}}, true, access.ClientAddr{Peer: at(proxy), Forwarded: at(stranger)}},
		"the_proxy_adds_to_what_it_got":     {proxy, http.Header{"X-Forwarded-For": {stranger}, "X-Forwarded-Proto": {"https, http"}}, true, access.ClientAddr{Peer: at(proxy), Forwarded: at(stranger)}},
		"the_proxy_names_nobody":            {proxy, http.Header{"X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(proxy), Secure: true}},
		"the_proxy_names_other_proxies":     {proxy, http.Header{"X-Forwarded-For": {beside}, "X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(proxy), Secure: true}},
		"a_client_who_wrote_a_header_first": {proxy, http.Header{"X-Forwarded-For": {"127.0.0.1, " + stranger}, "X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(proxy), Forwarded: at(stranger), Secure: true}},
		"a_container_beside_the_proxy":      {beside, nil, true, access.ClientAddr{Peer: at(beside), Secure: true}},
		"the_same_in_clear":                 {beside, nil, false, access.ClientAddr{Peer: at(beside)}},
		"ipv4_in_ipv6":                      {"::ffff:" + proxy, http.Header{"X-Forwarded-For": {stranger}, "X-Forwarded-Proto": {"https"}}, false, access.ClientAddr{Peer: at(proxy), Forwarded: at(stranger), Secure: true}},
		"no_address":                        {"@", nil, false, access.ClientAddr{Direct: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
			r.RemoteAddr = netAddr(tc.peer)
			if r.TLS = nil; tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			maps.Copy(r.Header, tc.headers)
			if got := accesswire.ClientAddr(r, trusted...); got != tc.want {
				t.Errorf("ClientAddr = %+v, want %+v", got, tc.want)
			}
			if len(tc.headers) > 0 {
				if got := accesswire.ClientAddr(r); got.Direct || got.Forwarded.IsValid() || got.Secure != tc.tls {
					t.Errorf("with no proxy trusted ClientAddr = %+v, want none of the headers believed", got)
				}
			}
		})
	}
}

func netAddr(host string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, 40000).String()
	}
	return host
}
