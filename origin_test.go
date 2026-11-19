package access

import (
	"errors"
	"slices"
	"testing"
)

// TestParseOrigin_accepts pins the two normalizations of an origin's
// serialization (RFC 6454 §6.2, WHATWG HTML "serialization of an origin"),
// ASCII case folding and default-port elision, and that everything else is
// carried verbatim: the parsed value is compared against the browser's own
// serialization at a passkey finish, so a normalization the comparator does
// not share would turn a clean refusal into a post-prompt mismatch.
func TestParseOrigin_accepts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		raw      string
		wantStr  string
		wantHost string
	}{
		{name: "https_default_port_implicit", raw: "https://example.com", wantStr: "https://example.com", wantHost: "example.com"},
		{name: "https_default_port_explicit_elided", raw: "https://example.com:443", wantStr: "https://example.com", wantHost: "example.com"},
		{name: "https_custom_port_kept", raw: "https://example.com:8443", wantStr: "https://example.com:8443", wantHost: "example.com"},
		{name: "http_localhost_custom_port_kept", raw: "http://localhost:8374", wantStr: "http://localhost:8374", wantHost: "localhost"},
		{name: "http_default_port_elided", raw: "http://localhost:80", wantStr: "http://localhost", wantHost: "localhost"},
		{name: "scheme_and_host_lowercased", raw: "HTTPS://EXAMPLE.COM", wantStr: "https://example.com", wantHost: "example.com"},
		{name: "root_path_normalized_away", raw: "https://example.com/", wantStr: "https://example.com", wantHost: "example.com"},
		{name: "ipv6_rebracketed", raw: "https://[::1]:8443", wantStr: "https://[::1]:8443", wantHost: "::1"},
		{name: "ipv4", raw: "https://127.0.0.1", wantStr: "https://127.0.0.1", wantHost: "127.0.0.1"},
		{name: "ipv4_mapped_ipv6_hex", raw: "https://[::ffff:102:304]", wantStr: "https://[::ffff:102:304]", wantHost: "::ffff:102:304"},
		{name: "numeric_label_not_last", raw: "https://1.example.com", wantStr: "https://1.example.com", wantHost: "1.example.com"},
		{name: "underscore_label", raw: "https://my_app.lan", wantStr: "https://my_app.lan", wantHost: "my_app.lan"},
		{name: "ipv6_bracketed", raw: "https://[2001:db8::1]", wantStr: "https://[2001:db8::1]", wantHost: "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseOrigin(tt.raw)
			if err != nil {
				t.Fatalf("ParseOrigin(%q) error = %v, want nil", tt.raw, err)
			}
			if got.String() != tt.wantStr {
				t.Errorf("ParseOrigin(%q).String() = %q, want %q", tt.raw, got.String(), tt.wantStr)
			}
			if got.Host() != tt.wantHost {
				t.Errorf("ParseOrigin(%q).Host() = %q, want %q", tt.raw, got.Host(), tt.wantHost)
			}
			if got.IsZero() {
				t.Errorf("ParseOrigin(%q).IsZero() = true, want false", tt.raw)
			}
		})
	}
}

// TestParseOrigin_refuses pins every parse-stage reason (RFC 6454 §4, RFC 3986
// §3.2). The trailing-dot row is the anchor against repairing the value:
// clientDataJSON's origin is compared byte for byte with the bound one
// (WebAuthn L3 §7.1, origin step), so a stripped dot would bind an origin the
// browser's re-presented value never matches.
func TestParseOrigin_refuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raw  string
		want OriginRejection
	}{
		{name: "empty", raw: "", want: OriginRejectMalformed},
		{name: "no_scheme", raw: "example.com", want: OriginRejectMalformed},
		{name: "ftp_scheme", raw: "ftp://example.com", want: OriginRejectMalformed},
		{name: "no_host", raw: "https://", want: OriginRejectMalformed},
		{name: "path", raw: "https://example.com/path", want: OriginRejectMalformed},
		{name: "query", raw: "https://example.com?q=1", want: OriginRejectMalformed},
		{name: "fragment", raw: "https://example.com#f", want: OriginRejectMalformed},
		{name: "userinfo", raw: "https://u:p@example.com", want: OriginRejectMalformed},
		{name: "non_numeric_port", raw: "https://example.com:abc", want: OriginRejectMalformed},
		{name: "port_out_of_range", raw: "https://example.com:99999", want: OriginRejectMalformed},
		{name: "port_zero", raw: "https://example.com:0", want: OriginRejectMalformed},
		{name: "port_leading_zero", raw: "https://example.com:0443", want: OriginRejectMalformed},
		{name: "empty_port_after_colon", raw: "https://example.com:", want: OriginRejectMalformed},
		{name: "opaque_origin_null", raw: "null", want: OriginRejectMalformed},
		{name: "trailing_dot", raw: "https://sub.example.com.", want: OriginRejectTrailingDot},
		{name: "empty_label", raw: "https://sub..example.com", want: OriginRejectEmptyLabel},
		{name: "leading_dot", raw: "https://.example.com", want: OriginRejectEmptyLabel},
		{name: "non_ascii_host", raw: "https://ex\u00e4mple.com", want: OriginRejectNonASCII},
		{name: "host_dquote", raw: `https://example.com"x`, want: OriginRejectMalformed},
		{name: "host_angle", raw: "https://example.com<x", want: OriginRejectMalformed},
		{name: "host_bracket", raw: "https://example.com]x", want: OriginRejectMalformed},
		{name: "host_quote", raw: "https://a'b.example.com", want: OriginRejectMalformed},
		{name: "ipv6_zone", raw: "https://[fe80::1%25eth0]", want: OriginRejectMalformed},
		{name: "ipv6_uncompressed", raw: "https://[0:0:0:0:0:0:0:1]", want: OriginRejectMalformed},
		{name: "ipv6_mapped_dotted", raw: "https://[::ffff:1.2.3.4]", want: OriginRejectMalformed},
		{name: "ipv6_compatible_dotted", raw: "https://[::1.2.3.4]", want: OriginRejectMalformed},
		{name: "ipv4_leading_zero", raw: "https://127.0.0.001", want: OriginRejectMalformed},
		{name: "ipv4_out_of_range", raw: "https://256.1.1.1", want: OriginRejectMalformed},
		{name: "ipv4_short", raw: "https://1.2.3", want: OriginRejectMalformed},
		{name: "ipv4_hex_label", raw: "https://0x7f.1", want: OriginRejectMalformed},
		{name: "ipv4_hex_number", raw: "https://0x7f000001", want: OriginRejectMalformed},
		{name: "ipv4_decimal_number", raw: "https://2130706433", want: OriginRejectMalformed},
		{name: "ipv4_two_parts", raw: "https://127.1", want: OriginRejectMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseOrigin(tt.raw)
			oe, ok := errors.AsType[*OriginError](err)
			if !ok {
				t.Fatalf("ParseOrigin(%q) = %v, %v; want a *OriginError", tt.raw, got, err)
			}
			if oe.Reason != tt.want {
				t.Errorf("ParseOrigin(%q) reason = %q, want %q", tt.raw, oe.Reason, tt.want)
			}
			if oe.Origin != tt.raw {
				t.Errorf("ParseOrigin(%q) error names %q, want the value as given", tt.raw, oe.Origin)
			}
			if oe.RPID != "" {
				t.Errorf("ParseOrigin(%q) error names relying party %q, want none at the parse stage", tt.raw, oe.RPID)
			}
			if !got.IsZero() {
				t.Errorf("ParseOrigin(%q) = %v on refusal, want the zero Origin", tt.raw, got)
			}
		})
	}
}

// TestOriginScheme pins Scheme against RFC 3986 §3.1 (a scheme compares
// case-insensitively and its canonical form is lowercase) and RFC 6454 §6.2
// (the serialization lowercases the scheme and the host): Scheme answers the
// lowercase scheme ParseOrigin canonicalized, and "" for the zero Origin.
func TestOriginScheme(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		raw        string
		wantScheme string
		wantHost   string
		wantStr    string
	}{
		{name: "https_uppercase_with_port", raw: "HTTPS://A.Example:8443", wantScheme: "https", wantHost: "a.example", wantStr: "https://a.example:8443"},
		{name: "http_uppercase_localhost", raw: "HTTP://localhost", wantScheme: "http", wantHost: "localhost", wantStr: "http://localhost"},
		{name: "https_mixed_case", raw: "hTTpS://example.com", wantScheme: "https", wantHost: "example.com", wantStr: "https://example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o, err := ParseOrigin(tt.raw)
			if err != nil {
				t.Fatalf("ParseOrigin(%q) error = %v, want nil", tt.raw, err)
			}
			if o.Scheme() != tt.wantScheme {
				t.Errorf("ParseOrigin(%q).Scheme() = %q, want %q", tt.raw, o.Scheme(), tt.wantScheme)
			}
			if o.Host() != tt.wantHost {
				t.Errorf("ParseOrigin(%q).Host() = %q, want %q", tt.raw, o.Host(), tt.wantHost)
			}
			if o.String() != tt.wantStr {
				t.Errorf("ParseOrigin(%q).String() = %q, want %q", tt.raw, o.String(), tt.wantStr)
			}
		})
	}
	t.Run("zero_origin", func(t *testing.T) {
		t.Parallel()
		if got := (Origin{}).Scheme(); got != "" {
			t.Errorf("Origin{}.Scheme() = %q, want \"\"", got)
		}
	})
}

// TestGuardOriginRejectionValues pins each rejection's string value, which an
// auth_origin_refused answer sends as its reason, and the order of
// OriginRejections: the parse, policy and list stages.
func TestGuardOriginRejectionValues(t *testing.T) {
	t.Parallel()
	want := []struct {
		r     OriginRejection
		value string
	}{
		{OriginRejectMalformed, "malformed"},
		{OriginRejectTrailingDot, "trailing_dot"},
		{OriginRejectEmptyLabel, "empty_label"},
		{OriginRejectNonASCII, "non_ascii"},
		{OriginRejectNoOrigin, "no_origin"},
		{OriginRejectInsecureScheme, "insecure_scheme"},
		{OriginRejectIPHost, "ip_host"},
		{OriginRejectHostNotCovered, "host_not_covered"},
		{OriginRejectNotAllowlisted, "not_allowlisted"},
	}
	order := make([]OriginRejection, 0, len(want))
	for _, w := range want {
		if string(w.r) != w.value {
			t.Errorf("rejection %q, want the value %q", w.r, w.value)
		}
		order = append(order, OriginRejection(w.value))
	}
	if got := OriginRejections(); !slices.Equal(got, order) {
		t.Errorf("OriginRejections() = %v, want %v", got, order)
	}
}
