package access

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Origin is a browser origin: an http or https scheme, a host and an optional
// port, with no path, query, fragment or userinfo. Construct one with
// [ParseOrigin]; the zero value is not a usable origin.
type Origin struct {
	scheme string
	host   string
	port   string
}

const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
)

// OriginRejection names why a string is not a usable origin, or why a
// relying party will not conduct a passkey ceremony at an origin.
type OriginRejection string

// The parse-stage rejections, reported by [ParseOrigin] with an empty
// [OriginError.RPID].
const (
	OriginRejectMalformed   OriginRejection = "malformed"
	OriginRejectTrailingDot OriginRejection = "trailing_dot"
	OriginRejectEmptyLabel  OriginRejection = "empty_label"
	OriginRejectNonASCII    OriginRejection = "non_ascii"
)

// The policy-stage rejections: the relying party's host rule refuses the
// origin.
const (
	OriginRejectNoOrigin       OriginRejection = "no_origin"
	OriginRejectInsecureScheme OriginRejection = "insecure_scheme"
	OriginRejectIPHost         OriginRejection = "ip_host"
	OriginRejectHostNotCovered OriginRejection = "host_not_covered"
)

// OriginRejectNotAllowlisted is the list-stage rejection: the host rule
// accepted the origin, and it is not one of the relying party's accepted
// origins, by default its own exact origin.
const OriginRejectNotAllowlisted OriginRejection = "not_allowlisted"

// OriginRejections returns every OriginRejection: the parse, policy and
// list stages in that order.
func OriginRejections() []OriginRejection {
	return []OriginRejection{
		OriginRejectMalformed, OriginRejectTrailingDot, OriginRejectEmptyLabel, OriginRejectNonASCII,
		OriginRejectNoOrigin, OriginRejectInsecureScheme, OriginRejectIPHost, OriginRejectHostNotCovered,
		OriginRejectNotAllowlisted,
	}
}

// OriginError reports a string that is not a usable origin, or an origin a
// relying party will not conduct a passkey ceremony at. Matchable with
// errors.As as the pointer form. Error's message is diagnostic and never
// quotes Origin, which a request can fill with anything; a consumer
// composes its own user-facing sentence from Reason, because only the
// consumer knows what it calls the setting that holds the relying-party ID.
type OriginError struct {
	// Origin is the refused value: as given for a parse failure, in canonical
	// form for a policy or list refusal.
	Origin string
	// RPID is the relying party that refused the origin; empty for a parse
	// failure, which involves no relying party.
	RPID   string
	Reason OriginRejection
}

func (e *OriginError) Error() string {
	if e.RPID == "" {
		return "access: not a usable browser origin: " + e.Reason.clause()
	}
	return fmt.Sprintf("access: the origin cannot conduct a ceremony for relying party %q: %s", e.RPID, e.Reason.clause())
}

func (r OriginRejection) clause() string {
	switch r {
	case OriginRejectMalformed:
		return "the value is not an http or https origin of the form scheme://host[:port]"
	case OriginRejectTrailingDot:
		return "the host must not end with a dot"
	case OriginRejectEmptyLabel:
		return "the host must not contain an empty label"
	case OriginRejectNonASCII:
		return "the host must be ASCII; apply IDNA normalization to it first"
	case OriginRejectNoOrigin:
		return "no origin was presented"
	case OriginRejectInsecureScheme:
		return "the scheme must be https unless the host is localhost"
	case OriginRejectIPHost:
		return "the host is an IP address, and an IP address can never be a relying-party ID"
	case OriginRejectHostNotCovered:
		return "the host is not the relying-party ID or a subdomain of it"
	case OriginRejectNotAllowlisted:
		return "the relying party accepts only its listed origins, by default its own exact origin, and this is not one of them"
	default:
		return string(r)
	}
}

// ParseOrigin parses a browser origin as a browser serializes it, typically an
// Origin request header; the error is a *[OriginError]. It folds ASCII case
// and elides a default port, as that serialization does, so [Origin.String]
// is what a passkey response's clientDataJSON origin must equal byte for byte.
// It refuses a trailing dot, an empty label, a non-ASCII host, one neither a
// hostname nor an IP address, and an IP address spelled otherwise: a repair
// would turn a refusal before the authenticator prompt into a mismatch after.
func ParseOrigin(raw string) (Origin, error) {
	o, err := parseOrigin(raw)
	if err != nil {
		return Origin{}, err
	}
	return o, nil
}

func parseOrigin(raw string) (Origin, *OriginError) {
	refuse := func(reason OriginRejection) (Origin, *OriginError) {
		return Origin{}, &OriginError{Origin: raw, Reason: reason}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return refuse(OriginRejectMalformed)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != schemeHTTPS && scheme != schemeHTTP) || u.Opaque != "" {
		return refuse(OriginRejectMalformed)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return refuse(OriginRejectMalformed)
	}
	if u.Path != "" && u.Path != "/" {
		return refuse(OriginRejectMalformed)
	}
	host, reason := parseHost(u.Hostname())
	if reason != "" {
		return refuse(reason)
	}
	port, ok := parsePort(u.Port(), scheme)
	if !ok || strings.HasSuffix(u.Host, ":") {
		return refuse(OriginRejectMalformed)
	}
	return Origin{scheme: scheme, host: host, port: port}, nil
}

// parseHost lowercases the host and refuses the three shapes no relying-party
// ID can ever cover, each with its own reason, then any host that is neither
// a hostname nor an IP address in its browser form; "" means accepted.
// url.Parse keeps a host holding '"', '<' or ']', which RFC 3986 section 3.2.2
// does not allow.
func parseHost(raw string) (string, OriginRejection) {
	host := strings.ToLower(raw)
	switch {
	case host == "":
		return "", OriginRejectMalformed
	case strings.HasSuffix(host, "."):
		return "", OriginRejectTrailingDot
	case strings.HasPrefix(host, ".") || strings.Contains(host, ".."):
		return "", OriginRejectEmptyLabel
	case !isASCII(host):
		return "", OriginRejectNonASCII
	case !isHostname(host) && !isCanonicalIP(host):
		return "", OriginRejectMalformed
	}
	return host, ""
}

// isHostname reports whether lowercase host is dot-separated, non-empty labels
// of ASCII letters, digits, '-' and '_' (WHATWG URL's domain parsing admits '_',
// https://url.spec.whatwg.org/#forbidden-domain-code-point) whose last label is
// not a number. A browser parses a host ending in a decimal or 0x-hex number as
// an IPv4 address, refusing it or opening another address
// (https://url.spec.whatwg.org/#ends-in-a-number-checker).
func isHostname(host string) bool {
	last := ""
	for label := range strings.SplitSeq(host, ".") {
		if label == "" {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
		last = label
	}
	if hex, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") != ""
	}
	return strings.Trim(last, "0123456789") != ""
}

// isCanonicalIP reports whether host is a zoneless IP address spelled as a
// browser serializes it: dotted-decimal IPv4, and RFC 5952 IPv6 except that an
// IPv4-mapped address is written in hex (::ffff:102:304), never dotted
// (https://url.spec.whatwg.org/#concept-ipv6-serializer). A browser sends only
// this form, and the response's origin is compared textually.
func isCanonicalIP(host string) bool {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return false
	}
	if a.Is4In6() {
		b := a.As16()
		return host == fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
	}
	return host == a.String()
}

// parsePort returns the port to carry, "" for the scheme's default, and false
// for a value outside 1..65535 or one not spelled canonically (a leading zero):
// the comparator matches the port textually, so a spelling it would not match
// is refused rather than repaired. url.Parse already refuses a non-numeric port.
func parsePort(port, scheme string) (string, bool) {
	if port == "" {
		return "", true
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", false
	}
	if (scheme == schemeHTTPS && n == 443) || (scheme == schemeHTTP && n == 80) {
		return "", true
	}
	return strconv.Itoa(n), true
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// String renders the origin in its canonical form, "scheme://host[:port]",
// with an IPv6 host bracketed (RFC 6454 §6.2). It is the value a passkey
// ceremony's response is compared against.
func (o Origin) String() string {
	host := o.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if o.port == "" {
		return o.scheme + "://" + host
	}
	return o.scheme + "://" + host + ":" + o.port
}

// Scheme returns the lowercase scheme, "https" or "http"; "" for the zero
// value.
func (o Origin) Scheme() string { return o.scheme }

// Host returns the ASCII-lowercased host, without brackets or port.
func (o Origin) Host() string { return o.host }

// IsZero reports whether o is the zero value rather than a parsed origin.
func (o Origin) IsZero() bool { return o == Origin{} }
