package accesshttp

import (
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cplieger/access"
)

// This file holds accesshttp's only reads of a request's query: a handler
// receives its route's decoded Query struct and cannot read an undeclared
// key.

// signInRedirect is the one query key the sign-in start repairs to "/".
const signInRedirect = "redirect"

// callbackParams are the parameters RFC 6749 §4.1.2 and §4.1.2.1, OpenID
// Connect Core 1.0 §3.1.2.5 and RFC 9207 §2 define for an authorization
// response. RFC 6749 §3.1 forbids repeating one, and its erratum 5708 limits
// that rule to defined parameters, so any other key may repeat.
var callbackParams = []string{"code", "state", "error", "error_description", "error_uri", "iss"}

// decodeQuery decodes r's query into a new value of s.query, or returns a
// nil Value for a route that accepts none. A token route refuses a token
// in its query: a URL is logged and kept in history, a body is not. A
// callback repeating one of callbackParams, or holding a malformed one,
// decodes as the zero query, whose empty state Finish refuses after it
// clears the flow cookie, before any token call.
func decodeQuery(s *routeSpec, r *http.Request) (reflect.Value, error) {
	pairs := queryPairs(r.URL.RawQuery)
	if s.tokenBody && slices.ContainsFunc(pairs, func(p queryPair) bool { return p.names("token") }) {
		return reflect.Value{}, badRequest(ReasonTokenInQuery)
	}
	if s.query == nil {
		return reflect.Value{}, nil
	}
	out := reflect.New(s.query).Elem()
	if s.name == routeOIDCCallback && slices.ContainsFunc(callbackParams, func(key string) bool {
		vals, malformed := valuesOf(pairs, key)
		return malformed || len(vals) > 1
	}) {
		return out, nil
	}
	for i := range s.query.NumField() {
		f := s.query.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		vals, malformed := valuesOf(pairs, key)
		if s.redirect {
			setLenient(s, key, vals, malformed, out.Field(i))
			continue
		}
		if malformed || len(vals) > 1 || (len(vals) == 1 && !setStrict(vals[0], out.Field(i))) {
			return reflect.Value{}, badRequest(key)
		}
	}
	return out, nil
}

// queryPair is one '&'-separated pair of a raw query. url.ParseQuery drops
// a pair that fails to unescape or holds ';' without an error, which would
// turn a malformed key=%ZZ into an absent key; a malformed pair is kept
// here, with every key it may name.
type queryPair struct {
	key, value string
	keys       []string // malformed only: each ';' segment's raw and unescaped key
	malformed  bool
}

func queryPairs(raw string) []queryPair {
	var pairs []queryPair
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		key, keyErr := url.QueryUnescape(k)
		value, valueErr := url.QueryUnescape(v)
		if keyErr == nil && valueErr == nil && !strings.Contains(part, ";") {
			pairs = append(pairs, queryPair{key: key, value: value})
			continue
		}
		p := queryPair{malformed: true}
		for seg := range strings.SplitSeq(part, ";") {
			rawKey, _, _ := strings.Cut(seg, "=")
			p.keys = append(p.keys, rawKey)
			if unescaped, err := url.QueryUnescape(rawKey); err == nil {
				p.keys = append(p.keys, unescaped)
			}
		}
		pairs = append(pairs, p)
	}
	return pairs
}

// names reports whether p is, or may be, a pair for key.
func (p queryPair) names(key string) bool {
	if p.malformed {
		return slices.Contains(p.keys, key)
	}
	return p.key == key
}

// valuesOf returns key's well-formed values in order, and whether any pair
// that may name key is malformed.
func valuesOf(pairs []queryPair, key string) (vals []string, malformed bool) {
	for _, p := range pairs {
		switch {
		case !p.names(key):
		case p.malformed:
			malformed = true
		default:
			vals = append(vals, p.value)
		}
	}
	return vals, malformed
}

// setStrict sets a JSON route's declared key to raw, reporting false for a value
// it refuses.
func setStrict(raw string, field reflect.Value) bool {
	switch field.Kind() {
	case reflect.Bool:
		if raw != "true" {
			return false
		}
		field.SetBool(true)
	case reflect.Int64:
		n, ok := positiveDecimal(raw)
		if !ok {
			return false
		}
		field.SetInt(n)
	case reflect.String:
		field.SetString(raw)
	default:
		return false
	}
	return true
}

// setLenient sets a redirect route's key, which refuses nothing, so the
// callback's Finish clears the flow cookie on every outcome and the sign-in
// start falls back to "/".
func setLenient(s *routeSpec, key string, vals []string, malformed bool, field reflect.Value) {
	if s.name == routeOIDCStartSignIn && key == signInRedirect {
		if len(vals) > 0 || malformed {
			field.SetString(signInTarget(vals, malformed))
		}
		return
	}
	if len(vals) > 0 {
		field.SetString(vals[0])
	}
}

// signInTarget is the sign-in start's redirect: one well-formed value that
// ValidateRedirectURI keeps and that fits access.MaxOIDCRedirectBytes, else "/".
func signInTarget(vals []string, malformed bool) string {
	if malformed || len(vals) != 1 || len(vals[0]) > access.MaxOIDCRedirectBytes {
		return "/"
	}
	return access.ValidateRedirectURI(vals[0])
}

// positiveDecimal parses a canonical positive decimal int64: digits only,
// no sign and no leading zero.
func positiveDecimal(s string) (int64, bool) {
	if s == "" || s[0] == '0' || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}
