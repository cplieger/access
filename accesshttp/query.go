package accesshttp

import (
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/go/errcode"
)

// This file holds accesshttp's only reads of a request's query: a handler
// receives its route's decoded Query struct and cannot read an undeclared
// key.

// callbackParams are the parameters RFC 6749 §4.1.2 and §4.1.2.1, OpenID
// Connect Core 1.0 §3.1.2.5 and RFC 9207 §2 define for an authorization
// response. RFC 6749 §3.1 forbids repeating one, and its erratum 5708 limits
// that rule to defined parameters, so any other key may repeat.
var callbackParams = []string{"code", "state", "error", "error_description", "error_uri", "iss"}

// decodeQuery decodes r's query into a new value of s.query, or returns a
// nil Value for a route that accepts none. A token route refuses a token
// in its query: a URL is logged and kept in history, a body is not. A JSON
// route refuses a key its Query lacks, as an unknown body member is. A
// callback repeating one of callbackParams, or holding a malformed one,
// decodes as its state alone, when sent once and well formed, which
// oidcCallback marks Malformed for Finish to refuse before any token call,
// ending the flow the state names; any other key it ignores (RFC 6749
// §3.1).
func decodeQuery(s *routeSpec, r *http.Request) (reflect.Value, error) {
	pairs := queryPairs(r.URL.RawQuery)
	if s.tokenBody && slices.ContainsFunc(pairs, func(p queryPair) bool { return p.names("token") }) {
		return reflect.Value{}, refused(access.CodeBadQuery, ReasonTokenInQuery, errcode.Field{Path: "token", Code: errcode.FieldUnknown})
	}
	if s.query == nil {
		return reflect.Value{}, nil
	}
	out := reflect.New(s.query).Elem()
	if s.name == routeOIDCCallback && callbackVoided(pairs) {
		return voidedCallback(pairs, out), nil
	}
	var fs []errcode.Field
	if !s.redirect {
		fs = unknownKeys(pairs, s.query)
	}
	for i := range s.query.NumField() {
		f := s.query.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		vals, malformed := valuesOf(pairs, key)
		switch {
		case s.redirect:
			setLenient(vals, out.Field(i))
		case out.Field(i).Kind() == reflect.Slice:
			fs = append(fs, setRepeated(key, vals, malformed, out.Field(i))...)
		case len(vals) > 1:
			fs = append(fs, errcode.Field{Path: key, Code: errcode.FieldDuplicate})
		case malformed || (len(vals) == 1 && !setStrict(vals[0], out.Field(i))):
			fs = append(fs, errcode.Field{Path: key, Code: errcode.FieldMalformed})
		}
	}
	if len(fs) > 0 {
		return reflect.Value{}, refused(access.CodeBadQuery, "", fs...)
	}
	return out, nil
}

// voidedCallback is a voided callback's query, out: its state alone, when
// sent once and well formed.
func voidedCallback(pairs []queryPair, out reflect.Value) reflect.Value {
	if vals, malformed := valuesOf(pairs, "state"); len(vals) == 1 && !malformed {
		out.FieldByName("State").SetString(vals[0])
	}
	return out
}

// oidcCallback is c's callback as OIDCFinish reads it: its decoded query,
// Malformed where callbackVoided holds.
func oidcCallback(c *call) access.OIDCCallback {
	q := queryOf[OIDCCallbackQuery](c)
	return access.OIDCCallback{State: q.State, Code: q.Code, Error: q.Error, Malformed: callbackVoided(queryPairs(c.r.URL.RawQuery))}
}

// callbackVoided reports a callback repeating one of callbackParams or
// holding a malformed one.
func callbackVoided(pairs []queryPair) bool {
	return slices.ContainsFunc(callbackParams, func(key string) bool {
		vals, malformed := valuesOf(pairs, key)
		return malformed || len(vals) > 1
	})
}

// unknownKeys is an unknown field per key of pairs that names no member of
// t, each once, and a malformed field at a malformed pair naming none.
func unknownKeys(pairs []queryPair, t reflect.Type) []errcode.Field {
	declared := func(p queryPair) bool {
		for f := range t.Fields() {
			if key, _, _ := strings.Cut(f.Tag.Get("json"), ","); p.names(key) {
				return true
			}
		}
		return false
	}
	var fs []errcode.Field
	seen := map[string]bool{}
	for _, p := range pairs {
		if declared(p) {
			continue
		}
		f := errcode.Field{Path: p.key, Code: errcode.FieldUnknown}
		if p.malformed {
			f = errcode.Field{Path: p.keys[0], Code: errcode.FieldMalformed}
		}
		if !seen[f.Path] {
			seen[f.Path] = true
			fs = append(fs, f)
		}
	}
	return fs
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

// setRepeated sets a JSON route's []string key, the one kind of key that
// repeats, to vals in order; a malformed pair refuses key, an empty value
// its own element.
func setRepeated(key string, vals []string, malformed bool, field reflect.Value) []errcode.Field {
	if malformed {
		return []errcode.Field{{Path: key, Code: errcode.FieldMalformed}}
	}
	var fs []errcode.Field
	for j, v := range vals {
		if v == "" {
			fs = append(fs, errcode.Field{Path: key + "[" + strconv.Itoa(j) + "]", Code: errcode.FieldMalformed})
		}
	}
	if len(fs) == 0 && len(vals) > 0 {
		field.Set(reflect.ValueOf(slices.Clone(vals)))
	}
	return fs
}

// setLenient sets the callback's key, which refuses nothing: Finish, not
// the decode, answers a callback that is not its flow's.
func setLenient(vals []string, field reflect.Value) {
	if len(vals) > 0 {
		field.SetString(vals[0])
	}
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
