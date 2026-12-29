package accesshttp

import (
	"encoding/json/jsontext"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// validFields is fs's fields passing errcode.Field.Valid, at most
// access.MaxFields, or nil for none.
func validFields(fs []errcode.Field) errcode.FieldErrors {
	var out errcode.FieldErrors
	for _, f := range fs {
		if len(out) == access.MaxFields {
			break
		}
		if f.Valid() {
			out = append(out, f)
		}
	}
	return out
}

// malformedAt is a malformed field at the member p points to, or none for
// the root.
func malformedAt(p jsontext.Pointer) []errcode.Field {
	path, ok := pointerPath(p)
	if !ok {
		return nil
	}
	return []errcode.Field{{Path: path, Code: errcode.FieldMalformed}}
}

// pointerPath is RFC 6901 pointer p in errcode's path grammar: a member
// token as a segment, an array index as "[n]". It reports false for the
// root and for a token the grammar cannot spell.
func pointerPath(p jsontext.Pointer) (string, bool) {
	var b strings.Builder
	for tok := range p.Tokens() {
		switch {
		case b.Len() > 0 && tok != "" && strings.Trim(tok, "0123456789") == "":
			b.WriteString("[" + tok + "]")
		case b.Len() > 0:
			b.WriteString("." + tok)
		default:
			b.WriteString(tok)
		}
	}
	path := b.String()
	return path, errcode.Field{Path: path, Code: errcode.FieldMalformed}.Valid()
}

// fieldsOf is the refused fields err carries on route s: a requestError's
// own, or the member a domain refusal concerns when s's request or query
// declares it.
func fieldsOf(err error, s *routeSpec) errcode.FieldErrors {
	if re, ok := errors.AsType[*requestError](err); ok {
		return re.fields
	}
	path, f := domainField(err, s)
	if path == "" || !s.declares(path) {
		return nil
	}
	if f.Path == "" {
		f.Path = path
	}
	return validFields([]errcode.Field{f})
}

// domainField is the request member a domain refusal concerns and its
// field, or "" for a refusal of no one member. The field's Path is set only
// where it names an element of the member.
func domainField(err error, s *routeSpec) (string, errcode.Field) {
	if te, ok := errors.AsType[*account.TextError](err); ok {
		return textMember(te.Field, s), textField(te)
	}
	if me, ok := errors.AsType[*account.MalformedError](err); ok {
		return me.Field, errcode.Field{Code: errcode.FieldPattern}
	}
	if le, ok := errors.AsType[*account.LogFilterError](err); ok {
		switch le.Reason {
		case account.ReasonLogLimit:
			return "limit", rangeField(0, account.MaxLogPage, errcode.RangeValue)
		case account.ReasonLogKind:
			return "kinds", errcode.Field{Path: "kinds[" + strconv.Itoa(le.Index) + "]", Code: errcode.FieldEnum}
		default:
			return "", errcode.Field{}
		}
	}
	switch {
	case errors.Is(err, account.ErrTTLTooLong), errors.Is(err, account.ErrTTLNegative):
		return "hours", rangeField(0, int64(account.MaxInviteTTL/time.Hour), errcode.RangeValue)
	case errors.Is(err, account.ErrKeyExpiryInvalid):
		return "expires_in_days", errcode.Field{Code: errcode.FieldRange, Range: &errcode.Range{Min: new(int64(0)), Of: errcode.RangeValue}}
	case errors.Is(err, access.ErrOIDCRedirectTooLong):
		return "redirect", errcode.Field{Code: errcode.FieldRange, Range: &errcode.Range{Max: new(int64(access.MaxOIDCRedirectBytes)), Of: errcode.RangeBytes}}
	case errors.Is(err, account.ErrCurrentPasswordRequired):
		return "current_password", errcode.Field{Code: errcode.FieldRequired}
	case errors.Is(err, account.ErrUnknownSSOMode):
		return "mode", errcode.Field{Code: errcode.FieldEnum}
	default:
		return "", errcode.Field{}
	}
}

// textMember is the request member a TextError's Field arrived in: a key
// or session label is "label", a passkey's name "name".
func textMember(field string, s *routeSpec) string {
	if field == account.TextFieldLabel && !s.declares("label") {
		return "name"
	}
	return field
}

func textField(te *account.TextError) errcode.Field {
	switch te.Reason {
	case account.ReasonEmpty:
		return errcode.Field{Code: errcode.FieldRequired}
	case account.ReasonTooLong:
		return errcode.Field{Code: errcode.FieldRange, Range: &errcode.Range{Max: new(int64(te.MaxRunes)), Of: errcode.RangeCharacters}}
	default:
		return errcode.Field{Code: errcode.FieldPattern}
	}
}

func rangeField(lo, hi int64, of errcode.RangeUnit) errcode.Field {
	return errcode.Field{Code: errcode.FieldRange, Range: &errcode.Range{Min: &lo, Max: &hi, Of: of}}
}

// declares reports whether s's request or query type has member name.
func (s *routeSpec) declares(name string) bool {
	for _, t := range []reflect.Type{s.request, s.query} {
		if t == nil {
			continue
		}
		for f := range t.Fields() {
			if n, _, _ := strings.Cut(f.Tag.Get("json"), ","); n == name {
				return true
			}
		}
	}
	return false
}
