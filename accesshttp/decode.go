package accesshttp

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/errcode"
)

// maxBodyBytes caps every JSON body (WebAuthn finish bodies have their own
// cap, access.MaxPasskeyResponseBytes).
const maxBodyBytes = 4 << 10

// secretFields are the request keys that hold a password or a token. The
// decoder never reports them missing: the handler wraps each in a Secret,
// and an empty one is account's or the handler's refusal to name.
var secretFields = map[string]bool{"password": true, "token": true, "current_password": true}

// decodeJSON decodes r's body strictly into a T, in the two stages of
// RFC 7493's I-JSON. Its errors are a *http.MaxBytesError or a
// requestError carrying the refused fields, never the decoder's text, which
// quotes a mistyped value.
func decodeJSON[T any](w http.ResponseWriter, r *http.Request) (T, error) {
	return decodeJSONUpTo[T](w, r, maxBodyBytes)
}

// decodeJSONUpTo is decodeJSON for a body of at most limit bytes.
func decodeJSONUpTo[T any](w http.ResponseWriter, r *http.Request, limit int64) (T, error) {
	var v T
	data, err := readBody(w, r, limit)
	if err != nil {
		return v, err
	}
	if err := wireStage(data); err != nil {
		return v, err
	}
	if err := typedStage(reflect.TypeFor[T](), data); err != nil {
		return v, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, refused(access.CodeInvalidBody, ReasonBody)
	}
	return v, nil
}

// wireStage refuses as bad_body a body that is not one I-JSON value (RFC
// 7493 §2): RFC 8259 §8.1 requires UTF-8, and §4 and §8.2 leave a repeated
// name and an unpaired surrogate to each reader, so two readers of one body
// could see different values. jsontext's default options refuse those
// three; a noncharacter is checked here.
func wireStage(data []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if _, err := dec.ReadValue(); err != nil {
		var at jsontext.Pointer
		if se, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
			at = se.JSONPointer
		}
		return refused(access.CodeBadBody, ReasonMalformedJSON, fieldAt(at, errcode.FieldMalformed)...)
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return refused(access.CodeBadBody, ReasonTrailingData)
	}
	dec = jsontext.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil
		}
		if tok.Kind() == '"' && strings.ContainsFunc(tok.String(), nonCharacter) {
			return refused(access.CodeBadBody, ReasonMalformedJSON, fieldAt(dec.StackPointer(), errcode.FieldMalformed)...)
		}
	}
}

// nonCharacter reports a Unicode noncharacter, which RFC 7493 §2.1 bars.
func nonCharacter(r rune) bool {
	return r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE
}

// typedStage refuses as invalid_body a value that is not an object of t's
// members: every member t lacks, holding null or a value its type refuses,
// in body order, then every required member missing, in t's order. A
// required member is one with neither omitempty nor omitzero that is not a
// secret field.
func typedStage(t reflect.Type, data []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if tok, _ := dec.ReadToken(); tok.Kind() != '{' {
		return refused(access.CodeInvalidBody, ReasonBody)
	}
	members := map[string]reflect.StructField{}
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		members[name] = f
	}
	var fs errcode.FieldErrors
	reason, present := "", map[string]bool{}
	for dec.PeekKind() != '}' {
		name, _ := dec.ReadToken()
		key := name.String() // a Token is void after the next read
		value, _ := dec.ReadValue()
		present[key] = true
		f, ok := members[key]
		switch {
		case !ok:
			reason = ReasonUnknownField
			fs = append(fs, errcode.Field{Path: key, Code: errcode.FieldUnknown})
		case value.Kind() == 'n':
			fs = append(fs, errcode.Field{Path: key, Code: errcode.FieldMalformed})
		default:
			if err := json.Unmarshal(value, reflect.New(f.Type).Interface()); err != nil {
				fs = append(fs, errcode.Field{Path: memberPath(key, err), Code: errcode.FieldMalformed})
			}
		}
	}
	for f := range t.Fields() {
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !present[name] && !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") && !secretFields[name] {
			fs = append(fs, errcode.Field{Path: name, Code: errcode.FieldRequired})
		}
	}
	if len(fs) == 0 {
		return nil
	}
	return refused(access.CodeInvalidBody, reason, fs...)
}

// memberPath is the path of the value err refused inside member key, or
// key when err names none in errcode's grammar.
func memberPath(key string, err error) string {
	se, ok := errors.AsType[*json.SemanticError](err)
	if !ok {
		return key
	}
	if p, ok := pointerPath(jsontext.Pointer("/" + key + string(se.JSONPointer))); ok {
		return p
	}
	return key
}

// readBody reads r's JSON body whole, refusing another Content-Type and a
// body past limit with its *http.MaxBytesError.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, refused(access.CodeUnsupportedMediaType, ReasonContentType)
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			return nil, err
		}
		return nil, refused(access.CodeBadBody, ReasonBody)
	}
	return data, nil
}

// readCredential reads a WebAuthn finish body before account sees it, so an
// overlong one is refused before its ceremony is spent or anything parses.
func readCredential(w http.ResponseWriter, r *http.Request) (io.Reader, error) {
	data, err := readBody(w, r, access.MaxPasskeyResponseBytes)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(data), nil
}

// decodeProof decodes an optional SecondFactorProof body, up to a WebAuthn
// response's cap since it may carry an assertion: no body, or {}, is no
// proof, and a body naming both arms, or half of the passkey one, is
// refused by the field it should not or does not hold.
func decodeProof(w http.ResponseWriter, r *http.Request) (account.SecondFactorProof, error) {
	if r.ContentLength == 0 {
		return account.SecondFactorProof{}, nil
	}
	req, err := decodeJSONUpTo[SecondFactorProof](w, r, access.MaxPasskeyResponseBytes)
	if err != nil {
		return account.SecondFactorProof{}, err
	}
	passkey := req.Ceremony != "" || len(req.Assertion) > 0
	switch {
	case req.Code != "" && passkey:
		return account.SecondFactorProof{}, refusedField(access.CodeInvalidBody, "code", errcode.FieldUnion)
	case req.Code != "":
		return account.ProofCode(req.Code), nil
	case !passkey:
		return account.SecondFactorProof{}, nil
	case req.Ceremony == "":
		return account.SecondFactorProof{}, refusedField(access.CodeInvalidBody, "ceremony", errcode.FieldRequired)
	case len(req.Assertion) == 0:
		return account.SecondFactorProof{}, refusedField(access.CodeInvalidBody, "assertion", errcode.FieldRequired)
	}
	return account.ProofPasskey(req.Ceremony, req.Assertion), nil
}

// requireSecret wraps a decoded password or token field; an empty one is
// the required member key.
func requireSecret(key, value string) (access.Secret, error) {
	if value == "" {
		return access.Secret{}, refusedField(access.CodeInvalidBody, key, errcode.FieldRequired)
	}
	return access.NewSecret(value), nil
}

// sessionIDLen is a session ID's length: 128 random bits in lowercase hex.
const sessionIDLen = 32

// pathValues parses s's path value into c, or refuses it not_found, the
// answer an unknown value gets: a value outside its grammar names no
// resource.
func pathValues(s *routeSpec, r *http.Request, c *call) error {
	switch s.pathID {
	case pathInt:
		id, ok := positiveDecimal(r.PathValue(pathKey))
		if !ok {
			return refused(access.CodeNotFound, "")
		}
		c.id = id
	case pathSession:
		id := r.PathValue(pathKey)
		if len(id) != sessionIDLen || strings.Trim(id, "0123456789abcdef") != "" {
			return refused(access.CodeNotFound, "")
		}
		c.sessionID = id
	default:
	}
	return nil
}
