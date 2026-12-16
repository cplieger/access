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
	"strconv"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/errcode"
)

// maxBodyBytes caps every JSON body (WebAuthn finish bodies have their own
// cap, access.MaxPasskeyResponseBytes).
const maxBodyBytes = 4 << 10

// decodeJSON decodes r's body strictly into a T, wireStage's then
// typedStage's. Its errors are a *http.MaxBytesError or a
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

// wireStage refuses as bad_body a body that is not one JSON value two
// readers see alike: RFC 8259 §8.1 requires UTF-8, and §4 and §8.2 leave a
// repeated name and an unpaired surrogate to each reader. jsontext's
// default options refuse those three. A noncharacter passes, though
// RFC 7493 §2.1 bars it: Unicode Corrigendum #9 allows it in interchange
// and Go's encoders emit it.
func wireStage(data []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if _, err := dec.ReadValue(); err != nil {
		var at jsontext.Pointer
		if se, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
			at = se.JSONPointer
		}
		return refused(access.CodeBadBody, ReasonMalformedJSON, malformedAt(at)...)
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return refused(access.CodeBadBody, ReasonTrailingData)
	}
	return nil
}

// typedStage refuses as invalid_body a value that is not an object of t's
// members: every member t lacks, holding a value its type refuses or ""
// under `wire:"nonempty"`, in body order with one per array element it
// refuses, then every required member missing, in t's order. A required
// member is one with neither omitempty nor omitzero; a member only some
// requests need carries one, and its operation refuses it absent.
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
		case f.Tag.Get("wire") == "nonempty" && string(value) == `""`:
			fs = append(fs, errcode.Field{Path: key, Code: errcode.FieldRequired})
		default:
			fs = append(fs, valueFields(jsontext.Pointer("").AppendToken(key), f.Type, value)...)
		}
	}
	for f := range t.Fields() {
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !present[name] && !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") {
			fs = append(fs, errcode.Field{Path: name, Code: errcode.FieldRequired})
		}
	}
	if len(fs) == 0 {
		return nil
	}
	return refused(access.CodeInvalidBody, reason, fs...)
}

// valueFields is every field value refuses as a t at pointer at: null,
// which the decoder would read as the zero value; one per element an array
// refuses; else the value the decoder's error points to, or at itself when
// errcode's grammar cannot spell that. A []byte, json.RawMessage included,
// is one value, its content its reader's to judge.
func valueFields(at jsontext.Pointer, t reflect.Type, value jsontext.Value) []errcode.Field {
	if value.Kind() == 'n' {
		return malformedAt(at)
	}
	var elems []jsontext.Value
	if t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8 && value.Kind() == '[' && json.Unmarshal(value, &elems) == nil {
		var fs []errcode.Field
		for i, el := range elems {
			fs = append(fs, valueFields(at.AppendToken(strconv.Itoa(i)), t.Elem(), el)...)
		}
		return fs
	}
	err := json.Unmarshal(value, reflect.New(t).Interface())
	if err == nil {
		return nil
	}
	if se, ok := errors.AsType[*json.SemanticError](err); ok {
		if f := malformedAt(at + se.JSONPointer); f != nil {
			return f
		}
	}
	return malformedAt(at)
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

// readCredential reads a WebAuthn finish body and runs wireStage on it
// before account sees it, so an overlong body, one that is not one JSON
// value every reader sees alike, and one whose root is not the object a
// credential's JSON is (WebAuthn Level 3 §5.1.8, §5.1.9) are refused before
// its ceremony is spent. The members are the engine's to judge.
func readCredential(w http.ResponseWriter, r *http.Request) (io.Reader, error) {
	data, err := readBody(w, r, access.MaxPasskeyResponseBytes)
	if err != nil {
		return nil, err
	}
	if err := wireStage(data); err != nil {
		return nil, err
	}
	if jsontext.Value(data).Kind() != '{' {
		return nil, refused(access.CodeInvalidBody, ReasonBody)
	}
	return bytes.NewReader(data), nil
}

// decodeProof decodes an optional SecondFactorProof body, up to a WebAuthn
// response's cap since it may carry an assertion: no body, or {}, is no
// proof, and otherwise proofOf's answer.
func decodeProof(w http.ResponseWriter, r *http.Request) (account.SecondFactorProof, error) {
	if r.ContentLength == 0 {
		return account.SecondFactorProof{}, nil
	}
	req, err := decodeJSONUpTo[SecondFactorProof](w, r, access.MaxPasskeyResponseBytes)
	if err != nil {
		return account.SecondFactorProof{}, err
	}
	return proofOf(req)
}

// decodeRemoval decodes an optional FactorRemovalRequest body as
// decodeProof does its proof.
func decodeRemoval(w http.ResponseWriter, r *http.Request) (account.Removal, error) {
	if r.ContentLength == 0 {
		return account.Removal{}, nil
	}
	req, err := decodeJSONUpTo[FactorRemovalRequest](w, r, access.MaxPasskeyResponseBytes)
	if err != nil {
		return account.Removal{}, err
	}
	proof, err := proofOf(SecondFactorProof{Code: req.Code, Ceremony: req.Ceremony, Assertion: req.Assertion})
	return account.Removal{Proof: proof, EndOtherSessions: req.EndOtherSessions}, err
}

// proofOf is the proof req's one set arm carries, refusing a body naming
// both arms, half of the passkey one, or an assertion that is not the
// object a credential's JSON is (WebAuthn Level 3 §5.1.9), by the field,
// before account takes the ceremony.
func proofOf(req SecondFactorProof) (account.SecondFactorProof, error) {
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
	case req.Assertion.Kind() != '{':
		return account.SecondFactorProof{}, refusedField(access.CodeInvalidBody, "assertion", errcode.FieldMalformed)
	}
	return account.ProofPasskey(req.Ceremony, req.Assertion), nil
}

// hexIDLen is a session or token ID's length: 128 random bits in lowercase
// hex.
const hexIDLen = 32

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
	case pathSession, pathInvite:
		id := r.PathValue(pathKey)
		if len(id) != hexIDLen || strings.Trim(id, "0123456789abcdef") != "" {
			return refused(access.CodeNotFound, "")
		}
		c.hexID = id
	default:
	}
	return nil
}
