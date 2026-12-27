package accesshttp

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/go/errcode"
)

// maxBodyBytes caps every JSON body (WebAuthn finish bodies have their own
// cap, access.MaxPasskeyResponseBytes).
const maxBodyBytes = 4 << 10

// decodeJSON decodes r's body strictly into a T, wireStage's then
// typedStage's, which refuses the members off names as unknown. Its errors
// are a *http.MaxBytesError or a requestError carrying the refused fields,
// never the decoder's text, which quotes a mistyped value.
func decodeJSON[T any](w http.ResponseWriter, r *http.Request, off ...string) (T, error) {
	return decodeJSONUpTo[T](w, r, maxBodyBytes, off...)
}

// decodeJSONUpTo is decodeJSON for a body of at most limit bytes.
func decodeJSONUpTo[T any](w http.ResponseWriter, r *http.Request, limit int64, off ...string) (T, error) {
	var v T
	data, err := readBody(w, r, limit)
	if err != nil {
		return v, err
	}
	if err := wireStage(data); err != nil {
		return v, err
	}
	if err := typedStage(reflect.TypeFor[T](), data, off...); err != nil {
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
// members: every member t lacks or off names, holding a value its type or
// its wire rule refuses, in body order with one per array element it
// refuses; then every required member missing, in t's order; then the arms
// armFields refuses. A required member is one with neither omitempty nor
// omitzero; a member only some requests need carries one, and its
// operation refuses it absent.
func typedStage(t reflect.Type, data []byte, off ...string) error {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if tok, _ := dec.ReadToken(); tok.Kind() != '{' {
		return refused(access.CodeInvalidBody, ReasonBody)
	}
	members := map[string]reflect.StructField{}
	for f := range t.Fields() {
		if name := memberName(&f); !slices.Contains(off, name) {
			members[name] = f
		}
	}
	var fs errcode.FieldErrors
	reason, present, set := "", map[string]bool{}, map[string]bool{}
	for dec.PeekKind() != '}' {
		name, _ := dec.ReadToken()
		key := name.String() // a Token is void after the next read
		value, _ := dec.ReadValue()
		present[key] = true
		set[key] = string(value) != `""`
		f, ok := members[key]
		if !ok {
			reason = ReasonUnknownField
			fs = append(fs, errcode.Field{Path: key, Code: errcode.FieldUnknown})
			continue
		}
		fs = append(fs, memberFields(key, &f, value)...)
	}
	for f := range t.Fields() {
		_, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !present[memberName(&f)] && !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") {
			fs = append(fs, errcode.Field{Path: memberName(&f), Code: errcode.FieldRequired})
		}
	}
	fs = append(fs, armFields(t, set)...)
	if len(fs) == 0 {
		return nil
	}
	return refused(access.CodeInvalidBody, reason, fs...)
}

// memberName is f's JSON member name.
func memberName(f *reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	return name
}

// Wire rules: a request member's `wire` tag names the rule beyond its type
// that its value must meet, so typedStage refuses it beside every other
// member.
const (
	ruleNonempty  = "nonempty"  // a string the request always needs: "" is required
	ruleAdminCode = "admincode" // a nonempty string admincode.Parse reads as a code
	ruleObject    = "object"    // a JSON object, its content its reader's to judge
	ruleChoice    = "choice"    // a JSON object of at most maxSetupChoiceBytes
)

// maxSetupChoiceBytes caps setup_choice, the bound bolttable's lifecycle
// reads its choice under.
const maxSetupChoiceBytes = 1 << 10

// memberFields is every field member key's value refuses as f: its type's
// refusals, else its wire rule's.
func memberFields(key string, f *reflect.StructField, value jsontext.Value) []errcode.Field {
	if fs := valueFields(jsontext.Pointer("").AppendToken(key), f.Type, value); fs != nil {
		return fs
	}
	rule := f.Tag.Get("wire")
	switch {
	case (rule == ruleNonempty || rule == ruleAdminCode) && string(value) == `""`:
		return []errcode.Field{{Path: key, Code: errcode.FieldRequired}}
	case rule == ruleAdminCode && !isAdminCode(value):
		return []errcode.Field{{Path: key, Code: errcode.FieldPattern}}
	case (rule == ruleObject || rule == ruleChoice) && value.Kind() != '{':
		return []errcode.Field{{Path: key, Code: errcode.FieldMalformed}}
	case rule == ruleChoice && len(value) > maxSetupChoiceBytes:
		return []errcode.Field{{Path: key, Code: errcode.FieldRange, Range: &errcode.Range{Max: new(int64(maxSetupChoiceBytes)), Of: errcode.RangeBytes}}}
	}
	return nil
}

// isAdminCode reports whether value, a JSON string, is one admincode.Parse
// reads as a code: its format and checksum, with no lookup.
func isAdminCode(value jsontext.Value) bool {
	var typed string
	if json.Unmarshal(value, &typed) != nil {
		return false
	}
	_, ok := admincode.Parse(typed)
	return ok
}

// armFields refuses the arms of union t, whose members carry an `arm` tag,
// by the members set, those present and not "": two arms set is union at
// the first set member in t's order, and one arm set requires each of its
// members.
func armFields(t reflect.Type, set map[string]bool) []errcode.Field {
	var arms []string
	first := ""
	for f := range t.Fields() {
		if arm := f.Tag.Get("arm"); arm != "" && set[memberName(&f)] && !slices.Contains(arms, arm) {
			arms = append(arms, arm)
			first = cmp.Or(first, memberName(&f))
		}
	}
	switch len(arms) {
	case 0:
		return nil
	case 1:
		var fs []errcode.Field
		for f := range t.Fields() {
			if f.Tag.Get("arm") == arms[0] && !set[memberName(&f)] {
				fs = append(fs, errcode.Field{Path: memberName(&f), Code: errcode.FieldRequired})
			}
		}
		return fs
	default:
		return []errcode.Field{{Path: first, Code: errcode.FieldUnion}}
	}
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
// proof, and otherwise the proof its one set arm carries.
func decodeProof(w http.ResponseWriter, r *http.Request) (account.SecondFactorProof, error) {
	if r.ContentLength == 0 {
		return account.SecondFactorProof{}, nil
	}
	req, err := decodeJSONUpTo[SecondFactorProof](w, r, access.MaxPasskeyResponseBytes)
	if err != nil {
		return account.SecondFactorProof{}, err
	}
	return proofOf(req), nil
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
	proof := proofOf(SecondFactorProof{Code: req.Code, Ceremony: req.Ceremony, Assertion: req.Assertion})
	return account.Removal{Proof: proof, EndOtherSessions: req.EndOtherSessions}, nil
}

// proofOf is the proof req's one set arm carries, typedStage having
// refused both arms, half of the passkey one and an assertion that is not
// the object a credential's JSON is (WebAuthn Level 3 §5.1.9), before
// account takes the ceremony.
func proofOf(req SecondFactorProof) account.SecondFactorProof {
	switch {
	case req.Code != "":
		return account.ProofCode(access.NewSecret(req.Code))
	case req.Ceremony != "":
		return account.ProofPasskey(req.Ceremony, req.Assertion)
	}
	return account.SecondFactorProof{}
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
