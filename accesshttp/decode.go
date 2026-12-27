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
)

// maxBodyBytes caps every JSON body (WebAuthn finish bodies have their own
// cap, access.MaxPasskeyResponseBytes).
const maxBodyBytes = 4 << 10

// secretFields are the request keys that hold a password or a token. The
// decoder never reports them missing: the handler wraps each in a Secret,
// and an empty one is account's or the handler's refusal to name.
var secretFields = map[string]bool{"password": true, "token": true, "current_password": true}

// decodeJSON decodes r's body strictly into a T. Its errors are a
// *http.MaxBytesError or a requestError whose reason names a field, never
// the decoder's text, which quotes a mistyped value. A repeated member name
// or invalid UTF-8 at any depth, unread members included, is malformed_json:
// RFC 8259 §8.1 requires UTF-8, and §4 and §8.2 leave a repeated name and an
// unpaired surrogate to each reader, so two readers of one body could see
// different values (RFC 7493 §2.3).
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
	// jsontext's default options refuse a repeated name and invalid UTF-8.
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	value, err := dec.ReadValue()
	if err != nil {
		return v, badRequest(ReasonMalformedJSON)
	}
	value = value.Clone() // ReadValue's bytes last only until the next read
	if value.Kind() != '{' {
		// Unmarshal leaves v as it was for null, which would pass for a
		// type whose members are all optional.
		return v, badRequest(ReasonBody)
	}
	if err := json.Unmarshal(value, &v); err != nil {
		return v, decodeRefusal(err)
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return v, badRequest(ReasonTrailingData)
	}
	var present map[string]jsontext.Value
	if err := json.Unmarshal(value, &present); err != nil {
		return v, badRequest(ReasonMalformedJSON)
	}
	return v, checkFields(reflect.TypeFor[T](), present)
}

// readBody reads r's JSON body whole, refusing another Content-Type and a
// body past limit with its *http.MaxBytesError.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, badRequest(ReasonContentType)
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			return nil, err
		}
		return nil, badRequest(ReasonBody)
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

// decodeRefusal names what the decoder refused without its error text: the
// body member holding a mistyped value, or body for a refusal of the body
// itself.
func decodeRefusal(err error) error {
	se, ok := errors.AsType[*json.SemanticError](err)
	if !ok {
		return badRequest(ReasonMalformedJSON)
	}
	top := se.JSONPointer
	for top.Parent() != "" {
		top = top.Parent()
	}
	if top == "" {
		return badRequest(ReasonBody)
	}
	return badRequest(top.LastToken())
}

// checkFields refuses a key that is not exactly a field's JSON name and a
// missing required field: one without omitempty that is not a secret field.
func checkFields(t reflect.Type, present map[string]jsontext.Value) error {
	names := make(map[string]string, t.NumField())
	for f := range t.Fields() {
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		names[name] = opts
	}
	for key := range present {
		if _, ok := names[key]; !ok {
			return badRequest(ReasonUnknownField)
		}
	}
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if _, ok := present[name]; !ok && !strings.Contains(names[name], "omitempty") && !secretFields[name] {
			return badRequest(name)
		}
	}
	return nil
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
		return account.SecondFactorProof{}, fieldRefused("code")
	case req.Code != "":
		return account.ProofCode(req.Code), nil
	case !passkey:
		return account.SecondFactorProof{}, nil
	case req.Ceremony == "":
		return account.SecondFactorProof{}, fieldRefused("ceremony")
	case len(req.Assertion) == 0:
		return account.SecondFactorProof{}, fieldRefused("assertion")
	}
	return account.ProofPasskey(req.Ceremony, req.Assertion), nil
}

// fieldRefused is a refusal naming the body field key, the open family of
// auth_bad_request reasons.
func fieldRefused(key string) error { return badRequest(key) }

// requireSecret wraps a decoded password or token field; an empty one is
// the missing field named by key.
func requireSecret(key, value string) (access.Secret, error) {
	if value == "" {
		return access.Secret{}, fieldRefused(key)
	}
	return access.NewSecret(value), nil
}

// sessionIDLen is a session ID's length: 128 random bits in lowercase hex.
const sessionIDLen = 32

// pathValues parses s's path values into c, or refuses the first that is
// malformed.
func pathValues(s *routeSpec, r *http.Request, c *call) error {
	var ok bool
	switch s.pathID {
	case pathInt:
		c.id, ok = positiveDecimal(r.PathValue(pathKey))
	case pathSession:
		c.sessionID, ok = sessionIDValue(r.PathValue(pathKey))
	case pathUserSession, pathUserPasskey:
		if c.id, ok = positiveDecimal(r.PathValue(pathKey)); !ok {
			return fieldRefused(pathKey)
		}
		if s.pathID == pathUserSession {
			c.sessionID, ok = sessionIDValue(r.PathValue(pathItemKey))
		} else {
			c.item, ok = positiveDecimal(r.PathValue(pathItemKey))
		}
		if !ok {
			return fieldRefused(pathItemKey)
		}
		return nil
	default:
		return nil
	}
	if !ok {
		return fieldRefused(pathKey)
	}
	return nil
}

// sessionIDValue is v when it is a session ID's form.
func sessionIDValue(v string) (string, bool) {
	if len(v) != sessionIDLen || strings.Trim(v, "0123456789abcdef") != "" {
		return "", false
	}
	return v, true
}
