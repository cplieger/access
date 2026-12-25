package webauthn_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/cplieger/access"
)

// idlMember is one member of a WebAuthn L3 IDL dictionary: required or not,
// a sequence or one value, and the value's dictionary, a Base64URLString, or
// the JSON type of its DOMString, unsigned long or boolean.
type idlMember struct {
	members  idlDict
	scalar   string
	required bool
	seq      bool
	b64      bool
}

type idlDict map[string]idlMember

var (
	idlString  = idlMember{scalar: "string"}
	idlStrings = idlMember{seq: true, scalar: "string"}

	// PublicKeyCredentialDescriptorJSON (WebAuthn L3 §5.1.8).
	descriptorJSON = idlDict{
		"type":       {required: true, scalar: "string"},
		"id":         {required: true, b64: true},
		"transports": idlStrings,
	}
	// PublicKeyCredentialCreationOptionsJSON (WebAuthn L3 §5.1.8): rp is a
	// PublicKeyCredentialRpEntity (WebAuthn L3 §5.4.2), pubKeyCredParams
	// PublicKeyCredentialParameters (WebAuthn L3 §5.3), authenticatorSelection
	// AuthenticatorSelectionCriteria (WebAuthn L3 §5.4.4), and its one
	// extension input credProps (WebAuthn L3 §10.1.3), the one access requests.
	creationIDL = idlDict{
		"rp":        {required: true, members: idlDict{"name": {required: true, scalar: "string"}, "id": idlString}},
		"user":      {required: true, members: idlDict{"id": {required: true, b64: true}, "name": {required: true, scalar: "string"}, "displayName": {required: true, scalar: "string"}}},
		"challenge": {required: true, b64: true},
		"pubKeyCredParams": {required: true, seq: true, members: idlDict{
			"type": {required: true, scalar: "string"}, "alg": {required: true, scalar: "number"},
		}},
		"timeout":            {scalar: "number"},
		"excludeCredentials": {seq: true, members: descriptorJSON},
		"authenticatorSelection": {members: idlDict{
			"authenticatorAttachment": idlString, "residentKey": idlString,
			"requireResidentKey": {scalar: "boolean"}, "userVerification": idlString,
		}},
		"hints":              idlStrings,
		"attestation":        idlString,
		"attestationFormats": idlStrings,
		"extensions":         {members: idlDict{"credProps": {scalar: "boolean"}}},
	}
	// PublicKeyCredentialRequestOptionsJSON (WebAuthn L3 §5.1.9); access
	// requests no extension on an assertion.
	requestIDL = idlDict{
		"challenge":        {required: true, b64: true},
		"timeout":          {scalar: "number"},
		"rpId":             idlString,
		"allowCredentials": {seq: true, members: descriptorJSON},
		"userVerification": idlString,
		"hints":            idlStrings,
		"extensions":       {members: idlDict{}},
	}
)

// checkIDL reports every member of v that d does not declare, every required
// one v lacks, and every value not of its member's type.
func checkIDL(t *testing.T, at string, v any, d idlDict) {
	t.Helper()
	obj, ok := v.(map[string]any)
	if !ok {
		t.Errorf("%s = %v, want a dictionary", at, v)
		return
	}
	for _, name := range slices.Sorted(maps.Keys(d)) {
		if _, present := obj[name]; d[name].required && !present {
			t.Errorf("%s lacks its required member %s", at, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(obj)) {
		m, declared := d[name]
		switch {
		case !declared:
			t.Errorf("%s.%s is no member of its dictionary", at, name)
		case m.seq:
			list, ok := obj[name].([]any)
			if !ok {
				t.Errorf("%s.%s = %v, want a sequence", at, name, obj[name])
			}
			for i, e := range list {
				checkIDLValue(t, fmt.Sprintf("%s.%s[%d]", at, name, i), e, m)
			}
		default:
			checkIDLValue(t, at+"."+name, obj[name], m)
		}
	}
}

func checkIDLValue(t *testing.T, at string, v any, m idlMember) {
	t.Helper()
	switch {
	case m.members != nil:
		checkIDL(t, at, v, m.members)
	case m.b64:
		s, ok := v.(string)
		if _, err := base64.RawURLEncoding.Strict().DecodeString(s); !ok || err != nil || s == "" {
			t.Errorf("%s = %v, want a non-empty Base64URLString, unpadded (WebAuthn L3 §3, RFC 4648 §5)", at, v)
		}
	default:
		kinds := map[string]bool{"string": isType[string](v), "number": isType[float64](v), "boolean": isType[bool](v)}
		if !kinds[m.scalar] {
			t.Errorf("%s = %v, want a JSON %s", at, v, m.scalar)
		}
	}
}

func isType[T any](v any) bool {
	_, ok := v.(T)
	return ok
}

func decodeJSON(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return v
}

// TestOptions_WebAuthn5_1_dictionaries checks the options both begins answer
// against WebAuthn L3's dictionaries (§5.1.8, §5.1.9), which the browser's
// parseCreationOptionsFromJSON and parseRequestOptionsFromJSON read: each a
// member of its dictionary, of the member's type, with every required member
// present.
func TestOptions_WebAuthn5_1_dictionaries(t *testing.T) {
	t.Parallel()
	r := newMethodRig(t)
	held := []access.PasskeyCredential{{CredentialID: []byte("credential"), Transport: "internal,hybrid"}}
	creation, _, err := r.set.BeginRegistration(r.alice, held, r.origin, r.begun)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	request, _ := r.beginLogin(t)
	checkIDL(t, "PublicKeyCredentialCreationOptionsJSON", decodeJSON(t, creation), creationIDL)
	checkIDL(t, "PublicKeyCredentialRequestOptionsJSON", decodeJSON(t, request), requestIDL)
}
