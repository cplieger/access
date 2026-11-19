package webauthn_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/webauthn"
)

const regenerateGolden = "UPDATE_GOLDEN=1 go test ./webauthn/ -run '^TestWireGolden$'"

// The TypeScript wire test reads the options directory and the signals
// route's fixture, which this test writes beside accesshttp's wire files;
// the module cache holds no web/, so a run there has nothing to compare
// against.
const (
	optionsDir = "../web/testdata/webauthn"
	signalsFix = "../web/testdata/wire/Signals.json"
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
	idlBase64  = idlMember{b64: true}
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
	// The payload access sends for the two signal methods, every member
	// required: AllAcceptedCredentialsOptions (WebAuthn L3 §5.1.10.3) and
	// CurrentUserDetailsOptions (WebAuthn L3 §5.1.10.4).
	signalsIDL = idlDict{
		"allAcceptedCredentials": {required: true, members: idlDict{
			"rpId": {required: true, scalar: "string"}, "userId": {required: true, b64: true},
			"allAcceptedCredentialIds": {required: true, seq: true, b64: true},
		}},
		"currentUserDetails": {required: true, members: idlDict{
			"rpId": {required: true, scalar: "string"}, "userId": {required: true, b64: true},
			"name": {required: true, scalar: "string"}, "displayName": {required: true, scalar: "string"},
		}},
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

// TestWireGolden pins the engine's wire against WebAuthn L3: its Signal API
// payload for the fixture user against web/testdata/wire/Signals.json, and
// its creation and request options dictionaries against the fixtures
// web/src/wire.node.test.ts decodes, each a member of its IDL dictionary
// with every required member present. The challenge comes from a seeded
// crypto/rand, so the bytes are the engine's own.
func TestWireGolden(t *testing.T) {
	if _, err := os.Stat("../web/go.mod"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("no web/ beside the module: a module-cache run")
	}
	cryptotest.SetGlobalRandom(t, 8)
	rp, err := webauthn.New(webauthn.RPConfig{ID: "app.example.com", DisplayName: "Example"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	set, ok := wiring.ResolvePasskeys(webauthn.Method(func() *webauthn.RelyingParty { return rp }))
	if !ok {
		t.Fatal("ResolvePasskeys(Method(rp)) = false, want the set")
	}
	origin, err := access.ParseOrigin("https://app.example.com")
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	user := &access.User{ID: 7, Username: "alice", DisplayName: "Alice", WebAuthnHandle: []byte("handle")}
	creds := []access.PasskeyCredential{{CredentialID: []byte("credential"), Transport: "internal,hybrid"}}
	creation, _, err := set.BeginRegistration(user, creds, origin, now)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	request, _, err := set.BeginReauthentication(user, creds, origin, now)
	if err != nil {
		t.Fatalf("BeginReauthentication: %v", err)
	}
	want := map[string][]byte{
		"PublicKeyCredentialCreationOptionsJSON.json": append(slices.Clone(creation), '\n'),
		"PublicKeyCredentialRequestOptionsJSON.json":  append(slices.Clone(request), '\n'),
	}
	signals := set.Signals(user, creds)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		writeOptionsDir(t, want)
		if err := os.WriteFile(signalsFix, append(slices.Clone(signals), '\n'), 0o600); err != nil {
			t.Fatalf("write %s: %v", signalsFix, err)
		}
	}
	t.Run("options_files", func(t *testing.T) {
		entries, err := os.ReadDir(optionsDir)
		if err != nil {
			t.Fatalf("read %s: %v; run %s", optionsDir, err, regenerateGolden)
		}
		for _, e := range entries {
			if _, ok := want[e.Name()]; !ok {
				t.Errorf("%s/%s is no fixture this test writes; run %s", optionsDir, e.Name(), regenerateGolden)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(want)) {
			got, err := os.ReadFile(filepath.Join(optionsDir, name))
			if err != nil {
				t.Errorf("%s: %v; run %s", name, err, regenerateGolden)
				continue
			}
			if !bytes.Equal(got, want[name]) {
				t.Errorf("%s differs from what the engine writes; run %s and check web/src/wire.node.test.ts", name, regenerateGolden)
			}
		}
	})
	t.Run("options_follow_the_dictionaries", func(t *testing.T) {
		checkIDL(t, "PublicKeyCredentialCreationOptionsJSON", decodeJSON(t, creation), creationIDL)
		checkIDL(t, "PublicKeyCredentialRequestOptionsJSON", decodeJSON(t, request), requestIDL)
	})
	t.Run("signals", func(t *testing.T) {
		fixture, err := os.ReadFile(signalsFix)
		if err != nil {
			t.Fatalf("read %s: %v; run %s", signalsFix, err, regenerateGolden)
		}
		if !bytes.Equal(append(slices.Clone(signals), '\n'), fixture) {
			t.Errorf("Signals = %s, want %s; run %s and check web/src/wire.node.test.ts", signals, fixture, regenerateGolden)
		}
		checkIDL(t, "Signals", decodeJSON(t, signals), signalsIDL)
		empty := set.Signals(user, nil)
		checkIDL(t, "Signals", decodeJSON(t, empty), signalsIDL)
		if !bytes.Contains(empty, []byte(`"allAcceptedCredentialIds":[]`)) {
			t.Errorf("Signals(no passkey) = %s, want allAcceptedCredentialIds [] (WebAuthn L3 §5.1.10.3)", empty)
		}
	})
}

// writeOptionsDir makes optionsDir hold exactly files.
func writeOptionsDir(t *testing.T, files map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(optionsDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	entries, err := os.ReadDir(optionsDir)
	if err != nil {
		t.Fatalf("read %s: %v", optionsDir, err)
	}
	for _, e := range entries {
		if _, ok := files[e.Name()]; !ok {
			if err := os.Remove(filepath.Join(optionsDir, e.Name())); err != nil {
				t.Fatalf("remove stale %s: %v", e.Name(), err)
			}
		}
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(optionsDir, name), b, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}
