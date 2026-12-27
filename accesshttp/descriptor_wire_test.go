package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/cplieger/access"
)

// TestDescriptorWireFacts: a Descriptor states every wire fact its handler
// relies on, so a client generated from it alone completes each call. A
// passkey finish, whose body is the credential JSON, requires
// CeremonyHeader (WebAuthn L3 §5.1.8, §5.1.9: the body is the browser's
// toJSON, so the ceremony travels beside it); a create and a redirect
// answer a Location (RFC 9110 §15.3.2, §15.4.3).
func TestDescriptorWireFacts(t *testing.T) {
	credentialJSON := []any{typeOf[AuthenticationResponseJSON](), typeOf[RegistrationResponseJSON]()}
	finishes := 0
	for _, d := range Descriptors(DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"}) {
		finish := slices.Contains(credentialJSON, any(d.Request))
		if finish {
			finishes++
		}
		if want := map[bool][]string{true: {CeremonyHeader}}[finish]; !slices.Equal(d.RequestHeaders, want) {
			t.Errorf("%s RequestHeaders %q, want %q", d.Name, d.RequestHeaders, want)
		}
		located := d.Status == http.StatusCreated || d.Status == http.StatusFound
		if want := map[bool][]string{true: {"Location"}}[located]; !slices.Equal(d.ResponseHeaders, want) {
			t.Errorf("%s ResponseHeaders %q, want %q", d.Name, d.ResponseHeaders, want)
		}
		if want := specNamed(t, d.Name).success; d.Status != want {
			t.Errorf("%s Status %d, want %d", d.Name, d.Status, want)
		}
	}
	if finishes != 7 {
		t.Errorf("%d passkey finishes, want the 7 routes that read a credential JSON", finishes)
	}
}

// TestPublishedContractCompletesAPasskeySignIn signs in with a passkey
// from the two routes' Descriptors alone: each request is the route's
// Method and Path with its RequestHeaders, and each answer its Status.
// Without the finish's RequestHeaders it answers auth_ceremony_invalid.
func TestPublishedContractCompletesAPasskeySignIn(t *testing.T) {
	for _, withHeaders := range []bool{true, false} {
		e := newEnv(t, envOptions{passkeys: true})
		e.createUser(t, "alice@home", access.RoleUser)
		dev := e.enrol(t, "alice@home")
		begin, fin := e.route(t, "authLoginPasskeyBegin"), e.route(t, "authLoginPasskeyFinish")
		w := do(begin, request(begin, ""))
		if w.Code != begin.Status {
			t.Fatalf("%s: status %d, want its Status %d", begin.Name, w.Code, begin.Status)
		}
		var opened CeremonyResponse
		if err := json.Unmarshal(w.Body.Bytes(), &opened); err != nil {
			t.Fatalf("%s: decode %q: %v", begin.Name, w.Body.String(), err)
		}
		r := request(fin, string(dev.Assert(opened.PublicKey)))
		if withHeaders {
			for _, h := range fin.RequestHeaders {
				r.Header.Set(h, opened.Ceremony) // CeremonyHeader, the one a finish requires
			}
		}
		w = do(fin, r)
		switch {
		case withHeaders && w.Code != fin.Status:
			t.Errorf("%s with its RequestHeaders: status %d, want its Status %d", fin.Name, w.Code, fin.Status)
		case !withHeaders:
			if errs := e.errs.all(); len(errs) != 1 || errs[0].Code != access.CodeCeremonyInvalid {
				t.Errorf("%s without its RequestHeaders %q: status %d, errors %+v, want one auth_ceremony_invalid", fin.Name, fin.RequestHeaders, w.Code, errs)
			}
		}
	}
}
