package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// TestFinishWireRefusalKeepsCeremony_RFC8259: a passkey finish body that is
// not one JSON value two readers see alike (RFC 8259 §2, §4 and §8.1) is
// refused bad_body by the wire stage every JSON route runs, and one whose
// root is not an object, where WebAuthn Level 3 §5.1.8 and §5.1.9 put a
// credential's JSON, invalid_body; both before account takes the ceremony,
// so the same ceremony still finishes afterwards.
func TestFinishWireRefusalKeepsCeremony_RFC8259(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, body string
		code       errcode.Code
		reason     string
	}{
		{"malformed", `{"id":`, access.CodeBadBody, ReasonMalformedJSON},
		{"repeated_member", `{"id":"a","id":"b"}`, access.CodeBadBody, ReasonMalformedJSON},
		{"trailing_data", `{} {}`, access.CodeBadBody, ReasonTrailingData},
		{"array_root", ` []`, access.CodeInvalidBody, ReasonBody},
		{"string_root", `"a"`, access.CodeInvalidBody, ReasonBody},
		{"null_root", `null`, access.CodeInvalidBody, ReasonBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{passkeys: true})
			e.createUser(t, "alice@home", userRights)
			dev := e.enrol(t, "alice@home")
			id, options := e.begin(t, "authLoginPasskeyBegin", "", "")
			rt := e.route(t, "authLoginPasskeyFinish")
			w := do(rt, finish(rt, id, []byte(tc.body)))
			errs := e.errs.all()
			if w.Code != http.StatusBadRequest || len(errs) == 0 || errs[len(errs)-1].Code != tc.code || errs[len(errs)-1].Reason != tc.reason {
				t.Fatalf("finish with %s = %d, errors %+v; want 400 %s %s", tc.body, w.Code, errs, tc.code, tc.reason)
			}
			if w := do(rt, finish(rt, id, dev.Assert(options))); w.Code != http.StatusOK {
				t.Errorf("the same ceremony finished after the wire refusal = %d, errors %+v; want 200", w.Code, e.errs.all())
			}
		})
	}
}

// TestProofAssertionNotObjectKeepsCeremony_WebAuthnL3: a proof's assertion
// is a credential's JSON, an object (WebAuthn Level 3 §5.1.9). One of
// another kind is refused at the field before account takes the ceremony,
// so the same ceremony still proves the change on a proof route and on a
// removal route.
func TestProofAssertionNotObjectKeepsCeremony_WebAuthnL3(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"authRecoveryCodeRegenerate", "authTOTPRemove"} {
		for name, assertion := range map[string]string{"array": `[1]`, "string": `"a"`, "number": `7`} {
			t.Run(route+"/"+name, func(t *testing.T) {
				t.Parallel()
				e := newEnv(t, with(passkeys, totpOn))
				dev := e.enrolFrom(t, e.recentSession(t, "alice@home"))
				cookie := e.storedSession(t, "alice@home", 0, 0) // the registration rotated the first
				e.giveTOTP(t, "alice@home", e.sealer)
				e.giveRecoveryCode(t, "alice@home")
				pc, err := e.svc.StepUpPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, e.principal(t, cookie))
				if err != nil {
					t.Fatalf("StepUpPasskeyBegin: %v", err)
				}
				rt := e.route(t, route)
				bad := proofBody(t, SecondFactorProof{Ceremony: pc.ID, Assertion: json.RawMessage(assertion)})
				got := e.requireRefused(t, do(rt, e.post(t, route, bad, cookie)), access.CodeInvalidBody)
				if !slices.ContainsFunc(got.Fields, func(f errcode.Field) bool { return f.Path == "assertion" && f.Code == errcode.FieldMalformed }) {
					t.Fatalf("fields %+v, want assertion:malformed", got.Fields)
				}
				good := proofBody(t, SecondFactorProof{Ceremony: pc.ID, Assertion: json.RawMessage(dev.Assert(pc.Options))})
				if w := do(rt, e.post(t, route, good, cookie)); w.Code != rt.Status {
					t.Errorf("the same ceremony after the refusal = %d, errors %+v; want %d", w.Code, e.errs.all(), rt.Status)
				}
			})
		}
	}
}
