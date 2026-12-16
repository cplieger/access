package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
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
		code       access.Code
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
			e.createUser(t, "alice", access.RoleUser)
			dev := e.enrol(t, "alice")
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
