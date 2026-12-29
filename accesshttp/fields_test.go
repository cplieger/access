package accesshttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// TestBodyStages: a body that two readers could read differently answers
// bad_body, with a malformed field at the member where the fault is (none
// at the root): a repeated name (RFC 7493 §2.3, RFC 8259 §4), invalid UTF-8
// (RFC 8259 §8.1) or an unpaired surrogate escape (RFC 8259 §8.2). A value
// of the wrong shape for the request type answers invalid_body with every
// failing member: unknown, missing when required, mistyped, or null.
func TestBodyStages(t *testing.T) {
	type tc struct{ name, body, want string }
	login := []tc{
		{"repeated_member", `{"username":"a","username":"b","password":"p"}`, "bad_body malformed_json username:malformed"},
		{"invalid_utf8_in_a_member", "{\"username\":\"a\xff\",\"password\":\"p\"}", "bad_body malformed_json username:malformed"},
		{"unpaired_surrogate", `{"username":"\ud800","password":"p"}`, "bad_body malformed_json username:malformed"},
		{"truncated", `{`, "bad_body malformed_json"},
		{"two_values", `{} {}`, "bad_body trailing_data"},
		{"empty", ``, "bad_body malformed_json"},
		{"array", `[]`, "invalid_body body"},
		{"null_root", `null`, "invalid_body body"},
		{"null_member", `{"username":null,"password":"p"}`, "invalid_body  username:malformed"},
		{"every_failing_member", `{"username":7,"password":null,"admin":true}`, "invalid_body unknown_field username:malformed password:malformed admin:unknown"},
		{"empty_password_beside_another_refusal", `{"username":7,"password":""}`, "invalid_body  username:malformed password:required"},
		{"empty_password", `{"username":"a","password":""}`, "invalid_body  password:required"},
	}
	for _, c := range login {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeBody[LoginRequest](t, "application/json", c.body)
			if got := refusalOf(err); got != c.want {
				t.Errorf("decode %q = %q, want %q", c.body, got, c.want)
			}
		})
	}
	code := []tc{
		{"mistyped_and_missing", `{"ticket":5}`, "invalid_body  ticket:malformed code:required"},
		{"null_and_missing", `{"ticket":null}`, "invalid_body  ticket:malformed code:required"},
		{"all_missing", `{}`, "invalid_body  ticket:required code:required"},
	}
	for _, c := range code {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeBody[CodeRequest](t, "application/json", c.body)
			if got := refusalOf(err); got != c.want {
				t.Errorf("decode %q = %q, want %q", c.body, got, c.want)
			}
		})
	}
	t.Run("null_array_element", func(t *testing.T) {
		_, err := decodeBody[NewKeyRequest](t, "application/json", `{"label":"ci","rights":["read",null,7]}`)
		if got, want := refusalOf(err), "invalid_body  rights[1]:malformed rights[2]:malformed"; got != want {
			t.Errorf("decode = %q, want %q", got, want)
		}
	})
	t.Run("an_assertion_is_one_opaque_object", func(t *testing.T) {
		if _, err := decodeBody[SecondFactorProof](t, "application/json", `{"ceremony":"c","assertion":{"x":[null]}}`); err != nil {
			t.Errorf("decode = %v, want the assertion's content left to account", err)
		}
	})
	proof := []tc{
		{"assertion_not_object_beside_a_mistyped_member", `{"ceremony":"c","assertion":[1],"end_other_sessions":"x"}`, "invalid_body  assertion:malformed end_other_sessions:malformed"},
		{"half_passkey_arm_beside_a_mistyped_member", `{"assertion":{},"end_other_sessions":"x"}`, "invalid_body  end_other_sessions:malformed ceremony:required"},
		{"empty_ceremony", `{"ceremony":"","assertion":{}}`, "invalid_body  ceremony:required"},
		{"two_arms_beside_a_mistyped_member", `{"code":"1","ceremony":"c","assertion":{},"end_other_sessions":"x"}`, "invalid_body  end_other_sessions:malformed code:union"},
		{"no_arm", `{"end_other_sessions":true}`, ""},
	}
	for _, c := range proof {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeBody[FactorRemovalRequest](t, "application/json", c.body)
			if got := refusalOf(err); got != c.want {
				t.Errorf("decode %q = %q, want %q", c.body, got, c.want)
			}
		})
	}
	big := `{"pad":"` + strings.Repeat("a", maxSetupChoiceBytes) + `"}`
	setup := []struct {
		name, body, want string
		off              []string
	}{
		{"choice_not_object_beside_a_mistyped_member", `{"username":7,"password":"p","setup_choice":"a"}`, "invalid_body  username:malformed setup_choice:malformed", nil},
		{"choice_over_1k_beside_an_empty_password", `{"username":"a","password":"","setup_choice":` + big + `}`, "invalid_body  password:required setup_choice:range{-,1024,bytes}", nil},
		{"choice_with_no_hook_beside_a_mistyped_member", `{"username":7,"password":"p","setup_choice":{}}`, "invalid_body unknown_field username:malformed setup_choice:unknown", []string{"setup_choice"}},
	}
	for _, c := range setup {
		t.Run(c.name, func(t *testing.T) {
			if got := refusalOf(typedStage(reflect.TypeFor[SetupPasswordRequest](), []byte(c.body), c.off...)); got != c.want {
				t.Errorf("typedStage %q = %q, want %q", c.body, got, c.want)
			}
		})
	}
	attempt := []tc{
		{"empty_attempt_beside_an_empty_password", `{"attempt":"","username":"a","temporary_password":""}`, "invalid_body  attempt:required temporary_password:required"},
	}
	for _, c := range attempt {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeBody[PendingLinkByAdminRequest](t, "application/json", c.body)
			if got := refusalOf(err); got != c.want {
				t.Errorf("decode %q = %q, want %q", c.body, got, c.want)
			}
		})
	}
	t.Run("nested_repeat_names_its_path", func(t *testing.T) {
		body := `{"ceremony":"c","assertion":{"response":{"clientDataJSON":"a","clientDataJSON":"b"}}}`
		_, err := decodeBody[SecondFactorProof](t, "application/json", body)
		if got, want := refusalOf(err), "bad_body malformed_json assertion.response.clientDataJSON:malformed"; got != want {
			t.Errorf("decode = %q, want %q", got, want)
		}
	})
	t.Run("an_optional_member_absent_is_no_refusal", func(t *testing.T) {
		if _, err := decodeBody[PasswordChangeRequest](t, "application/json", `{"password":"p"}`); err != nil {
			t.Errorf("decode = %v, want none", err)
		}
	})
}

// TestFieldCase: errcode's Field.Path keeps a member's case, so a client's
// userName is a path; a name outside the grammar (a leading digit, a "-")
// is left out of fields while the refusal and its reason still answer.
func TestFieldCase(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"username":"a","password":"p","userName":1}`, "invalid_body unknown_field userName:unknown"},
		{`{"username":"a","password":"p","1abc":1}`, "invalid_body unknown_field"},
		{`{"username":"a","password":"p","a-b":1}`, "invalid_body unknown_field"},
		{`{"username":"a","password":"p","a-b":1,"x":1}`, "invalid_body unknown_field x:unknown"},
	} {
		_, err := decodeBody[LoginRequest](t, "application/json", c.body)
		if got := refusalOf(err); got != c.want {
			t.Errorf("decode %s = %q, want %q", c.body, got, c.want)
		}
	}
	if f := (errcode.Field{Path: "assertion.response.clientDataJSON", Code: errcode.FieldMalformed}); !f.Valid() {
		t.Errorf("%+v is not a valid field; WebAuthn's member names must be paths", f)
	}
}

// TestWireRulesClassified: every request member's wire tag names a rule
// its type can carry, and every required string member either carries
// wire:"nonempty" or is one account refuses empty by its own answer, so a
// new member cannot leave "" to a check that runs once every other member
// has passed.
func TestWireRulesClassified(t *testing.T) {
	judged := []string{"username", "code", "display_name", "name", "label", "rights", "mode"}
	for i := range specs {
		s := &specs[i]
		if s.request == nil {
			continue
		}
		for f := range s.request.Fields() {
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			at := s.request.Name() + "." + f.Name
			rule := f.Tag.Get("wire")
			switch rule {
			case "":
			case ruleNonempty:
				if f.Type.Kind() != reflect.String {
					t.Errorf("%s: wire:%q on a %s", at, rule, f.Type)
				}
			case ruleObject, ruleChoice:
				if f.Type != reflect.TypeFor[json.RawMessage]() {
					t.Errorf("%s: wire:%q on a %s", at, rule, f.Type)
				}
			default:
				t.Errorf("%s: wire:%q names no rule", at, rule)
			}
			required := !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero")
			if required && f.Type.Kind() == reflect.String && rule == "" && !slices.Contains(judged, name) {
				t.Errorf("%s is a required string with no wire rule that account does not judge empty", at)
			}
		}
	}
}

// TestFieldCap: an error body carries at most 100 fields, in body order.
func TestFieldCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"username":"a","password":"p"`)
	for i := range 150 {
		fmt.Fprintf(&b, `,"m%d":0`, i)
	}
	b.WriteString("}")
	_, err := decodeBody[LoginRequest](t, "application/json", b.String())
	re, ok := errors.AsType[*requestError](err)
	if !ok || len(re.fields) != access.MaxFields || re.fields[0].Path != "m0" || re.fields[99].Path != "m99" {
		t.Fatalf("decode = %v, want the first %d unknown members", err, access.MaxFields)
	}
}

// TestEveryFieldValid: every field a decoder or a handler can answer
// passes errcode's Field.Valid, and no refusal carries an empty fields
// list: each member of every request type missing, mistyped and null, and
// each domain refusal that names a member, on every route.
func TestEveryFieldValid(t *testing.T) {
	check := func(t *testing.T, where string, fs errcode.FieldErrors) {
		t.Helper()
		if fs != nil && len(fs) == 0 {
			t.Errorf("%s: an empty, non-nil fields list", where)
		}
		if len(fs) > access.MaxFields {
			t.Errorf("%s: %d fields, over %d", where, len(fs), access.MaxFields)
		}
		for _, f := range fs {
			if !f.Valid() {
				t.Errorf("%s: field %+v fails Field.Valid", where, f)
			}
		}
	}
	mistyped := map[reflect.Kind]string{reflect.String: "7", reflect.Bool: `"x"`, reflect.Int: `"x"`, reflect.Int64: `"x"`, reflect.Slice: `{}`, reflect.Pointer: `{}`}
	for i := range specs {
		s := &specs[i]
		if s.request == nil {
			continue
		}
		for f := range s.request.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			bad, ok := mistyped[f.Type.Kind()]
			if !ok {
				bad = "[]"
			}
			for variant, body := range map[string]string{"missing": `{}`, "mistyped": `{"` + name + `":` + bad + `}`, "null": `{"` + name + `":null}`} {
				err := typedStage(s.request, []byte(body))
				re, isRE := errors.AsType[*requestError](err)
				// A raw member with no wire rule takes any JSON value, so only
				// null mistypes it.
				raw := f.Type == reflect.TypeFor[json.RawMessage]() && f.Tag.Get("wire") == "" && variant == "mistyped"
				if variant != "missing" && !raw && !isRE {
					t.Errorf("%s.%s %s: %v, want a refusal", s.name, name, variant, err)
					continue
				}
				if isRE {
					check(t, s.name+"."+name+" "+variant, re.fields)
				}
			}
		}
	}
	domain := []error{
		&account.TextError{Field: account.TextFieldLabel, Reason: account.ReasonTooLong, MaxRunes: 128},
		&account.TextError{Field: account.TextFieldLabel, Reason: account.ReasonEmpty},
		&account.TextError{Field: account.TextFieldDisplayName, Reason: account.ReasonDisallowedCharacter},
		&account.MalformedError{Field: "code"}, &account.MalformedError{Field: "current_code"},
		&account.LogFilterError{Reason: account.ReasonLogLimit}, &account.LogFilterError{Reason: account.ReasonLogKind},
		account.ErrTTLTooLong, account.ErrTTLNegative, account.ErrKeyExpiryInvalid, access.ErrOIDCRedirectTooLong,
		account.ErrCurrentPasswordRequired, account.ErrUnknownSSOMode,
	}
	for i := range specs {
		for _, err := range domain {
			check(t, fmt.Sprintf("%s %v", specs[i].name, err), fieldsOf(err, &specs[i]))
		}
	}
}

// TestDomainFields: a domain refusal names the request member it concerns,
// with errcode's code for the rule it broke and its bounds.
func TestDomainFields(t *testing.T) {
	spec := func(name string) *routeSpec {
		for i := range specs {
			if specs[i].name == name {
				return &specs[i]
			}
		}
		t.Fatalf("no route %s", name)
		return nil
	}
	for _, c := range []struct {
		route string
		err   error
		want  string
	}{
		{"authKeyCreate", &account.TextError{Field: account.TextFieldLabel, Reason: account.ReasonTooLong, MaxRunes: 128}, "label:range{-,128,characters}"},
		{"authPasskeyRename", &account.TextError{Field: account.TextFieldLabel, Reason: account.ReasonEmpty}, "name:required"},
		{"authProfile", &account.TextError{Field: account.TextFieldDisplayName, Reason: account.ReasonDisallowedCharacter}, "display_name:pattern"},
		{"authLoginCode", &account.MalformedError{Field: "code"}, "code:pattern"},
		{"authTOTPFinish", &account.MalformedError{Field: "current_code"}, "current_code:pattern"},
		{"authAdminSecurityLog", &account.LogFilterError{Reason: account.ReasonLogLimit}, "limit:range{0,500,value}"},
		{"authAdminSecurityLog", &account.LogFilterError{Reason: account.ReasonLogRange}, ""},
		{"authAdminInvite", account.ErrTTLTooLong, "hours:range{0,1176,value}"},
		{"authKeyCreate", account.ErrKeyExpiryInvalid, "expires_in_days:range{0,-,value}"},
		{"authOIDCStartSignIn", access.ErrOIDCRedirectTooLong, "redirect:range{-,512,bytes}"},
		{"authPasswordSet", account.ErrCurrentPasswordRequired, "current_password:required"},
		{"authAdminSSOApply", account.ErrUnknownSSOMode, "mode:enum"},
		{"authLogout", account.ErrUnknownSSOMode, ""},
	} {
		got := strings.TrimPrefix(refusalOf(&requestError{fields: fieldsOf(c.err, spec(c.route))}), " ")
		if strings.TrimSpace(got) != c.want {
			t.Errorf("%s %v: fields %q, want %q", c.route, c.err, strings.TrimSpace(got), c.want)
		}
	}
}

// TestNoncharactersDecode: Unicode Corrigendum #9 lets noncharacters
// through interchange and Go's encoders emit them, so a body holding U+FFFF
// or U+FDD0 decodes; a username or display name still refuses them through
// PRECIS, where they are DISALLOWED (RFC 8264 §9.13), with that field's own
// refusal.
func TestNoncharactersDecode(t *testing.T) {
	for _, body := range []string{
		`{"username":"alice@home","password":"p\ufdd0\uffff"}`,
		"{\"username\":\"alice@home\",\"password\":\"p\uFDD0\uFFFF\U0010FFFE\"}",
	} {
		if _, err := decodeBody[LoginRequest](t, "application/json", body); err != nil {
			t.Errorf("decode %q = %v, want none", body, err)
		}
	}
	e := newEnv(t, envOptions{})
	cookie := e.rootSession(t)
	got, _, _ := e.refusalOf(t, e.route(t, "authAdminUserCreate"), e.post(t, "authAdminUserCreate", `{"username":"carol\ufdd0","rights":["read"]}`, cookie))
	if got.Code != access.CodeUsernameInvalid {
		t.Errorf("username with U+FDD0 = %s %q %q, want %s", got.Code, got.Reason, fieldsText(got), access.CodeUsernameInvalid)
	}
	got, _, _ = e.refusalOf(t, e.route(t, "authProfile"), e.post(t, "authProfile", `{"display_name":"Carol\uffff"}`, cookie))
	if got.Code != access.CodeInvalidBody || got.Reason != "display_name_disallowed_character" || fieldsText(got) != "display_name:pattern" {
		t.Errorf("display name with U+FFFF = %s %q %q, want invalid_body display_name_disallowed_character display_name:pattern", got.Code, got.Reason, fieldsText(got))
	}
}
