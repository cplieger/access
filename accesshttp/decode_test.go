package accesshttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access"
)

func decodeBody[T any](t *testing.T, contentType, body string) (T, error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return decodeJSON[T](httptest.NewRecorder(), r)
}

func TestDecodeStrict(t *testing.T) {
	refused := []struct {
		name, contentType, body, want string
	}{
		{"no_content_type", "", `{"username":"a","password":"p"}`, "unsupported_media_type content_type"},
		{"other_content_type", "text/plain", `{"username":"a","password":"p"}`, "unsupported_media_type content_type"},
		{"empty_body", "application/json", ``, "bad_body malformed_json"},
		{"malformed", "application/json", `{"username":`, "bad_body malformed_json username:malformed"},
		{"unknown_field", "application/json", `{"username":"a","password":"p","admin":true}`, "invalid_body unknown_field admin:unknown"},
		{"case_variant_name", "application/json", `{"USERNAME":"a","password":"p"}`, "invalid_body unknown_field USERNAME:unknown username:required"},
		{"trailing_data", "application/json", `{"username":"a","password":"p"} {}`, "bad_body trailing_data"},
		{"missing_required", "application/json", `{"password":"p"}`, "invalid_body  username:required"},
		{"type_mismatch", "application/json", `{"username":7,"password":"p"}`, "invalid_body  username:malformed"},
		{"every_path", "application/json", `{"username":7}`, "invalid_body  username:malformed password:required"},
		{"not_an_object", "application/json", `[1]`, "invalid_body body"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeBody[LoginRequest](t, tc.contentType, tc.body)
			if got := refusalOf(err); got != tc.want {
				t.Errorf("decode %q = %q, want %q", tc.body, got, tc.want)
			}
		})
	}
	t.Run("nested_type_mismatch_names_every_item", func(t *testing.T) {
		_, err := decodeBody[NewKeyRequest](t, "application/json", `{"label":"k","scopes":["read",1,"write",true]}`)
		if got := refusalOf(err); got != "invalid_body  scopes[1]:malformed scopes[3]:malformed" {
			t.Errorf("decode = %q, want scopes[1] and scopes[3] malformed", got)
		}
	})
	t.Run("charset_parameter", func(t *testing.T) {
		got, err := decodeBody[LoginRequest](t, "application/json; charset=utf-8", `{"username":"a","password":"p"}`)
		if err != nil || got != (LoginRequest{Username: "a", Password: "p"}) {
			t.Errorf("decode = %+v, %v", got, err)
		}
	})
	t.Run("over_4_KiB", func(t *testing.T) {
		_, err := decodeBody[LoginRequest](t, "application/json", `{"username":"`+strings.Repeat("a", 4096)+`","password":"p"}`)
		if _, ok := errors.AsType[*http.MaxBytesError](err); !ok {
			t.Errorf("decode = %v, want *http.MaxBytesError", err)
		}
	})
	t.Run("secret_field_absent_is_required", func(t *testing.T) {
		_, err := decodeBody[PasswordRemoveRequest](t, "application/json", `{}`)
		if got := refusalOf(err); got != "invalid_body  current_password:required" {
			t.Errorf("decode {} = %q, want current_password required", got)
		}
	})
	t.Run("password_as_number", func(t *testing.T) {
		const literal = "123456789012345"
		var body strings.Builder
		e := newEnv(t, envOptions{writer: func(e *env) access.ErrorWriter {
			return func(w http.ResponseWriter, _ *http.Request, er access.Error) {
				e.errs.add(er)
				w.WriteHeader(er.Status)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": string(er.Code), "detail": er.Detail, "reason": er.Reason, "err": er.Err.Error()})
			}
		}})
		e.createUser(t, "alice@home", access.RoleUser)
		rt := e.route(t, "authLoginPassword")
		w := do(rt, request(rt, `{"username":"alice@home","password":`+literal+`}`))
		body.WriteString(w.Body.String())
		errs := e.errs.all()
		if w.Code != http.StatusBadRequest || len(errs) != 1 || errs[0].Code != access.CodeInvalidBody || len(errs[0].Fields) != 1 || errs[0].Fields[0].Path != "password" {
			t.Fatalf("status %d errors %+v, want 400 a refusal naming password", w.Code, errs)
		}
		for _, rec := range e.logs.Records("") {
			body.WriteString(rec.Message)
			rec.Attrs(func(a slog.Attr) bool { body.WriteString(a.String()); return true })
		}
		for _, ev := range e.audits.all() {
			fmt.Fprintf(&body, "%+v", ev)
		}
		if strings.Contains(body.String(), literal) {
			t.Errorf("the response, the logs or an audit event holds the mistyped password: %s", body.String())
		}
	})
}

func TestPathValuesSession(t *testing.T) {
	const valid = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"
	for _, tc := range []struct {
		name, id, want string // want is the stored session ID, "" for a not_found refusal
	}{
		{"lowercase_hex_at_the_length", valid, valid},
		{"non_hex_at_the_length", strings.Repeat("z", 32), ""},
		{"uppercase_hex_at_the_length", strings.Repeat("AB", 16), ""},
		{"hex_one_short", valid[1:], ""},
		{"hex_one_long", valid + "0", ""},
	} {
		for _, kind := range []pathID{pathSession, pathInvite} {
			t.Run(fmt.Sprint(tc.name, "/", kind.paramType()), func(t *testing.T) {
				r := httptest.NewRequest(http.MethodDelete, "/", nil)
				r.SetPathValue("id", tc.id)
				var c call
				err := pathValues(&routeSpec{pathID: kind}, r, &c)
				re, refused := errors.AsType[*requestError](err)
				if c.hexID != tc.want || refused != (tc.want == "") || (refused && (re.code != access.CodeNotFound || re.reason != "")) || (!refused && err != nil) {
					t.Errorf("pathValues(%q) = %v with ID %q, want ID %q (not_found when empty)", tc.id, err, c.hexID, tc.want)
				}
			})
		}
	}
}

// TestDecodeRefusesDuplicateMembers: RFC 8259 §4 leaves an object with a
// repeated name to each reader, and RFC 7493 §2.3 forbids one, so a body
// the decoder and another reader could each take differently is refused at
// any depth.
func TestDecodeRefusesDuplicateMembers(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"top_level", `{"username":"a","password":"p","password":"q"}`},
		{"top_level_same_value", `{"username":"a","username":"a","password":"p"}`},
		// RFC 8259 §8.3: names compare after their escapes are undone.
		{"top_level_escaped_name", `{"username":"a","p\u0061ssword":"p","password":"q"}`},
		{"top_level_unread_member", `{"username":"a","password":"p","admin":1,"admin":2}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeBody[LoginRequest](t, "application/json", tc.body); reasonOf(err) != ReasonMalformedJSON {
				t.Errorf("decode %s = %v, want a refusal %q", tc.body, err, ReasonMalformedJSON)
			}
		})
	}
	for _, tc := range []struct{ name, body string }{
		{"nested_object", `{"ceremony":"c","assertion":{"id":"a","response":{"signature":"x","signature":"y"}}}`},
		{"object_in_array", `{"ceremony":"c","assertion":[{"id":"a"},{"id":"a","id":"b"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeBody[SecondFactorProof](t, "application/json", tc.body); reasonOf(err) != ReasonMalformedJSON {
				t.Errorf("decode %s = %v, want a refusal %q", tc.body, err, ReasonMalformedJSON)
			}
		})
	}
	t.Run("mounted", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", access.RoleUser)
		for _, tc := range []struct {
			route, body string
			cookie      bool
		}{
			// The last password is the right one: a reader keeping the last
			// member would sign alice in.
			{"authLoginPassword", `{"username":"alice@home","password":"wrong-horse","password":"` + testPassword + `"}`, false},
			{"authTOTPRemove", `{"ceremony":"c","assertion":{"id":"a","id":"b"}}`, true},
		} {
			rt := e.route(t, tc.route)
			var cookies []*http.Cookie
			if tc.cookie {
				cookies = append(cookies, e.sessionCookie(t, "alice@home"))
			}
			before := len(e.errs.all())
			w := do(rt, request(rt, tc.body, cookies...))
			errs := e.errs.all()[before:]
			if w.Code != http.StatusBadRequest || len(errs) != 1 || errs[0].Code != access.CodeBadBody || errs[0].Reason != ReasonMalformedJSON {
				t.Errorf("%s: status %d errors %+v, want 400 a refusal %q", tc.route, w.Code, errs, ReasonMalformedJSON)
			}
			if len(w.Result().Cookies()) != 0 {
				t.Errorf("%s set cookies %v, want none", tc.route, w.Result().Cookies())
			}
		}
	})
}

// TestDecodeRefusesInvalidUTF8: RFC 8259 §8.1 requires UTF-8, and RFC 3629
// §3 makes an overlong form or an encoded surrogate invalid; RFC 8259 §8.2
// leaves an unpaired surrogate escape to each reader. Each is refused in a
// value, in a member name and nested.
func TestDecodeRefusesInvalidUTF8(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"invalid_byte", "{\"username\":\"a\xff\",\"password\":\"p\"}"},
		{"truncated_sequence", "{\"username\":\"a\xe2\x82\",\"password\":\"p\"}"},
		{"overlong_slash", "{\"username\":\"\xc0\xaf\",\"password\":\"p\"}"},
		{"overlong_nul", "{\"username\":\"a\",\"password\":\"\xe0\x80\x80\"}"},
		{"encoded_surrogate", "{\"username\":\"\xed\xa0\x80\",\"password\":\"p\"}"},
		{"past_u10ffff", "{\"username\":\"\xf4\x90\x80\x80\",\"password\":\"p\"}"},
		{"lone_high_surrogate_escape", `{"username":"\ud800","password":"p"}`},
		{"lone_low_surrogate_escape", `{"username":"\udc00x","password":"p"}`},
		{"reversed_surrogate_escapes", `{"username":"\udc00\ud800","password":"p"}`},
		{"invalid_member_name", "{\"username\":\"a\",\"password\":\"p\",\"\xff\":1}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeBody[LoginRequest](t, "application/json", tc.body); reasonOf(err) != ReasonMalformedJSON {
				t.Errorf("decode %q = %v, want a refusal %q", tc.body, err, ReasonMalformedJSON)
			}
		})
	}
	t.Run("nested", func(t *testing.T) {
		body := "{\"ceremony\":\"c\",\"assertion\":{\"id\":[\"\xff\"]}}"
		if _, err := decodeBody[SecondFactorProof](t, "application/json", body); reasonOf(err) != ReasonMalformedJSON {
			t.Errorf("decode %q = %v, want a refusal %q", body, err, ReasonMalformedJSON)
		}
	})
	t.Run("guard:_a_valid_pair_and_raw_four_byte_form", func(t *testing.T) {
		got, err := decodeBody[LoginRequest](t, "application/json", `{"username":"\ud83d\ude00","password":"`+"\xf0\x9f\x98\x80"+`"}`)
		if err != nil || got.Username != "\U0001F600" || got.Password != "\U0001F600" {
			t.Errorf("decode = %+v, %v, want both fields U+1F600", got, err)
		}
	})
}

// RFC 8259 §2: a JSON text is any value, so a body that parses can still be
// null, an array, a number, a string or a literal. A request body is an
// object, so each is refused as the body before any member is read, on a
// type with a required member and on one whose members are all optional.
func TestDecodeRequiresObject(t *testing.T) {
	for _, body := range []string{`null`, `[]`, `[{"code":"123456"}]`, `7`, `"code"`, `true`} {
		if _, err := decodeBody[LoginRequest](t, "application/json", body); reasonOf(err) != ReasonBody {
			t.Errorf("decode %s as a LoginRequest = %v, want a refusal %q", body, err, ReasonBody)
		}
		if _, err := decodeBody[SecondFactorProof](t, "application/json", body); reasonOf(err) != ReasonBody {
			t.Errorf("decode %s as a SecondFactorProof = %v, want a refusal %q", body, err, ReasonBody)
		}
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if _, err := decodeProof(httptest.NewRecorder(), r); reasonOf(err) != ReasonBody {
			t.Errorf("decodeProof(%s) = %v, want a refusal %q", body, err, ReasonBody)
		}
	}
}
