package bearer

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestMixed_RFC6750: more than one credential is two Authorization lines
// of any scheme, or the session cookie, by its name whatever its value,
// beside a Bearer line (RFC 6750 sec. 2, RFC 9110 sec. 11.6.2). A cookie
// value net/http would not parse still counts, since only names are read:
// unparsable marks a case whose cookie net/http drops.
func TestMixed_RFC6750(t *testing.T) {
	for _, tc := range []struct {
		name       string
		auth       []string
		cookie     []string
		unparsable bool
		want       bool
	}{
		{name: "cookie_alone", cookie: []string{"auth_session=s"}},
		{name: "bearer_alone", auth: []string{"Bearer ak_x"}},
		{name: "bearer_and_cookie", auth: []string{"Bearer ak_x"}, cookie: []string{"other=1; auth_session=s"}, want: true},
		{name: "bearer_lower_case_and_cookie", auth: []string{"bearer ak_x"}, cookie: []string{"auth_session=s"}, want: true},
		{name: "bearer_and_unparsable_cookie_value", auth: []string{"Bearer ak_x"}, cookie: []string{`auth_session=a\b`}, unparsable: true, want: true},
		{name: "bearer_and_unparsable_quoted_value", auth: []string{"Bearer ak_x"}, cookie: []string{"auth_session=\"a\x7fb\""}, unparsable: true, want: true},
		{name: "bearer_and_empty_cookie_value", auth: []string{"Bearer ak_x"}, cookie: []string{"auth_session="}, want: true},
		{name: "bearer_and_cookie_on_a_second_line", auth: []string{"Bearer ak_x"}, cookie: []string{"a=1", " auth_session=s"}, want: true},
		{name: "bearer_and_other_cookie", auth: []string{"Bearer ak_x"}, cookie: []string{"auth_session_x=s; xauth_session=s"}},
		{name: "bearer_and_name_without_value", auth: []string{"Bearer ak_x"}, cookie: []string{"auth_session"}, want: true},
		{name: "basic_and_cookie", auth: []string{"Basic eDp5"}, cookie: []string{"auth_session=s"}},
		{name: "two_lines", auth: []string{"Basic eDp5", "Basic eDp5"}, want: true},
		{name: "two_bearer_lines", auth: []string{"Bearer a", "Bearer b"}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
			for _, v := range tc.auth {
				r.Header.Add("Authorization", v)
			}
			for _, v := range tc.cookie {
				r.Header.Add("Cookie", v)
			}
			if tc.unparsable && len(r.CookiesNamed("auth_session")) != 0 {
				t.Fatal("net/http parses the fixture's cookie, so the case tests nothing")
			}
			if got := Mixed(r, "auth_session"); got != tc.want {
				t.Errorf("Mixed = %t, want %t", got, tc.want)
			}
		})
	}
}
