package accesshttp

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func decodeOn(t *testing.T, name, rawQuery string) (any, error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/x?"+rawQuery, nil)
	v, err := decodeQuery(specNamed(t, name), r)
	if err != nil || !v.IsValid() {
		return nil, err
	}
	return v.Interface(), nil
}

// refusalOf renders a requestError as "code reason path:field ...", the
// facts a client reads from its answer.
func refusalOf(err error) string {
	re, ok := errors.AsType[*requestError](err)
	if !ok {
		return ""
	}
	out := string(re.code) + " " + re.reason
	for _, f := range re.fields {
		out += " " + f.Path + ":" + string(f.Code)
		if f.Range != nil {
			out += fmt.Sprintf("{%v,%v,%s}", ptrVal(f.Range.Min), ptrVal(f.Range.Max), f.Range.Of)
		}
	}
	return out
}

// reasonOf is a requestError's reason, "" for another error.
func reasonOf(err error) string {
	if re, ok := errors.AsType[*requestError](err); ok {
		return re.reason
	}
	return ""
}

func ptrVal(p *int64) any {
	if p == nil {
		return "-"
	}
	return *p
}

func TestQueryDecode(t *testing.T) {
	ok := []struct {
		name, route, query string
		want               any
	}{
		{"key", "authAdminSecurityLog", "user=42", AdminSecurityLogQuery{User: 42}},
		{"key_absent", "authAdminSecurityLog", "", AdminSecurityLogQuery{}},
		{"callback_once_each", "authOIDCCallback", "state=s&code=c&iss=https%3A%2F%2Fidp&session_state=a&session_state=b&x=%ZZ", OIDCCallbackQuery{State: "s", Code: "c"}},
		{"callback_repeat_voids", "authOIDCCallback", "state=s1&state=s2&code=c", OIDCCallbackQuery{}},
		{"callback_repeated_iss_keeps_state", "authOIDCCallback", "state=s&code=c&iss=a&iss=a", OIDCCallbackQuery{State: "s"}},
		{"callback_malformed_code_keeps_state", "authOIDCCallback", "state=s&code=%ZZ", OIDCCallbackQuery{State: "s"}},
		{"callback_malformed_voids", "authOIDCCallback", "state=%ZZ&code=c", OIDCCallbackQuery{}},
		{"callback_semicolon_keeps_state", "authOIDCCallback", "state=s&code=c;x", OIDCCallbackQuery{State: "s"}},
		{"escaped_key", "authAdminSecurityLog", "%75ser=7", AdminSecurityLogQuery{User: 7}},
		{"empty_pairs_skipped", "authAdminSecurityLog", "&&user=7", AdminSecurityLogQuery{User: 7}},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeOn(t, tc.route, tc.query)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("decode %q = %+v, %v; want %+v", tc.query, got, err, tc.want)
			}
		})
	}
	const malformed, duplicate = "bad_query  user:malformed", "bad_query  user:duplicate"
	refused := []struct {
		name, route, query, want string
	}{
		{"key_zero", "authAdminSecurityLog", "user=0", malformed},
		{"key_negative", "authAdminSecurityLog", "user=-1", malformed},
		{"key_text", "authAdminSecurityLog", "user=x", malformed},
		{"key_leading_zero", "authAdminSecurityLog", "user=01", malformed},
		{"key_plus", "authAdminSecurityLog", "user=%2B1", malformed},
		{"key_overflow", "authAdminSecurityLog", "user=9223372036854775808", malformed},
		{"key_repeated", "authAdminSecurityLog", "user=1&user=2", duplicate},
		{"key_malformed_escape", "authAdminSecurityLog", "user=%ZZ", malformed},
		{"key_semicolon_pair", "authAdminSecurityLog", "user=1;user=2", malformed},
		{"key_after_semicolon", "authAdminSecurityLog", "x=1;user=2", malformed},
		{"key_escaped_and_plain", "authAdminSecurityLog", "%75ser=1&user=2", duplicate},
		{"key_escaped_malformed", "authAdminSecurityLog", "%75ser=%ZZ", malformed},
		{"unknown_key", "authAdminSecurityLog", "other=1", "bad_query  other:unknown"},
		{"unknown_beside_key", "authAdminSecurityLog", "user=7&other=1", "bad_query  other:unknown"},
		{"unknown_repeated_once", "authAdminSecurityLog", "other=1&other=2", "bad_query  other:unknown"},
		{"unknown_malformed", "authAdminSecurityLog", "other=%ZZ&user=7", "bad_query  other:malformed"},
		{"unknown_outside_grammar", "authAdminSecurityLog", "1x=1", "bad_query "},
		{"unknown_and_refused", "authAdminSecurityLog", "user=0&other=1", "bad_query  other:unknown user:malformed"},
		{"log_unknown", "authAdminSecurityLog", "kinds=signed_in", "bad_query  kinds:unknown"},
		{"readiness_unknown", "authAdminSSOReadiness", "mode=for_linked&x=1", "bad_query  x:unknown"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeOn(t, tc.route, tc.query)
			if got := refusalOf(err); got != tc.want {
				t.Errorf("decode %q = %q, want %q", tc.query, got, tc.want)
			}
		})
	}
}

func TestTokenOnlyInQueryRefused(t *testing.T) {
	for _, name := range []string{"authSetupPassword", "authInviteAcceptPassword", "authInviteAcceptPasskeyBegin", "authInviteAcceptOIDC", "authLoginLink"} {
		for _, query := range []string{"token=abc", "token=%ZZ", "%74oken=abc", "x=1;token=abc", "token"} {
			t.Run(name+"_"+query, func(t *testing.T) {
				if _, err := decodeOn(t, name, query); refusalOf(err) != "bad_query token_in_query token:unknown" {
					t.Errorf("query %q = %v, want bad_query token_in_query", query, err)
				}
			})
		}
	}
	t.Run("through_the_route", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		rt := e.route(t, "authInviteAcceptPassword")
		r := request(rt, `{"token":"abc","username":"bob@home","password":"pw"}`)
		r.URL.RawQuery = "token=abc"
		w := do(rt, r)
		errs := e.errs.all()
		if w.Code != http.StatusBadRequest || len(errs) != 1 || errs[0].Reason != "token_in_query" {
			t.Errorf("status %d errors %+v, want 400 token_in_query", w.Code, errs)
		}
	})
}

// queryReads are the request members that read a query or a form.
var queryReads = map[string]bool{"Form": true, "PostForm": true, "FormValue": true, "PostFormValue": true, "ParseForm": true, "ParseMultipartForm": true, "MultipartForm": true}

func TestAcceptedQueryReadsMatchDescriptors(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "query.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			onURL := false
			if inner, isSel := sel.X.(*ast.SelectorExpr); isSel && inner.Sel.Name == "URL" {
				onURL = true
			}
			if queryReads[sel.Sel.Name] || (onURL && (sel.Sel.Name == "Query" || sel.Sel.Name == "RawQuery")) {
				t.Errorf("%s: %s reads the query outside query.go", fset.Position(sel.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}
