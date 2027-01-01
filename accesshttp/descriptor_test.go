package accesshttp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/errcode"
)

// wantClasses is each route's specified class, and the right a key needs on
// one that takes a key.
var wantClasses = map[string]struct {
	class Class
	right string
}{
	"authState":                     {class: ClassPublic},
	"authSetupPassword":             {class: ClassPublic},
	"authLoginTask":                 {class: ClassPublic},
	"authLoginPassword":             {class: ClassPublic},
	"authLoginPasskeyBegin":         {class: ClassPublic},
	"authLoginPasskeyFinish":        {class: ClassPublic},
	"authLogout":                    {class: ClassPublic},
	"authOIDCStartSignIn":           {class: ClassPublic},
	"authOIDCStartLink":             {class: ClassRecentAuth},
	"authOIDCStartStepUp":           {class: ClassSession},
	"authOIDCStartConfirm":          {class: ClassPublic},
	"authOIDCStartRecover":          {class: ClassPublic},
	"authOIDCCallback":              {class: ClassPublic},
	"authOIDCPending":               {class: ClassPublic},
	"authOIDCCreatePending":         {class: ClassPublic},
	"authOIDCLinkByAdmin":           {class: ClassPublic},
	"authOIDCLinkPending":           {class: ClassRecentAuth},
	"authOIDCUnlink":                {class: ClassRecentAuth},
	"authInviteAcceptPassword":      {class: ClassPublic},
	"authInviteAcceptPasskeyBegin":  {class: ClassPublic},
	"authInviteAcceptPasskeyFinish": {class: ClassPublic},
	"authInviteAcceptOIDC":          {class: ClassPublic},
	"authRegisterPassword":          {class: ClassPublic},
	"authRegisterPasskeyBegin":      {class: ClassPublic},
	"authRegisterPasskeyFinish":     {class: ClassPublic},
	"authMe":                        {class: ClassSession},
	"authProfile":                   {class: ClassSession},
	"authAddressBegin":              {class: ClassRecentAuth},
	"authAddressFinish":             {class: ClassRecentAuth},
	"authStepUpPassword":            {class: ClassSession},
	"authStepUpPasskeyBegin":        {class: ClassSession},
	"authStepUpPasskeyFinish":       {class: ClassSession},
	"authPasswordSet":               {class: ClassRecentAuth},
	"authPasswordRemove":            {class: ClassRecentAuth},
	"authLoginRecoveryCode":         {class: ClassPublic},
	"authPendingTOTPBegin":          {class: ClassPublic},
	"authPendingTOTPFinish":         {class: ClassPublic},
	"authPendingPasskeyBegin":       {class: ClassPublic},
	"authPendingPasskeyFinish":      {class: ClassPublic},
	"authPasswordForgot":            {class: ClassPublic},
	"authLoginLink":                 {class: ClassPublic},
	"authLoginSetPassword":          {class: ClassPublic},
	"authLoginSetPasskeyBegin":      {class: ClassPublic},
	"authLoginSetPasskeyFinish":     {class: ClassPublic},
	"authLoginCode":                 {class: ClassPublic},
	"authLoginSecondPasskeyBegin":   {class: ClassPublic},
	"authLoginSecondPasskeyFinish":  {class: ClassPublic},
	"authStepUpCode":                {class: ClassSession},
	"authTOTPBegin":                 {class: ClassRecentAuth},
	"authTOTPFinish":                {class: ClassRecentAuth},
	"authRecoveryCodeRegenerate":    {class: ClassRecentAuth},
	"authTOTPRemove":                {class: ClassSession},
	"authPasskeys":                  {class: ClassSession},
	"authPasskeyRegisterBegin":      {class: ClassRecentAuth},
	"authPasskeyRegisterFinish":     {class: ClassRecentAuth},
	"authPasskeyRename":             {class: ClassSession},
	"authPasskeyRemove":             {class: ClassRecentAuth},
	"authWebAuthnSignals":           {class: ClassSession},
	"authSessions":                  {class: ClassSession},
	"authSessionRename":             {class: ClassSession},
	"authSessionRevoke":             {class: ClassSession},
	"authSessionPresent":            {class: ClassSession},
	"authSessionRenew":              {class: ClassSession},
	"authSessionsRevokeOthers":      {class: ClassRecentAuth},
	"authBrowsers":                  {class: ClassSession},
	"authBrowserForget":             {class: ClassSession},
	"authBrowsersForgetOthers":      {class: ClassRecentAuth},
	"authActivity":                  {class: ClassSession},
	"authKeys":                      {class: ClassKeyRight, right: access.RightAPIKeys},
	"authKeySelf":                   {class: ClassKey},
	"authKeyCreate":                 {class: ClassRecentOrKeyRight, right: access.RightAPIKeys},
	"authKeyRename":                 {class: ClassKeyRight, right: access.RightAPIKeys},
	"authKeyRights":                 {class: ClassRecentAuth},
	"authKeyPause":                  {class: ClassSession},
	"authKeyResume":                 {class: ClassRecentAuth},
	"authKeyRotate":                 {class: ClassRecentAuth},
	"authKeyRevoke":                 {class: ClassKeyRight, right: access.RightAPIKeys},
	"authAdminUsers":                {class: ClassKeyRight, right: access.RightUsers},
	"authAdminUserCreate":           {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminUserUpdate":           {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminUsersDelete":          {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminOIDCUnlink":           {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminOwner":                {class: ClassRecentAuth},
	"authAdminTemporaryPassword":    {class: ClassRecentAuth},
	"authAdminUserFactors":          {class: ClassKeyRight, right: access.RightUsers},
	"authAdminFactorsRemove":        {class: ClassRecentAuth},
	"authAdminUserBrowsers":         {class: ClassKeyRight, right: access.RightUsers},
	"authAdminUserBrowsersForget":   {class: ClassRecentAuth},
	"authAdminSSOReadiness":         {class: ClassKeyRight, right: access.RightUsers},
	"authAdminSSOApply":             {class: ClassRecentOrKeyRight, right: access.RightSignIn},
	"authAdminInvite":               {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminInviteRevoke":         {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminInviteSend":           {class: ClassRecentOrKeyRight, right: access.RightUsers},
	"authAdminKeys":                 {class: ClassKeyRight, right: access.RightUsers},
	"authAdminKeyRevoke":            {class: ClassKeyRight, right: access.RightUsers},
	"authAdminTokens":               {class: ClassKeyRight, right: access.RightUsers},
	"authAdminSecurityLog":          {class: ClassKeyRight, right: access.RightUsers},
	"authWellKnownChangePassword":   {class: ClassPublic},
	"authWellKnownPasskeyEndpoints": {class: ClassPublic},
	"authRights":                    {class: ClassSession},
}

func TestDescriptorClasses(t *testing.T) {
	ds := Descriptors(DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"})
	if len(ds) != len(wantClasses) {
		t.Fatalf("%d descriptors, want the %d specified routes", len(ds), len(wantClasses))
	}
	for _, d := range ds {
		if want, ok := wantClasses[d.Name]; !ok || d.Class != want.class || d.Right != want.right {
			t.Errorf("%s is %s %q, want %+v", d.Name, d.Class, d.Right, want)
		}
	}
}

func TestDescriptorQueryTable(t *testing.T) {
	want := map[string]reflect.Type{
		"authOIDCCallback":      reflect.TypeFor[OIDCCallbackQuery](),
		"authAdminSecurityLog":  reflect.TypeFor[AdminSecurityLogQuery](),
		"authActivity":          reflect.TypeFor[ActivityQuery](),
		"authAdminSSOReadiness": reflect.TypeFor[SSOReadinessQuery](),
	}
	for i := range specs {
		d := specs[i].descriptor(&DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"})
		if d.Query != want[d.Name] {
			t.Errorf("%s Query = %v, want %v", d.Name, d.Query, want[d.Name])
		}
	}
	for _, name := range []string{"authSetupPassword", "authInviteAcceptPassword", "authInviteAcceptPasskeyBegin", "authInviteAcceptOIDC", "authLoginLink", "authOIDCStartLink", "authOIDCStartStepUp"} {
		if d := specNamed(t, name).descriptor(&DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"}); d.Query != nil {
			t.Errorf("%s Query = %v, want nil", name, d.Query)
		}
	}
}

func TestCodesOrder(t *testing.T) {
	authCodes := []errcode.Code{access.CodeAuthRequired, access.CodeSessionExpired, access.CodeKeyInvalid, access.CodeAccountsUnavailable}
	refusals := map[Class][]errcode.Code{
		ClassSession:          {access.CodePersonRequired},
		ClassRecentAuth:       {access.CodePersonRequired, access.CodeRecentAuthRequired},
		ClassKey:              {access.CodeKeyRequired},
		ClassKeyRight:         {access.CodePersonRequired, access.CodeRightRequired},
		ClassRecentOrKeyRight: {access.CodePersonRequired, access.CodeRecentAuthRequired, access.CodeRightRequired},
	}
	order := access.Codes()
	for _, dc := range []DescriptorConfig{{}, {Prefix: "/p", OIDCPrefix: "/o"}} {
		for i := range specs {
			s := &specs[i]
			d := s.descriptor(&dc)
			last := -1
			for _, c := range d.Codes {
				idx := slices.Index(order, c)
				if idx <= last {
					t.Errorf("%s Codes %v are not a subset of Codes() in its order", d.Name, d.Codes)
					break
				}
				last = idx
			}
			var want []errcode.Code
			if d.Class != ClassPublic {
				want = append(slices.Clone(authCodes), refusals[d.Class]...)
			}
			want = append(want, access.CodeMethodNotAllowed, access.CodeMixedCredentials)
			if d.Method != http.MethodGet {
				want = append(want, access.CodeCrossOrigin)
			}
			body := d.Request != nil || s.cer != ceremonyNone
			if body {
				want = append(want, access.CodeBodyTooLarge, access.CodeUnsupportedMediaType, access.CodeBadBody)
			}
			if s.request != nil {
				want = append(want, access.CodeInvalidBody)
			}
			if s.pathID != pathNone {
				want = append(want, access.CodeNotFound)
			}
			if d.Query != nil && d.Kind == KindJSON {
				want = append(want, access.CodeBadQuery)
			}
			for _, c := range want {
				if !slices.Contains(d.Codes, c) {
					t.Errorf("%s (%s) Codes %v lack %s", d.Name, d.Class, d.Codes, c)
				}
			}
		}
	}
	noBody := []string{"authAdminUsers", "authLoginPasskeyBegin", "authSessionRevoke", "authBrowserForget", "authKeyRevoke", "authAdminOIDCUnlink", "authAdminKeyRevoke", "authAdminInviteRevoke", "authAdminInviteSend", "authOIDCCallback"}
	for _, name := range noBody {
		d := specNamed(t, name).descriptor(&DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"})
		if slices.Contains(d.Codes, access.CodeBodyTooLarge) {
			t.Errorf("%s lists body_too_large with no body", name)
		}
	}
	for _, name := range []string{"authOIDCStartSignIn", "authOIDCCallback"} {
		d := specNamed(t, name).descriptor(&DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"})
		if !slices.Contains(d.Codes, access.CodeRateLimited) {
			t.Errorf("%s Codes %v: want rate_limited", name, d.Codes)
		}
	}
}

// TestDescriptorsEqualsNewRoutes holds the store-free Descriptors to New's
// Routes for the same prefixes, so an app's boot-time endpoint table and
// OpenAPI document list exactly the routes it mounts.
func TestDescriptorsEqualsNewRoutes(t *testing.T) {
	dc := DescriptorConfig{Prefix: "/api/auth", OIDCPrefix: "/sso"}
	h, err := New(Config{
		Account: newEnv(t, envOptions{}).svc, Errors: func(http.ResponseWriter, *http.Request, access.Error) {},
		Prefix: dc.Prefix, OIDCPrefix: dc.OIDCPrefix,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	routes, got := h.Routes(), Descriptors(dc)
	if len(got) != len(routes) {
		t.Fatalf("Descriptors lists %d routes, New's Routes %d", len(got), len(routes))
	}
	paths := map[string]string{"authMe": "/api/auth/me", "authOIDCCallback": "/sso/callback", "authAdminUsers": "/api/auth/users"}
	for i := range routes {
		if !reflect.DeepEqual(got[i], routes[i].Descriptor) {
			t.Errorf("Descriptors[%d] = %+v, New's Routes[%d] = %+v", i, got[i], i, routes[i].Descriptor)
		}
		if want, named := paths[got[i].Name]; named && got[i].Path != want {
			t.Errorf("%s at %s, want %s", got[i].Name, got[i].Path, want)
		}
	}
}

// TestRouteSuccess holds each route's success status: present on every route,
// 302 Found on a redirect (RFC 9110 §15.4.3), 201 Created where the request
// made a resource its Location names (RFC 9110 §15.3.2: a user, an invite, an
// API key), 202 Accepted where the work goes on after an answer that tells nothing of it
// (RFC 9110 §15.3.3), 204 No Content where no body is sent (RFC 9110 §15.3.5), else
// 200 OK (RFC 9110 §15.3.1), a ceremony's finish included.
func TestRouteSuccess(t *testing.T) {
	created := []string{"authAdminUserCreate", "authAdminInvite", "authKeyCreate"}
	for i := range specs {
		s := &specs[i]
		want := http.StatusOK
		switch {
		case s.redirect:
			want = http.StatusFound
		case slices.Contains(created, s.name):
			want = http.StatusCreated
		case s.name == "authPasswordForgot":
			want = http.StatusAccepted
		case s.response == nil:
			want = http.StatusNoContent
		}
		if s.success != want {
			t.Errorf("%s success status %d, want %d", s.name, s.success, want)
		}
		if s.success == http.StatusCreated && s.method != http.MethodPost {
			t.Errorf("%s answers 201 to %s; only a POST creates", s.name, s.method)
		}
	}
}

// TestSuccessWrittenFromSpec: every success status accesshttp writes is
// its route's spec's, so a route answers exactly the status it states.
// The status writers pass on their status argument; every other caller
// passes c.spec.success with c the request's *call. Refusals are written
// by internal/refusal.
func TestSuccessWrittenFromSpec(t *testing.T) {
	writers := map[string]int{"WriteHeader": 0, "writeJSON": 1, "redirect": 1}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	writes := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") || name == "securepages.go" { // which serves no route
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			_, isWriter := writers[fn.Name.Name]
			isWriter = isWriter && fn.Recv == nil
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := ""
				switch fun := ce.Fun.(type) {
				case *ast.Ident:
					callee = fun.Name
				case *ast.SelectorExpr:
					if fun.Sel.Name == "WriteHeader" {
						callee = fun.Sel.Name
					}
				}
				idx, ok := writers[callee]
				if !ok || callee == "" || len(ce.Args) <= idx {
					return true
				}
				writes++
				arg := types.ExprString(ce.Args[idx])
				passed := arg == "status" && isWriter
				if fromSpec := arg == "c.spec.success" && takesCall(fn); !passed && !fromSpec {
					t.Errorf("%s: %s writes status %s, want its route's c.spec.success", fset.Position(ce.Pos()), fn.Name.Name, arg)
				}
				return true
			})
		}
	}
	if writes == 0 {
		t.Error("found no status write; the check reads nothing")
	}
}

// takesCall reports whether fn's receiver or a parameter is c *call.
func takesCall(fn *ast.FuncDecl) bool {
	var fields []*ast.Field
	if fn.Recv != nil {
		fields = fn.Recv.List
	}
	fields = append(fields, fn.Type.Params.List...)
	for _, f := range fields {
		star, ok := f.Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		if id, ok := star.X.(*ast.Ident); ok && id.Name == "call" && len(f.Names) == 1 && f.Names[0].Name == "c" {
			return true
		}
	}
	return false
}

// TestRoutePathParams holds each route's path parameter to its ServeMux
// pattern's one {id} wildcard, typed as the ID the wire names that
// resource by in its view.
func TestRoutePathParams(t *testing.T) {
	idType := func(v any) reflect.Type {
		f, _ := reflect.TypeOf(v).FieldByName("ID")
		return f.Type
	}
	byCollection := map[string]reflect.Type{
		"users": idType(UserView{}), "passkeys": idType(PasskeyView{}), "apikeys": idType(KeyView{}),
		"sessions": idType(SessionView{}), "browsers": idType(BrowserView{}), "invites": idType(TokenView{}),
	}
	for i := range specs {
		s := &specs[i]
		var wildcards []string
		collection := ""
		segments := strings.Split(s.path, "/")
		for j, seg := range segments {
			if name, ok := strings.CutPrefix(seg, "{"); ok {
				wildcards = append(wildcards, strings.TrimSuffix(name, "}"))
				collection = segments[j-1]
			}
		}
		if s.pathID == pathNone {
			if len(wildcards) != 0 {
				t.Errorf("%s path %s has wildcards %v and no path parameter", s.name, s.path, wildcards)
			}
			continue
		}
		if len(wildcards) != 1 || wildcards[0] != pathKey {
			t.Errorf("%s path %s has wildcards %v, want its parameter %q alone", s.name, s.path, wildcards, pathKey)
			continue
		}
		want := byCollection[collection]
		if got := s.pathID.typ(); got == nil || got != want {
			t.Errorf("%s parameter %s is typed %v, want %v", s.name, pathKey, got, want)
		}
	}
}

// typ is the type the path value decodes to, the type of the call field
// pathValues sets from it.
func (p pathID) typ() reflect.Type {
	switch p {
	case pathInt:
		return reflect.TypeFor[Number]()
	case pathSession, pathBrowser, pathInvite:
		return reflect.TypeFor[string]()
	default:
		return nil
	}
}

// reasons merges as by code: the union of the listed reasons, sorted, and
// open when any part marks the code open.
func (as answers) reasons() map[errcode.Code]reasonSet {
	out := make(map[errcode.Code]reasonSet, len(as))
	for _, a := range as {
		rs := out[a.code]
		rs.listed = append(rs.listed, a.listed...)
		rs.open = rs.open || a.open
		out[a.code] = rs
	}
	for code, rs := range out {
		slices.Sort(rs.listed)
		rs.listed = slices.Compact(rs.listed)
		out[code] = rs
	}
	return out
}

// TestRouteReasons: every code a route answers carries a listed Reason ("" for none) or an open
// mark, every listed one is a Reason access fixes (Reasons), and only the
// families a route cannot fix are open: auth_oidc_failed on the callback,
// and auth_forbidden. A refused member is named in fields, never a reason.
func TestRouteReasons(t *testing.T) {
	for _, dc := range []DescriptorConfig{{}} {
		for i := range specs {
			s := &specs[i]
			d := s.descriptor(&dc)
			reasons := s.answers().reasons()
			if got := inCodesOrder(slices.Collect(maps.Keys(reasons))); !slices.Equal(got, d.Codes) {
				t.Errorf("%s: reasons for %v, Codes %v", s.name, got, d.Codes)
			}
			for _, code := range d.Codes {
				rs := reasons[code]
				if len(rs.listed) == 0 && !rs.open {
					t.Errorf("%s: %s has no listed reason and no open mark", s.name, code)
				}
				for _, r := range rs.listed {
					if !fixedReasons[r] {
						t.Errorf("%s: %s lists %q, which Reasons does not hold", s.name, code, r)
					}
				}
			}
			want := map[errcode.Code]bool{
				access.CodeOIDCFailed:              s.name == "authOIDCCallback",
				access.CodeOIDCProviderUnavailable: s.name == "authOIDCCallback",
			}
			for code, rs := range reasons {
				if code != access.CodeForbidden && rs.open != want[code] {
					t.Errorf("%s: %s open %t, want %t", s.name, code, rs.open, want[code])
				}
			}
		}
	}
}

// TestDescriptorDocs holds every route to one present-tense sentence of its
// own, since Descriptors ships Doc to an app's generated client and API
// reference.
func TestDescriptorDocs(t *testing.T) {
	seen := map[string]string{}
	for _, d := range Descriptors(DescriptorConfig{}) {
		doc := d.Doc
		switch {
		case doc == "":
			t.Errorf("%s has no Doc", d.Name)
			continue
		case !strings.HasSuffix(doc, "."), strings.Contains(strings.TrimSuffix(doc, "."), ". "):
			t.Errorf("%s Doc %q is not one sentence ending in a period", d.Name, doc)
		case doc[0] < 'A' || doc[0] > 'Z':
			t.Errorf("%s Doc %q does not start with a capital", d.Name, doc)
		case strings.TrimSpace(doc) != doc, strings.Contains(doc, "\n"):
			t.Errorf("%s Doc %q has surrounding space or a line break", d.Name, doc)
		}
		verb, _, _ := strings.Cut(doc, " ")
		if !strings.HasSuffix(verb, "s") {
			t.Errorf("%s Doc %q does not open with a present-tense verb", d.Name, doc)
		}
		if other, dup := seen[doc]; dup {
			t.Errorf("%s and %s share the Doc %q", other, d.Name, doc)
		}
		seen[doc] = d.Name
	}
}
