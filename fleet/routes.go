package fleet

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// RoutesName is the name of the adapter [Guard.Routes] answers.
const RoutesName = "access"

// The paths access's routes have below the table's prefix.
const (
	authPath = "/auth"
	oidcPath = authPath + "/oidc"
)

// RoutesConfig configures [Guard.Routes].
type RoutesConfig struct {
	// Catalog renders every refusal: the table's own, built with [Specs] and
	// [RouteSpecs].
	// Required.
	Catalog *httpwire.Catalog
	// KeyRate is the limiter the table's own rows spend an API key's budget
	// on (httpwire.WithKeyRate), so that a key has one budget. Required.
	KeyRate httpwire.KeyLimiter
	// Admit and AdmitCodes are accesshttp.Config's.
	Admit      func(r *http.Request, route string) error
	AdmitCodes []access.Code
	// Prefix is the table's Prefix, such as "/api".
	Prefix string
	// SignInPath and Pages are accesshttp.Config's.
	SignInPath string
	Pages      accesshttp.AccountPages
}

// Routes is access's own routes as an adapter of the app's table, each
// below Prefix and "/auth". Its handlers decide who may call them, so the
// table lists it with AdapterUse.Admits: the Guard is not asked, and access
// refuses a page made for another account, and a key over its budget, once
// it knows the caller. Config.Accounts, Audit and Logger serve these routes
// too.
func (g *Guard) Routes(cfg RoutesConfig) (*httpwire.Adapter, error) {
	switch {
	case cfg.Catalog == nil:
		return nil, errors.New("fleet: Routes: nil RoutesConfig.Catalog")
	case cfg.KeyRate == nil:
		return nil, errors.New("fleet: Routes: nil RoutesConfig.KeyRate")
	}
	h, err := accesshttp.New(accesshttp.Config{
		Account: g.cfg.Accounts, Audit: g.cfg.Audit, Logger: g.cfg.Logger,
		Prefix: cfg.Prefix + authPath, OIDCPrefix: cfg.Prefix + oidcPath,
		SignInPath: cfg.SignInPath, Pages: cfg.Pages,
		Admit: cfg.Admit, AdmitCodes: cfg.AdmitCodes,
		AdmitCaller:      func(r *http.Request, _ string, p access.Principal) error { return admitCaller(r, &p, cfg.KeyRate) },
		AdmitCallerCodes: []access.Code{access.Code(httpwire.CodeAccountMismatch), access.CodeRateLimited},
		Answering:        answering,
		Errors: func(w http.ResponseWriter, r *http.Request, e access.Error) {
			out := wireError(&e)
			out.Fields = e.Fields
			cfg.Catalog.WriteError(w, r, out)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("fleet: Routes: %w", err)
	}
	a := &httpwire.Adapter{Name: RoutesName, Areas: []httpwire.Area{{Name: "auth", Description: "Signing in and out, one's own account, and the people and API keys of the app."}}}
	for _, rt := range h.Routes() {
		ep := endpoint(&rt.Descriptor, cfg.Prefix)
		a.Endpoints = append(a.Endpoints, ep)
		a.Bindings = append(a.Bindings, httpwire.BindHandler(ep.Name, rt.Handler))
	}
	return a, nil
}

// admitCaller refuses a request built for another account than p's
// session's, and a key over its budget on rate.
func admitCaller(r *http.Request, p *access.Principal, rate httpwire.KeyLimiter) error {
	k := kindOf(p)
	hint := ""
	if k == session {
		hint = hintOf(p.User.ID)
	}
	if e := httpwire.ExpectAccount(r, hint); e != nil {
		return &access.Error{Status: http.StatusConflict, Code: access.Code(e.Code), Detail: e.Message}
	}
	if k != key {
		return nil
	}
	if wait, ok := rate.Take(keyCredential(p.KeyID)); !ok {
		return &access.Error{Code: access.CodeRateLimited, RetryAfter: wait}
	}
	return nil
}

// answering names the account a sign-in or sign-out leaves. On every other
// row ExpectAccount has named it already.
func answering(r *http.Request, u *access.User) {
	switch {
	case !httpwire.SetsCredential(r.Context()):
	case u == nil:
		httpwire.SetAccountHint(r.Context(), "")
	default:
		httpwire.SetAccountHint(r.Context(), hintOf(u.ID))
	}
}

// endpoint is the row of the route d describes.
func endpoint(d *accesshttp.Descriptor, prefix string) httpwire.Endpoint {
	ep := httpwire.Endpoint{
		Adapter: RoutesName, Name: rowName(d, prefix), Method: d.Method, Path: d.Path,
		Summary: strings.TrimSuffix(d.Doc, "."), Description: d.Doc,
		Request: d.Request, Query: queries[d.Query], Response: d.Response,
		Status: d.Status, SetsCredential: d.SetsSession, Access: rowAccess(d),
		Reasons: map[errcode.Code]httpwire.ReasonSet{},
	}
	if !d.WellKnown {
		ep.Path = strings.TrimPrefix(d.Path, prefix)
	}
	if d.Kind == accesshttp.KindRedirect {
		ep.Kind = httpwire.Redirect
	}
	if d.Array {
		ep.Response = reflect.SliceOf(d.Response)
	}
	if len(d.RequestHeaders) > 0 {
		ep.Headers = reflect.TypeFor[ceremonyHeaders]()
	}
	for _, p := range d.Params {
		ep.Params = reflect.TypeFor[hexParams]()
		if p.Type == accesshttp.ParamInteger {
			ep.Params = reflect.TypeFor[numberParams]()
		}
	}
	for _, a := range d.Answers {
		code := errcode.Code(a.Code)
		ep.Codes = append(ep.Codes, code)
		listed := slices.DeleteFunc(slices.Clone(a.Reasons), func(s string) bool { return s == "" })
		if len(listed) > 0 || a.Open {
			ep.Reasons[code] = httpwire.ReasonSet{Listed: listed, Open: a.Open}
		}
	}
	return ep
}

// rowName is d's row: "auth", the literal segments of its path below the
// prefix, and the verb its method and status say where the path does not.
func rowName(d *accesshttp.Descriptor, prefix string) string {
	path := strings.TrimPrefix(d.Path, prefix+authPath)
	if d.WellKnown {
		path = d.Path
	}
	parts := []string{"auth"}
	for s := range strings.SplitSeq(strings.Trim(path, "/"), "/") {
		if !strings.HasPrefix(s, "{") {
			parts = append(parts, strings.ReplaceAll(strings.TrimPrefix(s, "."), "-", "_"))
		}
	}
	switch {
	case d.Method == http.MethodDelete:
		parts = append(parts, "delete")
	case d.Status == http.StatusCreated:
		parts = append(parts, "create")
	}
	return strings.Join(parts, ".")
}

// rowAccess is who d admits, as the document states it.
func rowAccess(d *accesshttp.Descriptor) httpwire.Access {
	a := httpwire.Access{Class: httpwire.Session, Schemes: []string{SchemeSession}, Passive: d.Passive}
	switch d.Class {
	case accesshttp.ClassPublic:
		return httpwire.Access{Class: httpwire.Public}
	case accesshttp.ClassRecentAuth:
		a.RecentAuth = httpwire.RecentStepUp
	case accesshttp.ClassKeyPermission:
		a.RecentAuth = httpwire.RecentStepUp
		fallthrough
	case accesshttp.ClassKeyScope:
		a.Class, a.Scope = httpwire.Scoped, d.Scope
		a.Schemes = append(a.Schemes, SchemeKey)
	default:
	}
	if d.FullSignIn {
		a.RecentAuth = httpwire.RecentFullSignIn
	}
	a.PersonOnly = d.PersonOnly
	return a
}

// keyCredential is the credential of the key with this ID, a Guard's and the
// one its budget is counted under.
func keyCredential(id int64) string { return "key:" + strconv.FormatInt(id, 10) }
