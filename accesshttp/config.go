package accesshttp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/errcode"
)

// Config configures the handlers.
type Config struct {
	// Account supplies the Authenticator, and through it the session cookie
	// and timeouts; accesshttp holds no copy of either. Required.
	Account *account.Service
	// Errors renders every refusal. Required.
	Errors access.ErrorWriter
	// Audit receives an event for every refusal made once a credential was
	// read, on every route, and for each sign-in and step-up, its kind
	// prefixed with the name the route's flow shares or the route's own. A
	// cross-origin, wrong-method, plain or credential-less request, and a
	// malformed one on a public route, sends none. Optional.
	Audit      func(r *http.Request, e access.AuditEvent)
	Logger     *slog.Logger // nil: slog.Default() at each log call
	Prefix     string       // required, e.g. "/api/auth"; every path not under OIDCPrefix starts with it
	OIDCPrefix string       // required, the OIDC start and callback routes' prefix
	// SignInPath is where the OIDC callback sends a browser on a not-linked
	// outcome and on a failure other than a failed link or step-up, which
	// returns to its flow's redirect. A value access.ValidateRedirectURI
	// refuses, empty included, is "/".
	SignInPath string
	// Pages are the app's own account pages the two .well-known routes
	// name. Optional.
	Pages AccountPages
	// Admit runs on every route, with the route's name, after the plain,
	// method, cross-origin and cookie-and-key refusals and before any
	// credential or body is read. It admits with nil and refuses with an
	// *access.Error whose Code AdmitCodes lists; any other error answers
	// internal_error, logged. Its refusals go to the request log, never to
	// Audit. Optional.
	Admit func(r *http.Request, route string) error
	// AdmitCodes is every code Admit answers, required with Admit and
	// refused without it. An access code answers with access's status and
	// detail, any other with the *access.Error's own Status (400 to 599)
	// and Detail. The codes join every route's Codes.
	AdmitCodes []access.Code
	// AdmitCaller runs on every route that admits a caller, with the route's
	// name and the principal its guard admitted, before the path value, the
	// query or the body is read and before a key's use is recorded: an app
	// compares the account a page was made for there, and spends an API key's
	// budget. authLogout asks it about the session it is about to end. It
	// answers as Admit does, with the codes of AdmitCallerCodes, and Audit
	// receives its refusals. Optional.
	AdmitCaller func(r *http.Request, route string, p access.Principal) error
	// AdmitCallerCodes is every code AdmitCaller answers, required with it
	// and refused without it, under AdmitCodes' rules; rate_limited is
	// allowed too. The codes join the Codes of each route it runs on.
	AdmitCallerCodes []access.Code
	// Answering names the account the answer speaks for, before its first
	// byte. With changed false, u is the person of the session the request
	// carries, on an answer that refuses that session too. With changed true,
	// u is the person a sign-in signed in, or nil after a sign-out; it
	// replaces the earlier call. An API key's request never calls it, nor
	// does a public route that signs nobody in or out. Optional.
	Answering func(r *http.Request, u *access.User, changed bool)
}

// AccountPages are paths of the app's own pages, each a local absolute
// path such as "/account/password": "/" first, not "//", and only RFC 3986
// path characters other than '%', so no scheme, host, query or fragment.
// An empty one leaves its member or route out.
type AccountPages struct {
	// ChangePassword is where /.well-known/change-password redirects.
	ChangePassword string
	// PasskeyEnroll and PasskeyManage are /.well-known/passkey-endpoints'
	// enroll and manage pages.
	PasskeyEnroll string
	PasskeyManage string
}

// Handler serves the access routes. Build it with New.
type Handler struct {
	acct      accountAPI
	errors    access.ErrorWriter
	audit     func(r *http.Request, e access.AuditEvent)
	hook      func(r *http.Request, route string) error
	caller    func(r *http.Request, route string, p access.Principal) error
	answering func(r *http.Request, u *access.User, changed bool)
	logger    *slog.Logger
	signIn    string
	pages     AccountPages
	hookCodes []access.Code
	callCodes []access.Code
	routes    []Route
}

// Route is one descriptor and its handler, which the app mounts on its own
// mux by Path through ByPath, so access answers a wrong method itself.
type Route struct {
	Handler http.Handler
	Descriptor
}

// New refuses a nil Account or Errors, a Prefix or OIDCPrefix that is not
// a path of one or more non-empty segments, such as "/api/auth", an Admit
// or AdmitCaller and its codes that checkAdmit refuses, and a Pages path that is not a
// local absolute path.
func New(cfg Config) (*Handler, error) {
	if cfg.Account == nil {
		return nil, errors.New("accesshttp: Config.Account is required")
	}
	return newHandler(cfg, cfg.Account)
}

// newHandler builds the handler over acct, which tests replace.
func newHandler(cfg Config, acct accountAPI) (*Handler, error) {
	if cfg.Errors == nil {
		return nil, errors.New("accesshttp: Config.Errors is required")
	}
	for _, f := range []struct{ name, prefix string }{{"Prefix", cfg.Prefix}, {"OIDCPrefix", cfg.OIDCPrefix}} {
		if !mountPrefix(f.prefix) {
			return nil, fmt.Errorf("accesshttp: Config.%s is not a path to mount the routes under, such as /api/auth", f.name)
		}
	}
	if err := checkAdmit("Admit", cfg.Admit != nil, cfg.AdmitCodes, reservedCodes); err != nil {
		return nil, err
	}
	if err := checkAdmit("AdmitCaller", cfg.AdmitCaller != nil, cfg.AdmitCallerCodes, callerReserved); err != nil {
		return nil, err
	}
	if err := checkPages(cfg.Pages); err != nil {
		return nil, err
	}
	if err := checkOwnerCodes(acct.OwnerCodes(), cfg.AdmitCodes); err != nil {
		return nil, err
	}
	h := &Handler{
		acct:      acct,
		errors:    cfg.Errors,
		audit:     cfg.Audit,
		hook:      cfg.Admit,
		hookCodes: slices.Clone(cfg.AdmitCodes),
		caller:    cfg.AdmitCaller,
		callCodes: slices.Clone(cfg.AdmitCallerCodes),
		answering: cfg.Answering,
		logger:    cfg.Logger,
		signIn:    access.ValidateRedirectURI(cfg.SignInPath),
		pages:     cfg.Pages,
	}
	dc := DescriptorConfig{
		Prefix: cfg.Prefix, OIDCPrefix: cfg.OIDCPrefix,
		AdminScope: acct.AdminScope(), ManageUsersScope: acct.ManageUsersScope(), CreateKeysScope: acct.CreateKeysScope(),
		AdmitCodes: h.hookCodes, AdmitCallerCodes: h.callCodes, OwnerCodes: acct.OwnerCodes(),
	}
	for i := range specs {
		s := &specs[i]
		d := s.descriptor(&dc)
		h.routes = append(h.routes, Route{Descriptor: d, Handler: h.mount(s, &d)})
	}
	return h, nil
}

// reservedCodes are the codes access answers at its own stages around
// Admit, plus bad_request, left to a request decoder inside a handler that
// may have acted: a hook's refusal with one could not be told from them.
var reservedCodes = []access.Code{
	"bad_request",
	access.CodeMixedCredentials, access.CodeBadBody, access.CodeInvalidBody, access.CodeBadQuery,
	access.CodeBodyTooLarge, access.CodeUnsupportedMediaType, access.CodeNotFound, access.CodeMethodNotAllowed,
	access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeInternalError,
	access.CodeHTTPSRequired, access.CodeCrossOrigin,
}

// callerReserved is reservedCodes for AdmitCaller, which may answer an app's
// own budget as rate_limited.
var callerReserved = slices.DeleteFunc(slices.Clone(reservedCodes), func(c access.Code) bool { return c == access.CodeRateLimited })

// checkAdmit refuses the codes of hook name without the hook or the hook
// without them, and a code outside errcode's grammar, listed twice, or in
// reserved.
func checkAdmit(name string, hook bool, codes, reserved []access.Code) error {
	if hook != (len(codes) > 0) {
		return fmt.Errorf("accesshttp: Config.%s and Config.%sCodes are set together", name, name)
	}
	for i, c := range codes {
		switch {
		case !errcode.Code(c).Valid():
			return fmt.Errorf("accesshttp: Config.%sCodes: %q is not a code of a-z, 0-9 and _", name, c)
		case slices.Contains(codes[:i], c):
			return fmt.Errorf("accesshttp: Config.%sCodes: %q is listed twice", name, c)
		case slices.Contains(reserved, c):
			return fmt.Errorf("accesshttp: Config.%sCodes: %q is a reserved code", name, c)
		}
	}
	return nil
}

// checkOwnerCodes refuses an account.Config.FirstOwner code in
// reservedCodes or admit, or one a route that may create the first owner
// answers itself.
func checkOwnerCodes(codes, admit []access.Code) error {
	for _, c := range codes {
		switch {
		case slices.Contains(reservedCodes, c):
			return fmt.Errorf("accesshttp: account.Config.FirstOwner: %q is a reserved code", c)
		case slices.Contains(admit, c):
			return fmt.Errorf("accesshttp: account.Config.FirstOwner: %q is also a Config.AdmitCodes code", c)
		}
		for i := range specs {
			s := &specs[i]
			if s.firstOwner && slices.ContainsFunc(s.answers(s.class), func(a answer) bool { return a.code == c }) {
				return fmt.Errorf("accesshttp: account.Config.FirstOwner: %q is a code %s answers itself", c, s.name)
			}
		}
	}
	return nil
}

// checkPages refuses a set Pages path that is not a local absolute path.
func checkPages(p AccountPages) error {
	for _, f := range []struct{ name, path string }{
		{"ChangePassword", p.ChangePassword}, {"PasskeyEnroll", p.PasskeyEnroll}, {"PasskeyManage", p.PasskeyManage},
	} {
		if f.path != "" && !pagePath(f.path) {
			return fmt.Errorf("accesshttp: Config.Pages.%s is not a local absolute path, such as /account/password", f.name)
		}
	}
	return nil
}

// pagePath reports whether p is "/" followed by '/' and RFC 3986 pchar
// bytes other than '%', not starting "//", which is a network-path
// reference naming another host (RFC 3986 §4.2).
func pagePath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	for i := range len(p) {
		if p[i] != '/' && !prefixByte(p[i]) {
			return false
		}
	}
	return true
}

// mountPrefix reports whether p is a path to mount routes under: an
// RFC 3986 §3.3 path-absolute of one or more segments, each non-empty,
// neither "." nor "..", and of pchar but '%'. An empty or dot segment names
// a path a mux cleans to another, a percent-encoded octet gives the path a
// second spelling, and "" or "/" would mount every route at the app's root.
func mountPrefix(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for seg := range strings.SplitSeq(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := range len(seg) {
			if !prefixByte(seg[i]) {
				return false
			}
		}
	}
	return true
}

// prefixByte reports whether c is an RFC 3986 §3.3 pchar byte other than
// '%': unreserved, a sub-delim, ':' or '@'.
func prefixByte(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,;=:@", c) >= 0
}

// Routes returns a copy of every route, for the app's mux; Select and
// Without answer a subset by name.
func (h *Handler) Routes() []Route {
	return h.routesWhere(func(string) bool { return true })
}

// Select returns a copy of the routes named, and no route for no name: a
// closed surface, which a route a later version adds never joins. It
// refuses an unknown or repeated name before the app mounts anything.
func (h *Handler) Select(names ...string) ([]Route, error) {
	in, err := h.named("Select", names)
	if err != nil {
		return nil, err
	}
	return h.routesWhere(func(n string) bool { return in[n] }), nil
}

// Without returns a copy of every route but those named, so a route a
// later version adds is mounted; use Select for a closed surface. It
// refuses an unknown or repeated name before the app mounts anything.
func (h *Handler) Without(names ...string) ([]Route, error) {
	out, err := h.named("Without", names)
	if err != nil {
		return nil, err
	}
	return h.routesWhere(func(n string) bool { return !out[n] }), nil
}

// named is names as a set, refusing every unknown and repeated name.
func (h *Handler) named(call string, names []string) (map[string]bool, error) {
	known := make(map[string]bool, len(h.routes))
	for i := range h.routes {
		known[h.routes[i].Name] = true
	}
	set := make(map[string]bool, len(names))
	var unknown, repeated []string
	for _, n := range names {
		switch {
		case !known[n]:
			unknown = append(unknown, strconv.Quote(n))
		case set[n]:
			repeated = append(repeated, strconv.Quote(n))
		}
		set[n] = true
	}
	var errs []error
	if len(unknown) > 0 {
		errs = append(errs, fmt.Errorf("accesshttp: %s: no route named %s", call, strings.Join(unknown, ", ")))
	}
	if len(repeated) > 0 {
		errs = append(errs, fmt.Errorf("accesshttp: %s: %s named twice", call, strings.Join(repeated, ", ")))
	}
	return set, errors.Join(errs...)
}

func (h *Handler) routesWhere(keep func(name string) bool) []Route {
	out := make([]Route, 0, len(h.routes))
	for i := range h.routes {
		if !keep(h.routes[i].Name) {
			continue
		}
		rt := h.routes[i]
		rt.Codes = slices.Clone(rt.Codes)
		rt.Answers = cloneAnswers(rt.Answers)
		rt.Params = slices.Clone(rt.Params)
		rt.Markers = cloneMarkers(rt.Markers)
		rt.RequestHeaders = slices.Clone(rt.RequestHeaders)
		rt.ResponseHeaders = slices.Clone(rt.ResponseHeaders)
		out = append(out, rt)
	}
	return out
}

func (h *Handler) log() *slog.Logger {
	if h.logger != nil {
		return h.logger
	}
	return slog.Default()
}
