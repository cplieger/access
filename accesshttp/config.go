package accesshttp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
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
	Audit func(r *http.Request, e access.AuditEvent)
	// ChangeTag answers the tag the changes a request commits write on
	// their leading log entry (account.TrackChange), from the request and
	// the principal its route's guard admitted. It is called once per
	// request after the guard, never on a public route. A malformed tag is
	// logged once at WARN and the request runs untagged. Optional.
	ChangeTag  func(r *http.Request, p access.Principal) string
	Logger     *slog.Logger // nil: slog.Default() at each log call
	Prefix     string       // required, e.g. "/api/auth"; every path not under OIDCPrefix starts with it
	OIDCPrefix string       // required, the OIDC start and callback routes' prefix
	// SignInPath is where the OIDC callback sends a browser on a not-linked
	// outcome and on a failure other than a failed link or step-up, which
	// returns to its flow's redirect. A value access.ValidateRedirectURI
	// refuses, empty included, is "/".
	SignInPath string
}

// Handler serves the access routes. Build it with New.
type Handler struct {
	acct      accountAPI
	errors    access.ErrorWriter
	audit     func(r *http.Request, e access.AuditEvent)
	changeTag func(r *http.Request, p access.Principal) string
	logger    *slog.Logger
	badTag    *sync.Once
	signIn    string
	routes    []Route
}

// Route is one descriptor and its handler, which the app mounts on its own
// mux at Method and Path.
type Route struct {
	Handler http.Handler
	Descriptor
}

// New refuses a nil Account or Errors, and a Prefix or OIDCPrefix that is
// not a path of one or more non-empty segments, such as "/api/auth".
func New(cfg Config) (*Handler, error) { //nolint:gocritic // hugeParam: a construction-time config, read once
	if cfg.Account == nil {
		return nil, errors.New("accesshttp: Config.Account is required")
	}
	return newHandler(cfg, cfg.Account)
}

// newHandler builds the handler over acct, which tests replace.
func newHandler(cfg Config, acct accountAPI) (*Handler, error) { //nolint:gocritic // hugeParam: as New
	if cfg.Errors == nil {
		return nil, errors.New("accesshttp: Config.Errors is required")
	}
	for _, f := range []struct{ name, prefix string }{{"Prefix", cfg.Prefix}, {"OIDCPrefix", cfg.OIDCPrefix}} {
		if !mountPrefix(f.prefix) {
			return nil, fmt.Errorf("accesshttp: Config.%s is not a path to mount the routes under, such as /api/auth", f.name)
		}
	}
	h := &Handler{
		acct:      acct,
		errors:    cfg.Errors,
		audit:     cfg.Audit,
		changeTag: cfg.ChangeTag,
		logger:    cfg.Logger,
		badTag:    &sync.Once{},
		signIn:    access.ValidateRedirectURI(cfg.SignInPath),
	}
	dc := DescriptorConfig{
		Prefix: cfg.Prefix, OIDCPrefix: cfg.OIDCPrefix,
		AdminScope: acct.AdminScope(), ManageUsersScope: acct.ManageUsersScope(), CreateKeysScope: acct.CreateKeysScope(),
	}
	for i := range specs {
		s := &specs[i]
		d := s.descriptor(&dc)
		h.routes = append(h.routes, Route{Descriptor: d, Handler: h.mount(s, &d)})
	}
	return h, nil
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

// Routes returns a copy of the routes; the app mounts any subset on its own
// mux.
func (h *Handler) Routes() []Route {
	out := make([]Route, len(h.routes))
	for i := range h.routes {
		out[i] = h.routes[i]
		out[i].Codes = append([]access.Code(nil), h.routes[i].Codes...)
	}
	return out
}

func (h *Handler) log() *slog.Logger {
	if h.logger != nil {
		return h.logger
	}
	return slog.Default()
}
