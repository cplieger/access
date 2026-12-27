package accesshttp

import (
	"errors"
	"net/http"
	"reflect"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/bearer"
	"github.com/cplieger/access/internal/crossorigin"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/refusal"
)

// The transport's own refusals.
var (
	errMethodNotAllowed = errors.New("accesshttp: method not allowed")
	errCrossOrigin      = errors.New("accesshttp: cross-origin request refused")
)

// serveFunc is one route's handler, run after the guard, the path value
// and the query decode; it writes its success and returns its refusal.
type serveFunc func(h *Handler, c *call) error

// call is one request on one route.
type call struct {
	w         http.ResponseWriter
	r         *http.Request
	spec      *routeSpec
	desc      *Descriptor
	query     reflect.Value // the decoded Query struct; invalid when the route has none
	sessionID string        // pathSession
	username  string        // the canonical username the audit names; "" when refused
	client    account.Client
	p         access.Principal
	id        int64 // pathInt
}

// queryOf is c's decoded Query. T must be its route's Query type: another
// panics, as a route's spec and handler disagreeing must.
func queryOf[T any](c *call) T {
	var q T
	reflect.ValueOf(&q).Elem().Set(c.query)
	return q
}

// mount wraps s.serve with Cache-Control: no-store on every response,
// then the plain refusal on every route but State, then, on an unsafe
// method, its own cross-origin check, so the route does not rely on the
// app's and the transport is decided first (the standard's rule 5.1). It
// resolves the client once on entry, so the guard, account's Client, the
// audit event and the ErrorWriter read one answer.
func (h *Handler) mount(s *routeSpec, d *Descriptor) http.Handler {
	var next http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serve(&call{w: w, r: r, spec: s, desc: d, client: h.client(r)})
	})
	if s.method != http.MethodGet {
		next = crossorigin.Guard(next, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.fail(&call{w: w, r: r, spec: s, desc: d, client: h.client(r)}, errCrossOrigin)
		}), h.acct.Origins, d.Class != ClassPublic)
	}
	if !s.plainOK {
		next = h.securedOnly(next, s, d)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, _ = h.acct.Authenticator().ResolveClient(r)
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// securedOnly serves next for a secure request and answers a plain one
// with Authenticate's refusal, which comes before Authenticate reads any
// credential and logs the unlisted-proxy WARN.
func (h *Handler) securedOnly(next http.Handler, s *routeSpec, d *Descriptor) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := h.client(r); !c.Secure {
			_, err := h.acct.Authenticator().Authenticate(r)
			h.fail(&call{w: w, r: r, spec: s, desc: d, client: c}, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) serve(c *call) {
	if c.r.Method != c.desc.Method {
		c.w.Header().Set("Allow", c.desc.Method)
		h.fail(c, errMethodNotAllowed)
		return
	}
	if err := h.prepare(c); err != nil {
		h.fail(c, err)
		return
	}
	if err := c.spec.serve(h, c); err != nil {
		h.fail(c, err)
	}
}

// prepare refuses a secure request carrying the session cookie beside a
// Bearer credential on every route, since client reads that cookie on
// every route (the standard's rule 3.7), then runs the class guard, then
// parses the path value and the query.
func (h *Handler) prepare(c *call) error {
	session := h.acct.Authenticator().Cookie()
	if c.client.Secure && bearer.Mixed(c.r, session.CookieName()) {
		return failreason.Wrap(access.ErrMixedCredentials, failreason.MixedCredentials)
	}
	r, p, guardErr := h.guard(c.r, c.desc)
	c.r, c.p = r, p
	if guardErr != nil {
		return guardErr
	}
	if h.changeTag != nil && c.desc.Class != ClassPublic {
		c.r = h.tagChanges(c.r, p)
	}
	if err := pathValues(c.spec, c.r, c); err != nil {
		return err
	}
	query, err := decodeQuery(c.spec, c.r)
	if err != nil {
		return err
	}
	c.query = query
	return nil
}

// tagChanges returns r under the change tag Config.ChangeTag answers for
// it, or r itself, after one WARN, when the tag is malformed: a
// notification hint never refuses a request.
func (h *Handler) tagChanges(r *http.Request, p access.Principal) *http.Request { //nolint:gocritic // hugeParam: the Principal Authenticate returned
	ctx, _, err := account.TrackChange(r.Context(), h.changeTag(r, p))
	if err != nil {
		h.badTag.Do(func() {
			h.log().WarnContext(r.Context(), "accesshttp: Config.ChangeTag answered a malformed tag; requests run untagged", "err", err)
		})
		return r
	}
	return r.WithContext(ctx)
}

// fail answers err through the ErrorWriter.
func (h *Handler) fail(c *call, err error) {
	refusal.Write(c.w, c.r, h.acct.Authenticator(), h.errors, h.refusal(c, err), c.desc.Scope)
}

// refusal maps err for c's route through routeError and audits it unless
// it came before any credential was read; a contract break is logged at
// ERROR and answered auth_unavailable.
func (h *Handler) refusal(c *call, err error) access.Error {
	e, broken := routeError(err, c.spec.cer, c.desc.Codes)
	if broken {
		h.logBreak(c, err, e.Code)
		e = access.NewError(access.CodeUnavailable, "", err)
	}
	if !beforeCredential(c, err, e.Code) {
		h.auditFailure(c, err, e)
	}
	return e
}

// beforeCredential reports a refusal made before any credential was read,
// which the standard's rule 10.5 leaves to the app's request log: the
// cross-origin, method and plain refusals, a request carrying no
// credential, and on a public route a malformed request, whose credential
// is in the part it could not read.
func beforeCredential(c *call, err error, code access.Code) bool {
	switch code {
	case access.CodeCrossOrigin, access.CodeMethodNotAllowed, access.CodeHTTPSRequired, access.CodeAuthRequired:
		return true
	case access.CodeBadRequest, access.CodeBodyTooLarge:
		return c.desc.Class == ClassPublic && malformed(err)
	default:
		return false
	}
}

// malformed reports a refusal of the request's path value, query or body
// itself, before the route reads what it carries.
func malformed(err error) bool {
	_, refused := errors.AsType[*requestError](err)
	_, tooLarge := errors.AsType[*http.MaxBytesError](err)
	return refused || tooLarge || errors.Is(err, access.ErrPasskeyResponseTooLarge)
}

// logBreak logs an unmapped or unlisted err. An error carrying the
// request's own ended context is the client walking away, not a break:
// only r.Context().Err() tells it from account's own timeout.
func (h *Handler) logBreak(c *call, err error, code access.Code) {
	ctx := c.r.Context()
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		h.log().DebugContext(ctx, "accesshttp: request ended", "route", c.desc.Name, "err_class", errclass.Of(err))
		return
	}
	h.log().ErrorContext(ctx, "accesshttp: contract break", "route", c.desc.Name, "code", string(code), "err_class", errclass.Of(err))
}

// answer writes v as the route's success body.
func (c *call) answer(v any) { writeJSON(c.w, c.spec.success, v) }

// done answers the route's success with no body.
func (c *call) done() { c.w.WriteHeader(c.spec.success) }

// redirect sends the browser to location, the one answer of a redirect
// route, its refusals included.
func (c *call) redirect(location string) { redirect(c.w, c.spec.success, location) }
