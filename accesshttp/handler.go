package accesshttp

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admission"
	"github.com/cplieger/access/internal/bearer"
	"github.com/cplieger/access/internal/crossorigin"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/plainkey"
	"github.com/cplieger/access/internal/refusal"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/urlform"
)

// The transport's own refusals.
var (
	errMethodNotAllowed = errors.New("accesshttp: method not allowed")
	errCrossOrigin      = errors.New("accesshttp: cross-origin request refused")
)

// errNilRefusal stands for a hook's nil *access.Error returned as an error.
var errNilRefusal = errors.New("accesshttp: the app's hook returned a nil *access.Error")

// serveFunc is one route's handler, run after the guard, the path value
// and the query decode; it writes its success and returns its refusal.
type serveFunc func(h *Handler, c *call) error

// call is one request on one route.
type call struct {
	w        http.ResponseWriter
	r        *http.Request
	spec     *routeSpec
	desc     *Descriptor
	query    reflect.Value // the decoded Query struct; invalid when the route has none
	hexID    string        // pathSession, pathBrowser, pathInvite
	username string        // the canonical username the audit names; "" when refused
	client   account.Client
	p        access.Principal
	id       int64 // pathInt
}

// queryOf is c's decoded Query. T must be its route's Query type: another
// panics, as a route's spec and handler disagreeing must.
func queryOf[T any](c *call) T {
	var q T
	reflect.ValueOf(&q).Elem().Set(c.query)
	return q
}

// mount wraps s.serve with Cache-Control: no-store on every response,
// then the plain refusal on every route but State, then the method check,
// then, on an unsafe method, its own cross-origin check, so the route does
// not rely on the app's and the transport is decided first (the standard's
// rule 5.1), and on a passkey begin samePage. It resolves the client once on
// entry, so the guard, account's Client, the audit event and the
// ErrorWriter read one answer.
func (h *Handler) mount(s *routeSpec, d *Descriptor) http.Handler {
	var next http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serve(&call{w: w, r: r, spec: s, desc: d, client: h.client(r)})
	})
	if s.response == ceremonyResponse {
		next = h.samePage(next, s, d)
	}
	if s.method != http.MethodGet {
		next = crossorigin.Guard(next, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.fail(&call{w: w, r: r, spec: s, desc: d, client: h.client(r)}, errCrossOrigin)
		}), h.acct.Origins, d.Class != ClassPublic)
	}
	next = h.methodChecked(next, s, d)
	if !s.plainOK {
		next = h.securedOnly(next, s, d)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, _ = h.acct.Authenticator().ResolveClient(r)
		w.Header().Set("Cache-Control", "no-store")
		if s.wellKnown {
			// Outside both prefixes, an app's API middleware may not wrap it
			// (the standard's rules 11.1 and 11.5).
			w.Header().Set("Content-Security-Policy", apiCSP)
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		next.ServeHTTP(w, r)
	})
}

// ceremonyResponse is a passkey begin's answer type.
var ceremonyResponse = typeOf[CeremonyResponse]()

// samePage refuses a passkey begin whose Origin header names a page other
// than the request's page origin, the one account binds its ceremony to
// (account.Client.Origin), as auth_cross_origin: such a page could never
// finish the ceremony, and must not replace one pending for the request's
// own page. A begin with no Origin header binds to the page origin alone.
func (h *Handler) samePage(next http.Handler, s *routeSpec, d *Descriptor) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sent, ok := r.Header["Origin"]; ok {
			c := h.client(r)
			if len(sent) != 1 {
				h.fail(&call{w: w, r: r, spec: s, desc: d, client: c}, errCrossOrigin)
				return
			}
			if o, err := urlform.ParseOrigin(sent[0]); err != nil || o != c.Origin {
				h.fail(&call{w: w, r: r, spec: s, desc: d, client: c}, errCrossOrigin)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// apiCSP is the standard's rule 11.1 policy for an API answer.
const apiCSP = "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'"

// methodChecked answers a method s does not serve 405 method_not_allowed
// with Allow (RFC 9110 sec. 15.5.6): s's own methods, or every method of
// its path where ByPath dispatched the request.
func (h *Handler) methodChecked(next http.Handler, s *routeSpec, d *Descriptor) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.serves(r.Method) {
			allow, ok := r.Context().Value(allowKey{}).(string)
			if !ok {
				allow = strings.Join(s.allow(), ", ")
			}
			w.Header().Set("Allow", allow)
			h.fail(&call{w: w, r: r, spec: s, desc: d, client: h.client(r)}, errMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// securedOnly answers a plain request before anything else reads it, the Admit hook
// included, but for an API key of the home network (access.Config.PlainKeys) on a route
// for API keys alone.
func (h *Handler) securedOnly(next http.Handler, s *routeSpec, d *Descriptor) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d.Class == ClassKey && s.serves(r.Method) && plainkey.Taken(h.acct.Authenticator(), r) {
			next.ServeHTTP(w, r)
			return
		}
		if err := admission.Plain(h.acct.Authenticator(), r); err != nil {
			h.fail(&call{w: w, r: r, spec: s, desc: d, client: h.client(r)}, &authnError{err: err})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) serve(c *call) {
	if err := h.prepare(c); err != nil {
		h.fail(c, err)
		return
	}
	if !c.spec.wellKnown { // it reads no credential
		h.presented(&c.client, c.r)
	}
	if err := c.spec.serve(h, c); err != nil {
		h.fail(c, err)
	}
}

// prepare refuses a secure request carrying the session cookie beside a
// Bearer credential on every route, since presented reads that cookie on
// every route but the well-known ones (the standard's rule 3.7), then runs
// the Admit hook, the class guard and, for the caller it admitted, the
// AdmitCaller hook, records a key's use, which a key over the app's budget
// never reaches, then parses the path value and the query.
func (h *Handler) prepare(c *call) error {
	session := h.acct.Authenticator().Cookie()
	if c.client.Secure && bearer.Mixed(c.r, session.CookieName()) {
		return access.ErrMixedCredentials
	}
	if h.hook != nil {
		if err := h.hook(c.r, c.desc.Name); err != nil {
			return &hookError{err: err, codes: h.hookCodes}
		}
	}
	r, p, guardErr := h.guard(c.r, c.desc)
	c.r, c.p = r, p
	if p.IsSession() {
		h.speaksFor(c, p.User, false)
	}
	if guardErr != nil {
		return guardErr
	}
	if c.desc.Class != ClassPublic {
		if err := h.admitCaller(c); err != nil {
			return err
		}
		if err := h.acct.Authenticator().RecordUse(c.r.Context(), c.p); err != nil {
			return &authnError{err: err}
		}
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

// admitCaller asks the AdmitCaller hook about c's caller.
func (h *Handler) admitCaller(c *call) error {
	if h.caller == nil {
		return nil
	}
	if err := h.caller(c.r, c.desc.Name, c.p); err != nil {
		return &hookError{err: err, codes: h.callCodes, known: true}
	}
	return nil
}

// speaksFor tells the app whose account c's answer speaks for, nil for
// nobody's, and whether this request changed who that is.
func (h *Handler) speaksFor(c *call, u *access.User, changed bool) {
	if h.answering != nil {
		h.answering(c.r, u, changed)
	}
}

// fail answers err through the ErrorWriter.
func (h *Handler) fail(c *call, err error) {
	refusal.Write(c.w, c.r, h.acct.Authenticator(), h.errors, h.refusal(c, err))
}

// refusal answers a refusal of Admit, AdmitCaller or account.Config.FirstOwner by
// hookRefusal against the codes that hook declared, and an admission error by
// admission.Answer, as the gate does. Any other err maps for c's route
// through routeError and is audited unless it came before any credential
// was read, the client has gone, or it is an outage, which the standard's rule
// 12.2 counts as no failed sign-in and which is logged at WARN; a contract break
// is logged at ERROR, audited, and answered accounts_unavailable.
func (h *Handler) refusal(c *call, err error) access.Error {
	if he, ok := errors.AsType[*hookError](err); ok {
		return h.refusedByHook(c, he)
	}
	if oe, ok := errors.AsType[*account.OwnerError](err); ok {
		return h.hookRefusal(c, oe.Err, h.acct.OwnerCodes())
	}
	if ae, ok := errors.AsType[*authnError](err); ok {
		rf := admission.Answer(c.r, h.log(), "accesshttp", c.desc.Name, ae.err)
		if rf.Audit {
			h.emitCredential(c, access.AuditEvent{Kind: AuditFailure, Method: rf.Method, Reason: rf.Reason, KeyID: rf.KeyID})
		}
		return rf.Error
	}
	return h.refusedByRoute(c, err)
}

// refusedByHook is refusal for the app's own hook.
func (h *Handler) refusedByHook(c *call, he *hookError) access.Error {
	if h.requestEnded(c, he.err) {
		if he.known {
			h.abandoned(c, he.err)
		}
		return access.NewError(access.CodeAccountsUnavailable, "", he)
	}
	e := h.hookRefusal(c, he.err, he.codes)
	if he.known {
		h.auditHook(c, e)
	}
	return e
}

// refusedByRoute is refusal for what the route itself answered.
func (h *Handler) refusedByRoute(c *call, err error) access.Error {
	e, broken := routeError(err, c.spec.cer, c.desc.Codes)
	outage := !broken && e.Code == access.CodeAccountsUnavailable
	gone := h.requestEnded(c, err)
	switch {
	case broken:
		if !gone {
			h.log().ErrorContext(c.r.Context(), "access.request.error_unknown", "route", c.desc.Name, "code", string(e.Code), "error_type", errclass.Of(err), "detail", "an error that this route does not know; report it")
		}
		e = access.NewError(access.CodeAccountsUnavailable, "", err)
	case outage && !gone:
		h.log().WarnContext(c.r.Context(), "access.request.unavailable", "route", c.desc.Name, "error_type", errclass.Of(err))
	}
	if !broken {
		e.Fields = fieldsOf(err, c.spec)
	}
	switch {
	case beforeCredential(c, err, e.Code):
	case gone:
		h.abandoned(c, err)
	case !outage:
		h.auditFailure(c, err, e)
	}
	return e
}

// beforeCredential reports a refusal made before any credential was read,
// which the standard's rule 10.5 leaves to the app's request log: the
// cross-origin, method and plain refusals, a request carrying no
// credential or more than one, and on a public route a malformed request, whose credential
// is in the part it could not read, and every refusal of a route reading
// none. A hook's refusal never reaches it: hookError.known decides there.
func beforeCredential(c *call, err error, code errcode.Code) bool {
	if c.spec.wellKnown {
		return true
	}
	switch code {
	case access.CodeCrossOrigin, access.CodeMethodNotAllowed, access.CodeHTTPSRequired, access.CodeAuthRequired, access.CodeMixedCredentials:
		return true
	case access.CodeBadBody, access.CodeInvalidBody, access.CodeBadQuery, access.CodeUnsupportedMediaType, access.CodeNotFound, access.CodeBodyTooLarge:
		return c.desc.Class == ClassPublic && malformed(err)
	default:
		return false
	}
}

// hookError is a hook's refusal, which refusal answers by hookRefusal
// alone, and the Err that answer carries: its text is fixed, since a
// hook's error may quote the request, and its chain is the hook's, for
// errors.Is and errors.As. codes are the codes that hook declared, and known
// is set once a credential was read, so that the refusal is audited.
type hookError struct {
	err   error
	codes []errcode.Code
	known bool
}

func (*hookError) Error() string { return "accesshttp: the app's hook refused the request" }

func (e *hookError) Unwrap() error { return e.err }

// hookRefusal answers a hook's err: an *access.Error on its chain with a
// code declared lists, with access's status and detail for a code access
// has and the hook's own Status (400 to 599) and Detail otherwise. Any
// other err answers internal_error, logged at ERROR.
func (h *Handler) hookRefusal(c *call, err error, declared []errcode.Code) access.Error {
	ae, ok := errors.AsType[*access.Error](err)
	if ok && ae == nil { // its own methods would panic on it
		err, ok = errNilRefusal, false
	}
	cause := &hookError{err: err}
	switch {
	case !ok || !slices.Contains(declared, ae.Code):
	case access.StatusOf(ae.Code) != 0:
		e := access.NewError(ae.Code, ae.Reason, cause)
		if ae.Code == access.CodeRightRequired && ae.Right != "" {
			e = access.RightRequired(ae.Right, cause)
		}
		if ae.RetryAfter > 0 {
			e.RetryAfter = ae.RetryAfter
		}
		e.Fields = ae.Fields
		return e
	case ae.Status >= 400 && ae.Status <= 599:
		return access.Error{Status: ae.Status, Code: ae.Code, Detail: ae.Detail, Reason: ae.Reason, RetryAfter: ae.RetryAfter, Fields: ae.Fields, Err: cause}
	}
	h.log().ErrorContext(c.r.Context(), "access.hook.code_unknown", "route", c.desc.Name, "error_type", errclass.Of(err), "detail", "the app's hook refused with a code it did not declare, so the answer is internal_error")
	return access.NewError(access.CodeInternalError, "", cause)
}

// malformed reports a refusal of the request's path value, query or body
// itself, before the route reads what it carries.
func malformed(err error) bool {
	_, refused := errors.AsType[*requestError](err)
	_, tooLarge := errors.AsType[*http.MaxBytesError](err)
	return refused || tooLarge || errors.Is(err, access.ErrPasskeyResponseTooLarge)
}

// requestEnded reports, and logs, an error that carries the request's own ended
// context: the client has walked away, which refuses nobody and breaks nothing.
// Only r.Context().Err() tells it from account's own timeout.
func (h *Handler) requestEnded(c *call, err error) bool {
	ctx := c.r.Context()
	ctxErr := ctx.Err()
	if ctxErr == nil || !errors.Is(err, ctxErr) {
		return false
	}
	h.log().DebugContext(ctx, "access.request.ended", "route", c.desc.Name, "error_type", errclass.Of(err))
	return true
}

// answer writes v as the route's success body, or only its headers to a
// HEAD request (RFC 9110 §9.3.2).
func (c *call) answer(v any) {
	if c.r.Method == http.MethodHead {
		c.w.Header().Set("Content-Type", "application/json")
		c.w.WriteHeader(c.spec.success)
		return
	}
	writeJSON(c.w, c.spec.success, v)
}

// created names the item a create made by Location, the URI its other
// routes act on: the route's own path and the item's ID (RFC 9110 §15.3.2).
func (c *call) created(id string) { c.w.Header().Set("Location", c.desc.Path+"/"+id) }

// done answers the route's success with no body.
func (c *call) done() { c.w.WriteHeader(c.spec.success) }

// redirect sends the browser to location, the one answer of a redirect
// route, its refusals included.
func (c *call) redirect(location string) { redirect(c.w, c.spec.success, location) }
