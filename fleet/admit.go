package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"

	"github.com/cplieger/access"
	"github.com/cplieger/access/fleet/internal/policy"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// bypassCredential is the bypass principal's credential: one fixed name,
// since every bypassed request runs as the one synthetic admin.
const bypassCredential = "bypass:admin"

// Admit decides r on a row with Access a: Anonymous on a Public row, with no
// credential read; else access's gate, whose class follows the kinds the row
// takes, then auth_key_required for a session the row does not take, Allow on
// a session-only row's Scope, and the recent sign-in the row's RecentAuth asks
// of all but a key. It admits session:<ID>, key:<ID> and bypass:admin, refuses
// a custom verifier's principal with the gate's code or else auth_forbidden,
// and names a refused session's Account-Hint but on accounts_unavailable
// (Unknown). A later httpwire refusal leaves an admitted key's use recorded.
func (g *Guard) Admit(r *http.Request, _ string, a httpwire.Access, _ bool) httpwire.Admission {
	row, ok := policy.RowOf(a)
	if !ok {
		return httpwire.Admitted(context.WithValue(r.Context(), publicKey{}, r), httpwire.Anonymous(), "")
	}
	ad := &admission{r: r, row: row, recent: a.RecentAuth}
	if passiveRead(r) {
		ad.row.Gate.Passive = true
	}
	h := http.Header{}
	g.gateFor(&ad.row.Gate).ServeHTTP(headerWriter(h), ad.request())
	switch e := ad.refusal; {
	case e == nil:
	case e.Code == access.CodeAccountsUnavailable:
		return httpwire.Unknown()
	default:
		return httpwire.Refuse(ad.refused, wireError(e), h.Get("WWW-Authenticate"))
	}
	return httpwire.Admitted(r.Context(), ad.admitted, ad.scheme)
}

// passiveRead reports whether r is a read its client marked as one it
// started on its own, with httpwire's HeaderPassive as the one value ?1,
// which the gate verifies without writing the session's activity, as on a
// Passive row; any other value or a repeated field leaves that to the row's
// own Passive.
func passiveRead(r *http.Request) bool {
	v := r.Header.Values(httpwire.HeaderPassive)
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(v) == 1 && v[0] == "?1"
}

func wireError(e *access.Error) *httpwire.Error {
	return &httpwire.Error{Code: errcode.Code(e.Code), Message: e.Detail, Reason: e.Reason, RetryAfter: e.RetryAfter}
}

// admission is one Admit call, carried on the gate request's context so
// the gate's Errors, Audit and row handler record into it, or one record
// of a refusal Refused makes on publicRow.
type admission struct {
	r        *http.Request // Admit's request, which Config.Audit gets
	refusal  *access.Error
	record   *access.Error // the refusal decide answers on publicRow
	scheme   string
	refused  httpwire.Principal
	admitted httpwire.Principal
	row      policy.Row
	recent   httpwire.Recency
}

type admissionKey struct{}

func admissionOf(r *http.Request) *admission {
	ad, _ := r.Context().Value(admissionKey{}).(*admission)
	return ad
}

// request is Admit's request as the gate sees it: a GET of the root, the
// one route of every gate a Guard builds.
func (ad *admission) request() *http.Request {
	c := ad.r.WithContext(context.WithValue(ad.r.Context(), admissionKey{}, ad))
	u := *c.URL
	u.Path, u.RawPath = "/", ""
	c.Method, c.URL = http.MethodGet, &u
	return c
}

// headerWriter is what the gate answers into: Admit reads only the
// challenge its refusal sets.
type headerWriter http.Header

func (h headerWriter) Header() http.Header       { return http.Header(h) }
func (headerWriter) Write(b []byte) (int, error) { return len(b), nil }
func (headerWriter) WriteHeader(int)             {}

// gateFor is the gate serving rt, built on first use.
func (g *Guard) gateFor(rt *gate.Route) *gate.Gate {
	if v, ok := g.gates.Load(*rt); ok {
		gt, _ := v.(*gate.Gate)
		return gt
	}
	cfg := gate.Config{Authenticator: g.authn, Errors: recordRefusal, Allow: g.allow, Audit: g.audit, Logger: g.cfg.Logger}
	gt, err := gate.New(cfg, []gate.Route{*rt}, map[string]http.Handler{rt.Name: http.HandlerFunc(g.decide)})
	if err != nil {
		panic("fleet: Admit: an Access httpwire.Derive refuses: " + err.Error())
	}
	v, _ := g.gates.LoadOrStore(*rt, gt)
	gt, _ = v.(*gate.Gate)
	return gt
}

func recordRefusal(_ http.ResponseWriter, r *http.Request, e access.Error) { //nolint:gocritic // hugeParam: access.ErrorWriter's signature
	admissionOf(r).refusal = &e
}

// audit hands Config.Audit each gate event with Admit's request, and keeps
// the principal a gate.forbidden event names for the refusal's hint.
func (g *Guard) audit(r *http.Request, e access.AuditEvent) { //nolint:gocritic // hugeParam: gate.Config.Audit's signature
	ad := admissionOf(r)
	if e.Kind == gate.KindForbidden {
		ad.refused = refusedOf(&e)
	}
	if g.cfg.Audit != nil {
		g.cfg.Audit(ad.r, e)
	}
}

// decide runs on a request the gate row admitted, and names the
// principal it refuses, since an outage gives no gate.forbidden event; on
// publicRow it answers the refusal Refused records.
func (g *Guard) decide(w http.ResponseWriter, r *http.Request) {
	ad := admissionOf(r)
	if ad.record != nil {
		refuse(w, r, *ad.record)
		return
	}
	p, _ := gate.Principal(r.Context())
	k := kindOf(&p)
	if e, refused := g.refusal(r.Context(), ad, &p, k); refused {
		ad.refused = k.principal(p.SessionID, p.KeyID, p.User.ID, nil)
		refuse(w, r, e)
		return
	}
	ad.admitted, ad.scheme = k.principal(p.SessionID, p.KeyID, p.User.ID, ext{p: clonePrincipal(&p), gate: r}), k.scheme()
}

// refuse answers e, a refusal of the principal the gate row admitted r
// for, through gate.Refuse, which hands Config.Audit its gate.forbidden
// event. An outage is answered with no event, as the gate answers a 503
// of its own (docs/gate.md, "The audit").
func refuse(w http.ResponseWriter, r *http.Request, e access.Error) { //nolint:gocritic // hugeParam: as gate.Refuse
	if e.Code == access.CodeAccountsUnavailable {
		recordRefusal(w, r, e)
		return
	}
	gate.Refuse(w, r, e)
}

// refusal is the refusal of p, admitted by the gate, in Admit's order.
func (g *Guard) refusal(ctx context.Context, ad *admission, p *access.Principal, k kind) (access.Error, bool) {
	row := &ad.row
	switch {
	case k == custom:
		return access.NewError(access.CodeForbidden, "", nil), true
	case k != key && !row.Sessions:
		return access.NewError(access.CodeKeyRequired, "", nil), true
	case row.Gate.Class == gate.Session && row.Scope != "" && !g.allow(*p, row.Scope):
		return access.NewError(access.CodeForbidden, "", nil), true
	case ad.recent == 0 || k == key:
		return access.Error{}, false
	}
	return g.stepUp(ctx, p, ad.recent == httpwire.RecentFullSignIn)
}

// stepUp is the refusal of p by the account service's recent sign-in
// check, or its recent full sign-in check when full is set.
func (g *Guard) stepUp(ctx context.Context, p *access.Principal, full bool) (access.Error, bool) {
	check := g.cfg.Accounts.RequireRecentAuth
	if full {
		check = g.cfg.Accounts.RequireRecentFullAuth
	}
	err := check(*p)
	if err == nil {
		return access.Error{}, false
	}
	e, mapped := access.ErrorFor(err)
	switch {
	case !mapped:
		g.log().ErrorContext(ctx, "fleet: the recent sign-in check failed", "err_class", fmt.Sprintf("%T", err))
		e = access.NewError(access.CodeAccountsUnavailable, "", err)
	case e.Code == access.CodeAccountsUnavailable:
		g.log().WarnContext(ctx, "fleet: the recent sign-in check is unavailable", "err_class", fmt.Sprintf("%T", err))
	}
	return e, true
}

// kind is how httpwire names an access principal.
type kind uint8

const (
	custom kind = iota // a custom verifier's, which no httpwire kind names
	session
	key
	bypass
)

func kindOf(p *access.Principal) kind {
	switch {
	case p.IsSession():
		return session
	case p.IsAPIKey():
		return key
	case p.Method == access.MethodBypass:
		return bypass
	}
	return custom
}

// refusedOf is the principal a gate.forbidden event names. The event's
// Method is empty for a session alone.
func refusedOf(e *access.AuditEvent) httpwire.Principal {
	k := custom
	switch {
	case e.Method == "" && e.SessionID != "":
		k = session
	case e.Method == access.MethodAPIKey:
		k = key
	case e.Method == access.MethodBypass:
		k = bypass
	}
	return k.principal(e.SessionID, e.KeyID, e.UserID, nil)
}

func (k kind) principal(sessionID string, keyID, userID int64, x any) httpwire.Principal {
	switch k {
	case session:
		return httpwire.SessionPrincipal("session:"+sessionID, hintOf(userID), x)
	case key:
		return httpwire.KeyPrincipal("key:"+strconv.FormatInt(keyID, 10), x)
	case bypass:
		return httpwire.SessionPrincipal(bypassCredential, hintOf(userID), x)
	case custom:
	}
	return httpwire.Principal{}
}

func (k kind) scheme() string {
	if k == key {
		return SchemeKey
	}
	return SchemeSession
}

// hintOf is the Account-Hint of the account with this user ID: 128 bits of
// its SHA-256, so every session of one account names one hint.
func hintOf(userID int64) string {
	sum := sha256.Sum256(strconv.AppendInt(nil, userID, 10))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}
