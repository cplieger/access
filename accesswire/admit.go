package accesswire

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/internal/plainkey"
	"github.com/cplieger/go/httpwire"
)

// Admit decides r on a row with Access a: Anonymous on a Public row, with no
// credential read; the setup code alone on a [SetupAccess] row; else access's gate, whose class follows the kinds the row
// takes, then auth_key_required for a session the row does not take, auth_https_required for a key sent in clear to a
// row that takes a secret or asks people for a recent sign-in, and that sign-in of all but a key. It admits session:<ID> and key:<ID> and refuses any other
// principal (access.Config.Bypass's included) with the gate's code or else
// auth_forbidden; a refused session's Account-Hint is named but on Unknown's
// accounts_unavailable. A later refusal leaves a key's use recorded.
//
// A call that holds its connection is registered with
// access.Authenticator.Hold: its context ends with the session or key, and
// when the user's or the key's rights change, with the cause Hold gives. Past
// access.Config.MaxHolds it is held_limit.
func (g *Guard) Admit(r *http.Request, name string, a httpwire.Access, holds bool) httpwire.Admission {
	if policy.IsSetup(a) {
		return g.admitSetup(r, name, holds)
	}
	row, ok := policy.RowOf(a)
	if !ok && a.TakesSecret && plainkey.Taken(g.authn, r) {
		// The HTTP port hands on what looks like an API key at home, to this row too.
		e, _ := access.ErrorFor(access.ErrSecretNeedsHTTPS)
		return httpwire.Refuse(httpwire.Anonymous(), wireError(&e), "")
	}
	if !ok {
		return httpwire.Admitted(context.WithValue(r.Context(), publicKey{}, r), httpwire.Anonymous(), "")
	}
	if passiveRead(r) {
		row.Gate.Passive = true
	}
	row.Gate.Name = cmp.Or(name, row.Gate.Name) // for the gate's log lines
	// A change to the caller can end a hold while it is being opened. A
	// browser's EventSource never comes back after a refusal, so the guard asks
	// again itself, a few times.
	var out httpwire.Admission
	for tries, ended := 3, true; ended && tries > 0; tries-- {
		out, ended = g.admit(&admission{r: r, row: row, recent: a.RecentAuth, secret: a.TakesSecret}, holds)
	}
	return out
}

// admit reads ad's caller and decides ad's row. ended reports a hold that a
// change ended before it began: whoever still has the right gets in on
// another reading.
func (g *Guard) admit(ad *admission, holds bool) (out httpwire.Admission, ended bool) {
	h := http.Header{}
	g.gateFor(&ad.row.Gate).ServeHTTP(headerWriter(h), ad.request())
	switch e := ad.refusal; {
	case e == nil:
	case e.Code == access.CodeAccountsUnavailable:
		return httpwire.Unknown(), false
	default:
		return httpwire.Refuse(ad.refused, wireError(e), h.Get("WWW-Authenticate")), false
	}
	if holds {
		return g.hold(ad)
	}
	return httpwire.Admitted(ad.r.Context(), ad.admitted, ad.scheme), false
}

// hold is the admission of a call the gate admitted that holds its
// connection. The place comes back when the call has ended.
func (g *Guard) hold(ad *admission) (out httpwire.Admission, ended bool) {
	x, _ := ad.admitted.Ext().(ext)
	held, p, release, err := g.authn.Hold(ad.r.Context(), x.p, func(p access.Principal) error {
		if right := ad.row.Gate.Right; right != "" && !p.May(right) {
			return errRightGone
		}
		return nil
	})
	if err == nil {
		x.p = p
		return httpwire.Admitted(held, kindOf(&p).principal(p.SessionID, p.KeyID, p.User.ID, x), ad.scheme).OnEnd(release), false
	}
	e, mapped := access.ErrorFor(err)
	switch {
	case errors.Is(err, errRightGone):
		e = access.RightRequired(ad.row.Gate.Right, err)
	case e.Code == access.CodeHeldLimit:
		return httpwire.Refuse(ad.admitted, wireError(&e), ""), false
	case !mapped || e.Code == access.CodeAccountsUnavailable: // the client asks again
		if ctx := ad.r.Context(); mapped && ctx.Err() == nil {
			g.log().WarnContext(ctx, "access.hold.unavailable", "route", ad.row.Gate.Name, "code", e.Code, "error_type", fmt.Sprintf("%T", err))
		}
		return httpwire.Unknown(), !mapped && errors.Is(err, access.ErrHoldEnded)
	}
	refuseAdmitted(x, e)
	h := http.Header{}
	g.authn.Challenge(h, e)
	return httpwire.Refuse(ad.admitted, wireError(&e), h.Get("WWW-Authenticate")), false
}

var errRightGone = errors.New("accesswire: the right was taken away")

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
	return &httpwire.Error{Code: e.Code, Message: e.Detail, Reason: e.Reason, RetryAfter: e.RetryAfter}
}

// admission is one Admit call, carried on the gate request's context so
// the gate's Errors, Audit and row handler record into it, or a scratch one
// refuseAdmitted records a later refusal into.
type admission struct {
	r        *http.Request // Admit's request, which Config.Audit gets
	refusal  *access.Error
	scheme   string
	refused  httpwire.Principal
	admitted httpwire.Principal
	row      policy.Row
	recent   httpwire.Recency
	secret   bool // the row's request can hold a secret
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
	cfg := gate.Config{Authenticator: g.authn, Errors: recordRefusal, Audit: g.audit, Logger: g.cfg.Logger}
	gt, err := gate.New(cfg, []gate.Route{*rt}, map[string]http.Handler{rt.Name: http.HandlerFunc(g.decide)})
	if err != nil {
		panic("accesswire: Admit: an Access httpwire.Derive refuses: " + err.Error())
	}
	v, _ := g.gates.LoadOrStore(*rt, gt)
	gt, _ = v.(*gate.Gate)
	return gt
}

func recordRefusal(_ http.ResponseWriter, r *http.Request, e access.Error) {
	admissionOf(r).refusal = &e
}

// audit hands Config.Audit each gate event with Admit's request, and keeps
// the principal a gate.forbidden event names for the refusal's hint.
func (g *Guard) audit(r *http.Request, e access.AuditEvent) {
	ad := admissionOf(r)
	if e.Kind == gate.KindForbidden {
		ad.refused = refusedOf(&e)
	}
	if g.cfg.Audit != nil {
		g.cfg.Audit(ad.r, e)
	}
}

// decide runs on a request the gate row admitted: it refuses the principal
// in Admit's order, else records it as admitted.
func (g *Guard) decide(w http.ResponseWriter, r *http.Request) {
	ad := admissionOf(r)
	p, _ := gate.Principal(r.Context())
	k := kindOf(&p)
	if e, refused := g.refusal(r.Context(), ad, &p, k); refused {
		refuse(w, r, e)
		return
	}
	ad.admitted, ad.scheme = k.principal(p.SessionID, p.KeyID, p.User.ID, ext{p: clonePrincipal(&p), gate: r, guard: g}), k.scheme()
}

// refuse answers e, a refusal of the principal the gate row admitted r
// for, through gate.Refuse, which hands Config.Audit its gate.forbidden
// event. An outage is answered with no event, as the gate answers a 503
// of its own (docs/gate.md, "The audit").
func refuse(w http.ResponseWriter, r *http.Request, e access.Error) {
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
	case k == key && ad.secret && !p.Secure:
		return access.ErrorFor(access.ErrSecretNeedsHTTPS)
	case k == key && ad.recent != 0 && !p.Secure:
		return access.ErrorFor(access.ErrHTTPSRequired)
	case ad.recent == 0 || k == key:
		return access.Error{}, false
	}
	return g.stepUp(ctx, p, ad.recent == httpwire.RecentFullSignIn)
}

// stepUp is the refusal of p by the account service's recent sign-in
// check, or its recent full sign-in check when full is set.
func (g *Guard) stepUp(ctx context.Context, p *access.Principal, full bool) (access.Error, bool) {
	err := g.recentAuth(p, full)
	if err == nil {
		return access.Error{}, false
	}
	e, mapped := access.ErrorFor(err)
	switch {
	case !mapped:
		g.log().ErrorContext(ctx, "access.recent_sign_in.failed", "error_type", fmt.Sprintf("%T", err))
		e = access.NewError(access.CodeAccountsUnavailable, "", err)
	case e.Code == access.CodeAccountsUnavailable:
		g.log().WarnContext(ctx, "access.recent_sign_in.unavailable", "error_type", fmt.Sprintf("%T", err))
	}
	return e, true
}

func (g *Guard) recentAuth(p *access.Principal, full bool) error {
	if full {
		return g.cfg.Accounts.RequireRecentFullAuth(*p)
	}
	return g.cfg.Accounts.RequireRecentAuth(*p)
}

// kind is how httpwire names an access principal.
type kind uint8

const (
	custom kind = iota // any but a session or a key, which the Guard refuses
	session
	key
)

func kindOf(p *access.Principal) kind {
	switch {
	case p.IsSession():
		return session
	case p.IsAPIKey():
		return key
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
	}
	return k.principal(e.SessionID, e.KeyID, e.UserID, nil)
}

func (k kind) principal(sessionID string, keyID, userID int64, x any) httpwire.Principal {
	switch k {
	case session:
		return httpwire.SessionPrincipal("session:"+sessionID, hintOf(userID), x)
	case key:
		return httpwire.KeyPrincipal(keyCredential(keyID), x)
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
