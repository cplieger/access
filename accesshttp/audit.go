package accesshttp

import (
	"cmp"
	"context"
	"errors"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// emit hands the event, addressed, to Config.Audit.
func (h *Handler) emit(c *call, e access.AuditEvent) { //nolint:gocritic // hugeParam: one event, built per request
	if h.audit != nil {
		h.audit(c.r, addressed(c, e))
	}
}

// addressed is e with its kind prefixed with the route's audit prefix, or
// its name where it has none, and its address from the request's Client.
func addressed(c *call, e access.AuditEvent) access.AuditEvent { //nolint:gocritic // hugeParam: as emit
	e.Kind = cmp.Or(c.spec.audit, c.spec.name) + "." + e.Kind
	if ip := c.client.IP(); ip.IsValid() {
		e.IP = ip.String()
	}
	return e
}

// auditFailure emits a refusal and records it in the security log's
// refusal class: a rate limit only on its window's first refusal
// (ratelimit.RefusedError.First), so a burst writes one entry. Reason is
// the internal failure reason when account carried one (method_locked),
// else the answer's Reason, else its code without the prefix. A refused
// credential leaves no principal, so its method and key ID come from the
// *access.InvalidCredentialError, else from the method the public route's
// body attempts.
func (h *Handler) auditFailure(c *call, err error, e access.Error) { //nolint:gocritic // hugeParam: the answer just mapped
	kind, record := "failure", true
	if e.Code == access.CodeRateLimited {
		kind = "rate_limited"
		ref, ok := errors.AsType[*ratelimit.RefusedError](err)
		record = ok && ref.First
	}
	reason := failreason.Of(err)
	if reason == "" {
		reason = e.Reason
	}
	if reason == "" {
		reason = strings.TrimPrefix(string(e.Code), "auth_")
	}
	method, keyID := c.p.Method, c.p.KeyID
	if ice, ok := errors.AsType[*access.InvalidCredentialError](err); ok && method == "" {
		method, keyID = ice.Method, ice.KeyID
	}
	method = cmp.Or(method, c.spec.attempt)
	ev := access.AuditEvent{Kind: kind, Username: c.username, Method: method, Reason: reason, UserID: principalUser(c.p), SessionID: c.p.SessionID, KeyID: keyID}
	h.emit(c, ev)
	if !record {
		return
	}
	if err := h.acct.RecordRefusal(context.WithoutCancel(c.r.Context()), addressed(c, ev)); err != nil {
		h.log().WarnContext(c.r.Context(), "accesshttp: a refusal was not recorded in the security log", "route", c.desc.Name, "err_class", errclass.Of(err))
	}
}

// auditSuccess emits a sign-in or a step-up that account committed; u,
// when known, names the user.
func (h *Handler) auditSuccess(c *call, u *access.User, s access.Session) { //nolint:gocritic // hugeParam: account's committed session, read once
	e := access.AuditEvent{Kind: "success", Success: true, SessionID: s.ID, UserID: s.UserID, Method: s.AuthMethod}
	if u != nil {
		e.Username = u.Username
	}
	h.emit(c, e)
}

// auditWaiting reports an account a registration created that waits for
// approval, signed in nowhere.
func (h *Handler) auditWaiting(c *call, u *access.User) {
	h.emit(c, access.AuditEvent{Kind: "waiting", Username: u.Username, UserID: u.ID})
}

func principalUser(p access.Principal) int64 { //nolint:gocritic // hugeParam: the Principal Authenticate returned
	if p.User == nil {
		return 0
	}
	return p.User.ID
}
