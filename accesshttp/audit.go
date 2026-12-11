package accesshttp

import (
	"cmp"
	"errors"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
)

// The refusal event kinds, after the route's audit prefix.
const (
	kindFailure     = "failure"
	kindRateLimited = "rate_limited"
)

// emit prefixes the event's kind with the route's audit prefix, or its
// name where it has none, fills its address from the request's Client and
// hands it to Config.Audit.
func (h *Handler) emit(c *call, e access.AuditEvent) { //nolint:gocritic // hugeParam: one event, built per request
	if h.audit == nil {
		return
	}
	e.Kind = cmp.Or(c.spec.audit, c.spec.name) + "." + e.Kind
	if ip := c.client.IP(); ip.IsValid() {
		e.IP = ip.String()
	}
	h.audit(c.r, e)
}

// auditFailure emits a refusal: Reason is the internal failure reason when
// account carried one (method_locked), else the answer's Reason, else its
// code without the prefix. A refused credential leaves no principal, so its
// method and key ID come from the *access.InvalidCredentialError.
func (h *Handler) auditFailure(c *call, err error, e access.Error) { //nolint:gocritic // hugeParam: the answer just mapped
	kind := kindFailure
	if e.Code == access.CodeRateLimited {
		kind = kindRateLimited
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
	h.emit(c, access.AuditEvent{Kind: kind, Username: c.username, Method: method, Reason: reason, UserID: principalUser(c.p), SessionID: c.p.SessionID, KeyID: keyID})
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
