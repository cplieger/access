package accesshttp

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/authline"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/core/errcode"
)

// The suffixes of an access.AuditEvent kind, after the route's audit name.
const (
	AuditFailure       = "failure"
	AuditRateLimited   = "rate_limited"
	AuditSuccess       = "success"
	AuditPending       = "pending"
	AuditCredentialSet = "credential_set" //nolint:gosec // G101: an event name, not a credential
	AuditWaiting       = "waiting"
)

// AuditKinds returns every access.AuditEvent kind a route can send, each
// once, in route order: the route's audit name, then a suffix its answer
// type admits. A refusal is failure, or rate_limited on a route that can
// answer it itself: AdmitCaller's rate_limited is failure, with that reason.
// A .well-known route sends none.
func AuditKinds() []string {
	var kinds []string
	for i := range specs {
		s := &specs[i]
		if s.wellKnown {
			continue
		}
		for _, suffix := range s.auditSuffixes() {
			if k := cmp.Or(s.audit, s.name) + "." + suffix; !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
	}
	return kinds
}

// auditSuffixes is every suffix s's events can carry.
func (s *routeSpec) auditSuffixes() []string {
	out := []string{AuditFailure}
	if slices.ContainsFunc(s.answers(), func(a answer) bool { return a.code == access.CodeRateLimited }) {
		out = append(out, AuditRateLimited)
	}
	switch s.response {
	case typeOf[SignInOutcome](), typeOf[RegistrationOutcome]():
		out = append(out, AuditSuccess, AuditPending)
	case typeOf[EnrolmentOutcome](), typeOf[SignedInResponse]():
		out = append(out, AuditSuccess)
	}
	if s.audit == auditStepUp || s.name == routeOIDCCallback {
		out = append(out, AuditSuccess)
	}
	// Only a sign-in replaces a temporary password; an enrolment or a
	// registration can leave the account waiting for approval.
	if s.audit == auditLogin && (s.response == typeOf[SignInOutcome]() || s.response == typeOf[EnrolmentOutcome]()) {
		out = append(out, AuditCredentialSet)
	}
	if s.response == typeOf[RegistrationOutcome]() || s.response == typeOf[EnrolmentOutcome]() {
		out = append(out, AuditWaiting)
	}
	return out
}

// emit logs e and hands it to Config.Audit.
func (h *Handler) emit(c *call, e access.AuditEvent) { h.emitSaid(c, e, e.Reason) }

// emitSaid is emit with another reason in the log than in the event: the words of an
// app's hook are the app's to hear, and may be anything.
func (h *Handler) emitSaid(c *call, e access.AuditEvent, logged string) {
	fill(c, &e)
	line := e
	line.Reason = logged
	authline.Report(c.r.Context(), h.log(), c.desc.Name, &line)
	h.tell(c, e)
}

// abandoned logs a call whose visitor has gone once a credential may have been read.
func (h *Handler) abandoned(c *call, err error) {
	e := access.AuditEvent{KeyID: c.p.KeyID}
	e.UserID, e.Username = c.whom(err)
	fill(c, &e)
	authline.Abandoned(c.r.Context(), h.log(), c.desc.Name, &e)
}

// emitCredential is emit for a session or an API key that is no good.
func (h *Handler) emitCredential(c *call, e access.AuditEvent) {
	fill(c, &e)
	authline.Credential(c.r.Context(), h.log(), c.desc.Name, &e)
	h.tell(c, e)
}

func (h *Handler) tell(c *call, e access.AuditEvent) {
	if h.audit != nil {
		h.audit(c.r, e)
	}
}

// fill prefixes e's kind with the route's audit prefix, or its name where it has
// none, and takes its address from the request's Client.
func fill(c *call, e *access.AuditEvent) {
	e.Kind = cmp.Or(c.spec.audit, c.spec.name) + "." + e.Kind
	if ip := c.client.IP(); ip.IsValid() {
		e.IP = ip.String()
	}
}

// auditFailure emits a refusal: Reason is the internal failure reason when
// account carried one (method_locked), else the answer's Reason, else its
// code without the prefix. A refused credential leaves no principal, so its
// method and key ID come from the *access.InvalidCredentialError.
func (h *Handler) auditFailure(c *call, err error, e access.Error) {
	kind := AuditFailure
	if e.Code == access.CodeRateLimited {
		kind = AuditRateLimited
	}
	h.auditRefusal(c, kind, err, e)
}

func (h *Handler) auditRefusal(c *call, kind string, err error, e access.Error) {
	ev := refusalEvent(c, kind, err, e)
	h.emit(c, ev)
}

// auditHook is auditRefusal for a refusal of the app's own hook.
func (h *Handler) auditHook(c *call, e access.Error) {
	h.emitSaid(c, refusalEvent(c, AuditFailure, e.Err, e), codeReason(e.Code))
}

func codeReason(c errcode.Code) string { return strings.TrimPrefix(string(c), "auth_") }

func refusalEvent(c *call, kind string, err error, e access.Error) access.AuditEvent {
	reason := failreason.Of(err)
	if reason == "" {
		reason = e.Reason
	}
	if reason == "" {
		reason = codeReason(e.Code)
	}
	method, keyID := c.p.Method, c.p.KeyID
	if ice, ok := errors.AsType[*access.InvalidCredentialError](err); ok && method == "" {
		method, keyID = ice.Method, ice.KeyID
	}
	ev := access.AuditEvent{Kind: kind, Method: method, Reason: reason, SessionID: c.p.SessionID, KeyID: keyID}
	ev.UserID, ev.Username = c.whom(err)
	ev.UnknownName = c.username != "" && failreason.User(err) == 0
	return ev
}

// whom is the account that err is about: where a name was typed the one that has it, and
// nobody when none has, else the caller's.
func (c *call) whom(err error) (id int64, name string) {
	id = failreason.User(err)
	switch {
	case id != 0:
		return id, c.username
	case c.username != "" || c.p.User == nil || c.p.User.ID == 0: // the one of Config.Bypass is nobody
		return 0, ""
	}
	return c.p.User.ID, c.p.User.Username
}

// auditSuccess emits a sign-in or a step-up that account committed; u,
// when known, names the user.
func (h *Handler) auditSuccess(c *call, u *access.User, s access.Session) {
	e := access.AuditEvent{Kind: AuditSuccess, Success: true, SessionID: s.ID, UserID: s.UserID, Method: s.AuthMethod}
	if u != nil {
		e.Username = u.Username
	}
	h.emit(c, e)
}

// auditWaiting reports an account a registration created that waits for
// approval, signed in nowhere.
func (h *Handler) auditWaiting(c *call, u *access.User) {
	h.emit(c, access.AuditEvent{Kind: AuditWaiting, Username: u.Username, UserID: u.ID})
}
