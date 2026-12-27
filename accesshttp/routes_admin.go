package accesshttp

import (
	"strings"
	"time"

	"github.com/cplieger/access/account"
)

func serveAdminUserCreate(h *Handler, c *call) error {
	req, err := decodeJSON[NewUserRequest](c.w, c.r)
	if err != nil {
		return err
	}
	u, err := h.acct.CreateUser(c.r.Context(), account.As(c.p), account.NewUser{Username: req.Username, Role: req.Role})
	if err != nil {
		return err
	}
	c.answer(userView(u))
	return nil
}

// serveAdminUsers lists the users with their key lineage and methods,
// which only this list carries.
func serveAdminUsers(h *Handler, c *call) error {
	q := queryOf[AdminUsersQuery](c)
	users, err := h.acct.Users(c.r.Context(), c.p, account.UserFilter{AttributedToKey: q.Key})
	if err != nil {
		return err
	}
	views := make([]UserView, len(users))
	for i := range users {
		views[i] = listedUserView(&users[i])
	}
	c.answer(views)
	return nil
}

func serveAdminUserUpdate(h *Handler, c *call) error {
	req, err := decodeJSON[UserUpdateRequest](c.w, c.r)
	if err != nil {
		return err
	}
	u, err := h.acct.UpdateUser(c.r.Context(), c.p, c.id, account.UserChange{Role: req.Role, Enabled: req.Enabled})
	if err != nil {
		return err
	}
	c.answer(userView(u))
	return nil
}

// serveAdminOwner sets a user's owner flag.
func serveAdminOwner(h *Handler, c *call) error {
	req, err := decodeJSON[OwnerRequest](c.w, c.r)
	if err != nil {
		return err
	}
	u, err := h.acct.SetOwner(c.r.Context(), account.As(c.p), c.id, req.Owner)
	if err != nil {
		return err
	}
	c.answer(userView(u))
	return nil
}

// serveAdminSSOReadiness reads what a change of the SSO mode would do; a
// state refusal is the body's, as authAdminSSOApply would answer it.
func serveAdminSSOReadiness(h *Handler, c *call) error {
	mode, ok := account.ParseSSOMode(queryOf[SSOReadinessQuery](c).Mode)
	if !ok {
		return account.ErrUnknownSSOMode
	}
	rd, err := h.acct.SSOReadiness(c.r.Context(), account.As(c.p), mode)
	if err != nil {
		return err
	}
	v := Readiness{
		LockedOut: rd.LockedOut, MethodsMadeDormant: rd.MethodsMadeDormant, MethodsRestored: rd.MethodsRestored,
		TemporaryPasswordsWithdrawn: rd.TemporaryPasswordsWithdrawn,
	}
	if rd.Refusal != nil {
		e, broken := routeError(rd.Refusal, ceremonyNone, c.desc.Codes)
		if broken {
			return rd.Refusal
		}
		v.Refusal = &ReadinessRefusal{Code: e.Code, Reason: e.Reason}
	}
	c.answer(v)
	return nil
}

// serveAdminSSOApply changes the stored SSO mode.
func serveAdminSSOApply(h *Handler, c *call) error {
	req, err := decodeJSON[SSORequest](c.w, c.r)
	if err != nil {
		return err
	}
	mode, ok := account.ParseSSOMode(req.Mode)
	if !ok {
		return account.ErrUnknownSSOMode
	}
	if err := h.acct.ApplySSO(c.r.Context(), account.As(c.p), mode); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveAdminUserDelete(h *Handler, c *call) error {
	if err := h.acct.DeleteUser(c.r.Context(), c.p, c.id); err != nil {
		return err
	}
	c.done()
	return nil
}

// serveAdminOIDCUnlink removes a user's identity-provider link.
func serveAdminOIDCUnlink(h *Handler, c *call) error {
	if err := h.acct.AdminUnlinkOIDC(c.r.Context(), account.As(c.p), c.id); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveAdminInvite(h *Handler, c *call) error {
	req, err := decodeJSON[InviteRequest](c.w, c.r)
	if err != nil {
		return err
	}
	it, err := h.acct.CreateInvite(c.r.Context(), c.p, account.NewUser{Username: req.Username, Role: req.Role}, units(req.Hours, time.Hour))
	if err != nil {
		return err
	}
	writeToken(c, it)
	return nil
}

func serveAdminKeys(h *Handler, c *call) error {
	keys, err := h.acct.AllAPIKeys(c.r.Context(), account.As(c.p))
	if err != nil {
		return err
	}
	views, now := make([]KeyView, len(keys)), time.Now()
	for i := range keys {
		views[i] = keyView(&keys[i].Key, keys[i].Username, now)
	}
	c.answer(views)
	return nil
}

func serveAdminKeyRevoke(h *Handler, c *call) error {
	if err := h.acct.RevokeAnyAPIKey(c.r.Context(), account.As(c.p), c.id); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveAdminUserSessions(h *Handler, c *call) error {
	sessions, err := h.acct.UserSessions(c.r.Context(), account.As(c.p), c.id)
	if err != nil {
		return err
	}
	timeouts := h.acct.Authenticator().Timeouts()
	views := make([]SessionView, len(sessions))
	for i := range sessions {
		views[i] = sessionView(&sessions[i], timeouts, c.p.SessionID)
	}
	c.answer(views)
	return nil
}

func serveAdminUserSessionsRevoke(h *Handler, c *call) error {
	n, err := h.acct.RevokeUserSessions(c.r.Context(), account.As(c.p), c.id, "")
	if err != nil {
		return err
	}
	c.answer(SessionsEndedResponse{Ended: n})
	return nil
}

func serveAdminUserSessionRevoke(h *Handler, c *call) error {
	if _, err := h.acct.RevokeUserSessions(c.r.Context(), account.As(c.p), c.id, c.sessionID); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveAdminUserPasskeys(h *Handler, c *call) error {
	passkeys, err := h.acct.UserPasskeys(c.r.Context(), account.As(c.p), c.id)
	if err != nil {
		return err
	}
	views := make([]PasskeyView, len(passkeys))
	for i := range passkeys {
		views[i] = passkeyView(&passkeys[i])
	}
	c.answer(views)
	return nil
}

func serveAdminUserPasskeyRemove(h *Handler, c *call) error {
	if err := h.acct.RemoveUserPasskey(c.r.Context(), account.As(c.p), c.id, c.item); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveAdminTokens(h *Handler, c *call) error {
	tokens, err := h.acct.Tokens(c.r.Context(), c.p)
	if err != nil {
		return err
	}
	views := make([]TokenView, len(tokens))
	for i := range tokens {
		views[i] = tokenView(&tokens[i])
	}
	c.answer(views)
	return nil
}

// serveAdminSecurityLog reads one security-log page. An empty kinds value
// is every kind; a non-empty one is split on ",", so an empty element
// reaches account as an empty kind, which it refuses.
func serveAdminSecurityLog(h *Handler, c *call) error {
	q := queryOf[AdminSecurityLogQuery](c)
	f := account.LogFilter{
		UserID: q.User, ActorUserID: q.Actor, ActorKeyID: q.ActorKey,
		AfterSeq: uint64(q.After), BeforeSeq: uint64(q.Before), //nolint:gosec // G115: the query decode admits only positive int64s, which a uint64 holds
		// Clamped before narrowing: on a 32-bit int an oversized limit would
		// wrap into a valid one, and account refuses MaxLogPage+1 as it is.
		Limit:       int(min(q.Limit, account.MaxLogPage+1)),
		OldestFirst: q.OldestFirst,
	}
	if q.Kinds != "" {
		for k := range strings.SplitSeq(q.Kinds, ",") {
			f.Kinds = append(f.Kinds, account.EventKind(k))
		}
	}
	page, err := h.acct.SecurityLog(c.r.Context(), c.p, f)
	if err != nil {
		return err
	}
	c.answer(securityLogView(&page))
	return nil
}

// writeToken answers a minted invite token, its expiry the one
// account stored.
func writeToken(c *call, it account.IssuedToken) {
	c.answer(TokenResponse{ExpiresAt: it.ExpiresAt, Token: it.Plaintext.Reveal()})
}
