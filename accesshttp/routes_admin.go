package accesshttp

import (
	"cmp"
	"strconv"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/jsonx"
)

func serveAdminUserCreate(h *Handler, c *call) error {
	req, err := decodeJSON[NewUserRequest](c.w, c.r)
	if err != nil {
		return err
	}
	u, err := h.acct.CreateUser(c.r.Context(), account.As(c.p), account.NewUser{Username: req.Username, Rights: req.Rights})
	if err != nil {
		return err
	}
	c.created(strconv.FormatInt(u.ID, 10))
	c.answer(userView(h.acct.Rights(), u))
	return nil
}

// serveRights answers the app's list of rights.
func serveRights(h *Handler, c *call) error {
	c.answer(append([]account.Right{}, h.acct.Rights()...))
	return nil
}

// serveAdminUsers lists the users with the way they came and their methods,
// which only this list carries.
func serveAdminUsers(h *Handler, c *call) error {
	users, err := h.acct.Users(c.r.Context(), c.p)
	if err != nil {
		return err
	}
	app, views := h.acct.Rights(), make([]UserView, len(users))
	for i := range users {
		views[i] = listedUserView(app, &users[i], c.p.User.ID)
	}
	c.answer(views)
	return nil
}

func serveAdminUserUpdate(h *Handler, c *call) error {
	req, err := decodeJSON[UserUpdateRequest](c.w, c.r)
	if err != nil {
		return err
	}
	u, err := h.acct.UpdateUser(c.r.Context(), c.p, c.id, account.UserChange{Rights: req.Rights, Enabled: req.Enabled, Username: req.Username})
	if err != nil {
		return err
	}
	c.answer(userView(h.acct.Rights(), u))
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
	c.answer(userView(h.acct.Rights(), u))
	return nil
}

func serveAdminTemporaryPassword(h *Handler, c *call) error {
	req, err := decodeJSON[TemporaryPasswordRequest](c.w, c.r)
	if err != nil {
		return err
	}
	iss, err := h.acct.GiveTemporaryPassword(c.r.Context(), c.p, c.id, req.KeepKeys)
	if err != nil {
		return err
	}
	c.answer(TemporaryPasswordResponse{TemporaryPassword: iss.Password.Reveal(), ExpiresAt: iss.ExpiresAt})
	return nil
}

func serveAdminUserFactors(h *Handler, c *call) error {
	has, err := h.acct.Factors(c.r.Context(), c.p, c.id)
	if err != nil {
		return err
	}
	out := FactorsView{TOTP: has.TOTP, RecoveryCode: has.RecoveryCode, Passkeys: make([]HeldPasskeyView, len(has.Passkeys))}
	for i := range has.Passkeys {
		k := &has.Passkeys[i]
		out.Passkeys[i] = HeldPasskeyView{ID: Number(k.ID), Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
	}
	c.answer(out)
	return nil
}

func serveAdminFactorsRemove(h *Handler, c *call) error {
	req, err := decodeJSON[LostRequest](c.w, c.r)
	if err != nil {
		return err
	}
	lost := account.Lost{TOTP: req.TOTP, RecoveryCode: req.RecoveryCode, KeepKeys: req.KeepKeys}
	for _, id := range req.Passkeys {
		lost.Passkeys = append(lost.Passkeys, int64(id))
	}
	back, err := h.acct.RemoveFactors(c.r.Context(), c.p, c.id, lost)
	if err != nil {
		return err
	}
	out := WayBackResponse{Mail: back.Mail}
	if back.Mail == "" {
		out.TemporaryPassword = &TemporaryPasswordResponse{TemporaryPassword: back.Temporary.Password.Reveal(), ExpiresAt: back.Temporary.ExpiresAt}
	}
	c.answer(out)
	return nil
}

func serveAdminUserBrowsers(h *Handler, c *call) error {
	list, err := h.acct.UserBrowsers(c.r.Context(), c.p, c.id)
	return answerBrowsers(c, list, err)
}

func serveAdminUserBrowsersForget(h *Handler, c *call) error {
	req, err := decodeJSON[BrowserForgetRequest](c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.ForgetUserBrowsers(c.r.Context(), c.p, c.id, req.ID); err != nil {
		return err
	}
	c.done()
	return nil
}

// serveAdminSSOReadiness reads what a change of the SSO mode would do; a
// state refusal is the body's, as authAdminSSOApply would answer it.
func serveAdminSSOReadiness(h *Handler, c *call) error {
	mode, ok := account.ParseSSOMode(queryOf[SSOReadinessQuery](c).Mode)
	if !ok {
		return refusedField(access.CodeBadQuery, "mode", errcode.FieldEnum)
	}
	rd, err := h.acct.SSOReadiness(c.r.Context(), account.As(c.p), mode)
	if err != nil {
		return err
	}
	v := Readiness{
		LockedOut: Count(rd.LockedOut), MethodsMadeDormant: Count(rd.MethodsMadeDormant), MethodsRestored: Count(rd.MethodsRestored),
		TemporaryPasswordsWithdrawn: Count(rd.TemporaryPasswordsWithdrawn),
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

func serveAdminUsersDelete(h *Handler, c *call) error {
	req, err := decodeJSONUpTo[DeleteRequest](c.w, c.r, maxDeletionBytes)
	if err != nil {
		return err
	}
	gone, err := h.acct.DeleteUsers(c.r.Context(), c.p, account.Deletion{Users: ids(req.Users), Keys: ids(req.Keys), Whole: req.Whole})
	if err != nil {
		return err
	}
	c.answer(DeletedResponse{Users: append([]Number{}, numbers(gone.Users)...), Keys: append([]Number{}, numbers(gone.Keys)...)})
	return nil
}

func ids(ns []Number) []int64 {
	out := make([]int64, len(ns))
	for i, n := range ns {
		out[i] = int64(n)
	}
	return out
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
	how := cmp.Or(req.Deliver, account.DeliverLink)
	if how != account.DeliverLink && how != account.DeliverMail {
		return refusedField(access.CodeInvalidBody, "deliver", errcode.FieldEnum)
	}
	it, err := h.acct.CreateInvite(c.r.Context(), c.p, account.NewUser{Username: req.Username, Rights: req.Rights}, units(req.Hours, time.Hour), how)
	if err != nil {
		return err
	}
	c.created(it.ID)
	writeToken(c, it)
	return nil
}

func serveAdminInviteSend(h *Handler, c *call) error {
	it, err := h.acct.SendInvite(c.r.Context(), c.p, c.hexID)
	if err != nil {
		return err
	}
	writeToken(c, it)
	return nil
}

func serveAdminInviteRevoke(h *Handler, c *call) error {
	if err := h.acct.RevokeInvite(c.r.Context(), c.p, c.hexID); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveAdminKeys(h *Handler, c *call) error {
	keys, err := h.acct.AllAPIKeys(c.r.Context(), account.As(c.p))
	if err != nil {
		return err
	}
	views, now := make([]KeyView, len(keys)), time.Now()
	for i := range keys {
		views[i] = keyView(&keys[i].Key, keys[i].Counting, keys[i].Username, now)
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

// serveAdminSecurityLog reads one security-log page; no kind key is every
// kind.
func serveAdminSecurityLog(h *Handler, c *call) error {
	q := queryOf[AdminSecurityLogQuery](c)
	f, err := logFilter(q.Kind, q.Sort, q.SeqFrom, q.SeqTo, q.Limit)
	if err != nil {
		return err
	}
	f.UserID, f.ActorUserID, f.ActorKeyID = q.User, q.Actor, q.ActorKey
	page, err := h.acct.SecurityLog(c.r.Context(), c.p, f)
	if err != nil {
		return err
	}
	c.answer(securityLogView(&page))
	return nil
}

// logFilter is a log query's keys as account asks for them. The query's bounds
// are in the page, the filter's beside it.
func logFilter(kinds []string, sort string, seqFrom, seqTo, limit int64) (account.LogFilter, error) {
	if sort != "" && sort != sortNewest && sort != sortOldest {
		return account.LogFilter{}, refused(access.CodeBadQuery, "", errcode.Field{Path: "sort", Code: errcode.FieldEnum})
	}
	f := account.LogFilter{
		// Clamped before narrowing: on a 32-bit int an oversized limit would
		// wrap into a valid one, and account refuses MaxLogPage+1 as it is.
		Limit:       int(min(limit, account.MaxLogPage+1)),
		OldestFirst: sort == sortOldest,
	}
	// Nothing stands above the largest Seq there is, and account refuses a bound
	// above it.
	const last = jsonx.MaxSafeInteger
	switch from := uint64(seqFrom); { //nolint:gosec // G115: the query decode admits only positive int64s, which a uint64 holds
	case from > last:
		f.AfterSeq = from
	case from > 0:
		f.AfterSeq = from - 1
	}
	switch to := uint64(seqTo); { //nolint:gosec // G115: as above
	case to > last:
		f.BeforeSeq = to
	case to > 0 && to < last:
		f.BeforeSeq = to + 1
	}
	for _, k := range kinds {
		f.Kinds = append(f.Kinds, account.EventKind(k))
	}
	return f, nil
}

// writeToken answers a minted invite token, its expiry the one
// account stored.
func writeToken(c *call, it account.IssuedToken) {
	c.answer(TokenResponse{ExpiresAt: it.ExpiresAt, Token: it.Plaintext.Reveal()})
}
