package accesshttp

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// canonical is the username an audit may name: the normalised form, or ""
// for an input NormalizeUsername refuses.
func canonical(username string) string {
	name, err := access.NormalizeUsername(username)
	if err != nil {
		return ""
	}
	return name
}

// signedIn sets the new session's cookies and answers SignedInResponse.
func (h *Handler) signedIn(c *call, s account.SignedIn) { //nolint:gocritic // hugeParam: account's own result, read once
	h.setSignedIn(c.w, s)
	h.auditSuccess(c, s.User, s.Session)
	c.answer(signedInResponse(s))
}

func serveState(h *Handler, c *call) error {
	st, err := h.acct.State(c.r.Context(), c.client)
	if err != nil {
		return err
	}
	c.answer(stateResponse(&st))
	return nil
}

func serveSetupPassword(h *Handler, c *call) error {
	var off []string
	if len(h.acct.OwnerCodes()) == 0 {
		off = []string{"setup_choice"} // no hook takes it
	}
	req, err := decodeJSON[SetupPasswordRequest](c.w, c.r, off...)
	if err != nil {
		return err
	}
	token := access.NewSecret(req.Token)
	password := access.NewSecret(req.Password)
	c.username = canonical(req.Username)
	out, err := h.acct.SetupWithPassword(c.r.Context(), c.client, account.SetupPassword{Token: token, Password: password, Username: req.Username, Choice: req.SetupChoice})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func serveLoginPassword(h *Handler, c *call) error {
	req, err := decodeJSON[LoginRequest](c.w, c.r)
	if err != nil {
		return err
	}
	password := access.NewSecret(req.Password)
	c.username = canonical(req.Username)
	out, err := h.acct.PasswordLogin(c.r.Context(), c.client, account.Credentials{Password: password, Username: req.Username})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

// serveLoginAdminCode answers a redeemed code with the device cookie its
// redemption leaves, if any, and audits it, or a link code, which redeems
// nothing here, with neither.
func serveLoginAdminCode(h *Handler, c *call) error {
	req, err := decodeJSON[AdminCodeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	out, err := h.acct.RedeemAdminCode(c.r.Context(), c.client, access.NewSecret(req.Code))
	if err != nil {
		return err
	}
	if out.Link {
		c.answer(AdminCodeOutcome{SSO: true})
		return nil
	}
	h.setDevice(c.w, out.DeviceCookie)
	h.emit(c, access.AuditEvent{Kind: AuditSuccess, Success: true, Username: out.Username})
	if out.Pending != nil {
		c.answer(AdminCodeOutcome{Pending: pendingView(out.Pending)})
		return nil
	}
	c.answer(AdminCodeOutcome{SignIn: out.Username})
	return nil
}

// loginOutcome answers a sign-in step: SignInOutcome's signed_in with the
// session's cookies, or its pending with no cookie, since the ticket rides
// the body only.
func (h *Handler) loginOutcome(c *call, out account.LoginResult) { //nolint:gocritic // hugeParam: account's own result, read once
	signed, pending := h.signInArms(c, out)
	c.answer(SignInOutcome{SignedIn: signed, Pending: pending})
}

// signInArms sets out's cookies and audits it, and returns its one arm.
func (h *Handler) signInArms(c *call, out account.LoginResult) (*SignedInResponse, *Pending) { //nolint:gocritic // hugeParam: account's own result, read once
	if p := out.Pending; p != nil {
		h.emit(c, access.AuditEvent{Kind: AuditPending, Username: c.username, Method: access.MethodPassword})
		return nil, pendingView(p)
	}
	h.setSignedIn(c.w, out.SignedIn)
	h.auditSuccess(c, out.SignedIn.User, out.SignedIn.Session)
	signed := signedInResponse(out.SignedIn)
	return &signed, nil
}

func serveLoginPasskeyBegin(h *Handler, c *call) error {
	pc, err := h.acct.PasskeyLoginBegin(c.r.Context(), c.client)
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func serveLoginPasskeyFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	out, err := h.acct.PasskeyLoginFinish(c.r.Context(), c.client, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	h.signedIn(c, out)
	return nil
}

// serveLogout ends the session the request presented, if any, and clears
// the cookie. A refusal keeps the cookie, so the browser can retry the
// logout instead of forgetting a token whose session still lives.
func serveLogout(h *Handler, c *call) error {
	if err := h.acct.Logout(c.r.Context(), c.client.Presented); err != nil {
		return err
	}
	h.clearSession(c.w)
	c.done()
	return nil
}

func serveInviteAcceptPassword(h *Handler, c *call) error {
	req, err := decodeJSON[InviteAcceptRequest](c.w, c.r)
	if err != nil {
		return err
	}
	token := access.NewSecret(req.Token)
	password := access.NewSecret(req.Password)
	out, err := h.acct.AcceptInvitePassword(c.r.Context(), c.client, account.AcceptInvite{Token: token, Password: password})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

// writeCeremony answers a begun ceremony, its options copied as account
// marshalled them.
func writeCeremony(c *call, pc account.PendingCeremony) {
	c.answer(CeremonyResponse{Ceremony: pc.ID, PublicKey: pc.Options})
}
