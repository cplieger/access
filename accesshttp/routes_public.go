package accesshttp

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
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
func (h *Handler) signedIn(c *call, s account.SignedIn) {
	h.setSignedIn(c, s)
	h.auditSuccess(c, s.User, s.Session)
	c.answer(signedInResponse(h.acct.Rights(), s))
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
	token := masked.NewSecret(req.Token)
	password := masked.NewSecret(req.Password)
	c.username = canonical(req.Username)
	out, err := h.acct.SetupWithPassword(c.r.Context(), c.client, account.SetupPassword{Token: token, Password: password, Username: req.Username, Choice: req.SetupChoice})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func serveLoginTask(h *Handler, c *call) error {
	task, err := h.acct.SignInTask(c.r.Context(), c.client)
	if err != nil {
		return err
	}
	c.answer(LoginTaskResponse{Task: task})
	return nil
}

func serveLoginPassword(h *Handler, c *call) error {
	req, err := decodeJSON[LoginRequest](c.w, c.r)
	if err != nil {
		return err
	}
	password := masked.NewSecret(req.Password)
	c.username = canonical(req.Username)
	out, err := h.acct.PasswordLogin(c.r.Context(), c.client, account.Credentials{Password: password, Username: req.Username, SolvedTask: masked.NewSecret(req.SolvedTask)})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

// loginOutcome answers a sign-in step: SignInOutcome's signed_in with the
// session's cookies, its pending with no cookie, since the ticket rides the body
// only, or its credential_set with the device cookie alone, since a replacement
// signs nobody in.
func (h *Handler) loginOutcome(c *call, out account.LoginResult) {
	if set := out.CredentialSet; set != nil {
		c.answer(SignInOutcome{CredentialSet: h.credentialSet(c, set)})
		return
	}
	signed, pending := h.signInArms(c, out)
	c.answer(SignInOutcome{SignedIn: signed, Pending: pending})
}

// credentialSet audits set, a temporary password's replacement, sets the cookie
// that makes the browser a known one, and answers its arm.
func (h *Handler) credentialSet(c *call, set *account.CredentialSet) *CredentialSetResponse {
	h.emit(c, access.AuditEvent{Kind: AuditCredentialSet, Username: set.User.Username, UserID: set.User.ID})
	h.setDevice(c.w, set.DeviceCookie)
	return &CredentialSetResponse{RecoveryCode: set.RecoveryCode.Reveal()}
}

// signInArms sets out's cookies and audits it, and returns its one arm.
func (h *Handler) signInArms(c *call, out account.LoginResult) (*SignedInResponse, *Pending) {
	if p := out.Pending; p != nil {
		h.emit(c, pendingEvent(c))
		return nil, pendingView(p)
	}
	h.setSignedIn(c, out.SignedIn)
	h.auditSuccess(c, out.SignedIn.User, out.SignedIn.Session)
	signed := signedInResponse(h.acct.Rights(), out.SignedIn)
	return &signed, nil
}

// pendingEvent is a pending sign-in's event. A sign-in's name is the account's
// whose password was right. A setup's, a registration's and an invite's account
// is made by the enrolment alone, so its name is nobody's yet.
func pendingEvent(c *call) access.AuditEvent {
	ev := access.AuditEvent{Kind: AuditPending, Method: access.MethodPassword}
	if c.spec.audit == auditLogin {
		ev.Username = c.username
	} else {
		ev.UnknownName = c.username != ""
	}
	return ev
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
	h.setSignedIn(c, out)
	h.auditSuccess(c, out.User, out.Session)
	c.answer(passkeySignedInResponse(h.acct.Rights(), out))
	return nil
}

// serveLogout ends the session the request presented, if any, and clears
// the cookie. A refusal keeps the cookie, so the browser can retry the
// logout instead of forgetting a token whose session still lives. The app
// decides on that session first, so the page one person left open never ends
// the session of another.
func serveLogout(h *Handler, c *call) error {
	if (h.caller != nil || h.answering != nil) && !c.client.Presented.IsZero() {
		c.r = c.r.WithContext(access.Passive(c.r.Context()))
		p, err := h.requestSession(c)
		if err != nil {
			return err
		}
		if p.IsSession() {
			h.speaksFor(c, p.User, false)
			if err := h.admitCaller(c); err != nil {
				return err
			}
		}
	}
	if err := h.acct.Logout(c.r.Context(), c.client.Presented); err != nil {
		return err
	}
	h.speaksFor(c, nil, true)
	h.clearSession(c.w)
	c.done()
	return nil
}

func serveInviteAcceptPassword(h *Handler, c *call) error {
	req, err := decodeJSON[InviteAcceptRequest](c.w, c.r)
	if err != nil {
		return err
	}
	token := masked.NewSecret(req.Token)
	password := masked.NewSecret(req.Password)
	out, err := h.acct.AcceptInvitePassword(c.r.Context(), c.client, account.AcceptInvite{Token: token, Password: password})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func serveInviteAcceptPasskeyBegin(h *Handler, c *call) error {
	req, err := decodeJSON[TokenRequest](c.w, c.r)
	if err != nil {
		return err
	}
	pc, err := h.acct.AcceptInvitePasskeyBegin(c.r.Context(), c.client, masked.NewSecret(req.Token))
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func serveInviteAcceptPasskeyFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	out, err := h.acct.AcceptInvitePasskeyFinish(c.r.Context(), c.client, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	h.signedIn(c, out)
	return nil
}

// writeCeremony answers a begun ceremony, its options copied as account
// marshalled them.
func writeCeremony(c *call, pc account.PendingCeremony) {
	c.answer(CeremonyResponse{Ceremony: pc.ID, PublicKey: pc.Options})
}
