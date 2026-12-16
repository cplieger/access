package accesshttp

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/errcode"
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
	req, err := decodeJSON[SetupPasswordRequest](c.w, c.r)
	if err != nil {
		return err
	}
	token := access.NewSecret(req.Token)
	password, err := requireSecret("password", req.Password)
	if err != nil {
		return err
	}
	if choiceErr := setupChoice(req.SetupChoice, len(h.acct.OwnerCodes()) > 0); choiceErr != nil {
		return choiceErr
	}
	c.username = canonical(req.Username)
	out, err := h.acct.SetupWithPassword(c.r.Context(), c.client, account.SetupPassword{Token: token, Password: password, Username: req.Username, Choice: req.SetupChoice})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

// maxSetupChoiceBytes caps setup_choice, the bound bolttable's lifecycle
// reads its choice under.
const maxSetupChoiceBytes = 1 << 10

// setupChoice refuses a present setup_choice with no hook to take it, one
// over maxSetupChoiceBytes, and one that is not a JSON object.
func setupChoice(choice []byte, hooked bool) error {
	switch {
	case choice == nil:
		return nil
	case !hooked:
		return refused(access.CodeInvalidBody, ReasonUnknownField, errcode.Field{Path: "setup_choice", Code: errcode.FieldUnknown})
	case len(choice) > maxSetupChoiceBytes:
		return refused(access.CodeInvalidBody, "", errcode.Field{Path: "setup_choice", Code: errcode.FieldRange, Range: &errcode.Range{Max: new(int64(maxSetupChoiceBytes)), Of: errcode.RangeBytes}})
	case choice[0] != '{':
		return refusedField(access.CodeInvalidBody, "setup_choice", errcode.FieldMalformed)
	}
	return nil
}

func serveLoginPassword(h *Handler, c *call) error {
	req, err := decodeJSON[LoginRequest](c.w, c.r)
	if err != nil {
		return err
	}
	password, err := requireSecret("password", req.Password)
	if err != nil {
		return err
	}
	c.username = canonical(req.Username)
	out, err := h.acct.PasswordLogin(c.r.Context(), c.client, account.Credentials{Password: password, Username: req.Username})
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

// loginOutcome answers a sign-in step: SignInOutcome's signed_in with the
// session's cookies, or its pending or credential_set with no cookie, since
// the ticket rides the body only and a replacement signs nobody in.
func (h *Handler) loginOutcome(c *call, out account.LoginResult) { //nolint:gocritic // hugeParam: account's own result, read once
	if set := out.CredentialSet; set != nil {
		c.answer(SignInOutcome{CredentialSet: h.credentialSet(c, set)})
		return
	}
	signed, pending := h.signInArms(c, out)
	c.answer(SignInOutcome{SignedIn: signed, Pending: pending})
}

// credentialSet audits set, a temporary password's replacement, and
// answers its arm.
func (h *Handler) credentialSet(c *call, set *account.CredentialSet) *CredentialSetResponse {
	h.emit(c, access.AuditEvent{Kind: AuditCredentialSet, Username: set.User.Username, UserID: set.User.ID})
	return &CredentialSetResponse{RecoveryCode: set.RecoveryCode.Reveal()}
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
	origin, err := requestOrigin(c.r)
	if err != nil {
		return err
	}
	pc, err := h.acct.PasskeyLoginBegin(c.r.Context(), c.client, origin)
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
	token, err := requireSecret("token", req.Token)
	if err != nil {
		return err
	}
	password, err := requireSecret("password", req.Password)
	if err != nil {
		return err
	}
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
