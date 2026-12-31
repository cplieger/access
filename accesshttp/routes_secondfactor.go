package accesshttp

import (
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

func serveLoginCode(h *Handler, c *call) error {
	req, err := decodeJSON[CodeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	out, err := h.acct.SignInWithCode(c.r.Context(), c.client, ticket, req.Code)
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func serveLoginSecondPasskeyBegin(h *Handler, c *call) error {
	req, err := decodeJSON[TicketRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	pc, err := h.acct.SecondFactorPasskeyBegin(c.r.Context(), c.client, ticket)
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func serveLoginSecondPasskeyFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	out, err := h.acct.SecondFactorPasskeyFinish(c.r.Context(), c.client, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	signed, pending := h.signInArms(c, out)
	if pending != nil {
		c.answer(PasskeyStepOutcome{Pending: pending})
		return nil
	}
	c.answer(PasskeyStepOutcome{SignedIn: &PasskeySignedInResponse{SessionID: signed.SessionID, User: signed.User, CloneWarning: out.SignedIn.CloneWarning}})
	return nil
}

func serveLoginRecoveryCode(h *Handler, c *call) error {
	req, err := decodeJSON[CodeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	out, err := h.acct.SignInWithRecoveryCode(c.r.Context(), c.client, ticket, req.Code)
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func servePasswordForgot(h *Handler, c *call) error {
	req, err := decodeJSON[PasswordForgotRequest](c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.ForgotPassword(c.r.Context(), c.client, req.Username); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveLoginLink(h *Handler, c *call) error {
	req, err := decodeJSON[TokenRequest](c.w, c.r)
	if err != nil {
		return err
	}
	token := masked.NewSecret(req.Token)
	out, err := h.acct.OpenLink(c.r.Context(), c.client, token)
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func serveLoginSetPassword(h *Handler, c *call) error {
	req, err := decodeJSON[SetPasswordRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	password := masked.NewSecret(req.Password)
	out, err := h.acct.SetCredentialPassword(c.r.Context(), c.client, ticket, password, req.KeepKeys)
	if err != nil {
		return err
	}
	h.loginOutcome(c, out)
	return nil
}

func serveLoginSetPasskeyBegin(h *Handler, c *call) error {
	req, err := decodeJSON[SetPasskeyBeginRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	pc, err := h.acct.SetCredentialPasskeyBegin(c.r.Context(), c.client, ticket, req.KeepKeys)
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func serveLoginSetPasskeyFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	set, err := h.acct.SetCredentialPasskeyFinish(c.r.Context(), c.client, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	h.loginOutcome(c, account.LoginResult{CredentialSet: &set})
	return nil
}

func servePendingTOTPBegin(h *Handler, c *call) error {
	req, err := decodeJSON[TicketRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	e, err := h.acct.PendingTOTPBegin(c.r.Context(), c.client, ticket)
	if err != nil {
		return err
	}
	h.setSetup(c.w, e.Setup)
	c.answer(PendingTOTPBeginResponse{URI: e.URI.Reveal(), Text: e.Text.Reveal()})
	return nil
}

func servePendingTOTPFinish(h *Handler, c *call) error {
	req, err := decodeJSON[CodeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	in, err := h.acct.PendingTOTPFinish(c.r.Context(), c.client, ticket, req.Code)
	if err != nil {
		return err
	}
	h.enrolled(c, in)
	return nil
}

func servePendingPasskeyBegin(h *Handler, c *call) error {
	req, err := decodeJSON[TicketRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	pc, err := h.acct.PendingPasskeyBegin(c.r.Context(), c.client, ticket)
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func servePendingPasskeyFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	in, err := h.acct.PendingPasskeyFinish(c.r.Context(), c.client, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	h.enrolled(c, in)
	return nil
}

// enrolled answers a pending enrolment finish or a passkey registration:
// EnrolmentOutcome's signed_in with the session's cookies, or its
// credential_set or waiting_approval with none.
func (h *Handler) enrolled(c *call, out account.EnrolmentResult) {
	if wt := out.Waiting; wt != nil {
		h.auditWaiting(c, wt.User)
		c.answer(EnrolmentOutcome{WaitingApproval: true, RecoveryCode: wt.RecoveryCode.Reveal()})
		return
	}
	if set := out.CredentialSet; set != nil {
		c.answer(EnrolmentOutcome{CredentialSet: h.credentialSet(c, set)})
		return
	}
	s := out.SignedIn
	h.setSignedIn(c, s)
	h.auditSuccess(c, s.User, s.Session)
	c.answer(EnrolmentOutcome{SignedIn: &EnrolledResponse{User: accountView(h.acct.Rights(), s.User), SessionID: s.Session.ID, RecoveryCode: s.RecoveryCode.Reveal()}})
}

func serveTOTPBegin(h *Handler, c *call) error {
	e, err := h.acct.BeginTOTP(c.r.Context(), c.client, c.p)
	if err != nil {
		return err
	}
	h.setSetup(c.w, e.Setup)
	c.answer(TOTPBeginResponse{URI: e.URI.Reveal(), Text: e.Text.Reveal(), Ticket: e.Ticket.Reveal()})
	return nil
}

func serveTOTPFinish(h *Handler, c *call) error {
	req, err := decodeJSON[TOTPFinishRequest](c.w, c.r)
	if err != nil {
		return err
	}
	ticket := masked.NewSecret(req.Ticket)
	in := account.TOTPFinish{Ticket: ticket, Code: req.Code, CurrentCode: req.CurrentCode}
	done, err := h.acct.FinishTOTP(c.r.Context(), c.client, c.p, in)
	if err != nil {
		return err
	}
	c.answer(RecoveryCodeIssuedResponse{RecoveryCode: done.RecoveryCode.Reveal()})
	return nil
}

func serveRecoveryCodeRegenerate(h *Handler, c *call) error {
	proof, err := decodeProof(c.w, c.r)
	if err != nil {
		return err
	}
	code, err := h.acct.RegenerateRecoveryCode(c.r.Context(), c.client, c.p, proof)
	if err != nil {
		return err
	}
	c.answer(RecoveryCodeResponse{RecoveryCode: code.Reveal()})
	return nil
}

func serveTOTPRemove(h *Handler, c *call) error {
	rm, err := decodeRemoval(c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.RemoveTOTP(c.r.Context(), c.client, c.p, rm); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveStepUpCode(h *Handler, c *call) error {
	req, err := decodeJSON[StepUpCodeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	is, err := h.acct.StepUpCode(c.r.Context(), c.client, c.p, req.Code)
	if err != nil {
		return err
	}
	h.setIssued(c.w, is)
	h.auditSuccess(c, c.p.User, is.Session)
	c.done()
	return nil
}
