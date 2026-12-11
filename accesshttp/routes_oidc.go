package accesshttp

import (
	"errors"
	"fmt"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/errcode"
)

func serveOIDCStartSignIn(h *Handler, c *call) error {
	req, err := decodeJSON[RedirectRequest](c.w, c.r)
	if err != nil {
		return err
	}
	authURL, err := h.acct.OIDCStart(c.client, c.w, c.r, req.Redirect)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

func serveOIDCStartLink(h *Handler, c *call) error {
	req, err := decodeJSON[RedirectRequest](c.w, c.r)
	if err != nil {
		return err
	}
	authURL, err := h.acct.OIDCStartLink(c.client, c.p, c.w, c.r, req.Redirect)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

func serveOIDCStartStepUp(h *Handler, c *call) error {
	req, err := decodeJSON[RedirectRequest](c.w, c.r)
	if err != nil {
		return err
	}
	authURL, err := h.acct.OIDCStartStepUp(c.client, c.p, c.w, c.r, req.Redirect)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

func serveOIDCStartConfirm(h *Handler, c *call) error {
	attempt, err := decodeAttempt(c)
	if err != nil {
		return err
	}
	authURL, err := h.acct.OIDCStartConfirm(c.client, c.w, c.r, attempt)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

func serveOIDCStartRecover(h *Handler, c *call) error {
	authURL, err := h.acct.OIDCStartRecover(c.client, c.w, c.r)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

// serveInviteAcceptOIDC begins an invite's acceptance by OIDC; the
// invite's hash travels sealed in the flow cookie.
func serveInviteAcceptOIDC(h *Handler, c *call) error {
	req, err := decodeJSON[TokenRequest](c.w, c.r)
	if err != nil {
		return err
	}
	token, err := requireSecret("token", req.Token)
	if err != nil {
		return err
	}
	authURL, err := h.acct.AcceptInviteOIDCBegin(c.r.Context(), c.client, c.w, c.r, token)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

// serveOIDCCallback answers every outcome with a redirect, so it returns
// no error for fail to write. The request's own session, when one
// verifies, is the one a link or step-up may finish on.
func serveOIDCCallback(h *Handler, c *call) error {
	p, err := h.requestSession(c)
	var (
		out     account.OIDCOutcome
		failure string
	)
	if err == nil {
		out, failure, err = h.acct.OIDCFinish(c.r.Context(), c.client, p, c.w, c.r, access.OIDCCallback(queryOf[OIDCCallbackQuery](c)))
	}
	if err == nil {
		err = h.land(c, &out)
	}
	if err != nil {
		h.redirectFailure(c, err, failure)
	}
	return nil
}

// requestSession is what c's credential verifies as, the zero Principal
// when none does; only a store failure is an error, so a link or step-up
// never finishes on a session it could not read.
func (h *Handler) requestSession(c *call) (access.Principal, error) {
	p, err := h.acct.Authenticator().Authenticate(c.r)
	if errors.Is(err, access.ErrAuthBackend) {
		return access.Principal{}, err
	}
	c.p = p
	return p, nil
}

// land sets the cookies out carries and redirects.
func (h *Handler) land(c *call, out *account.OIDCOutcome) error {
	switch out.Kind {
	case account.OutcomeSignedIn:
		h.setSignedIn(c.w, out.SignedIn)
		h.auditSuccess(c, out.SignedIn.User, out.SignedIn.Session)
		c.redirect(out.Redirect)
	case account.OutcomeLinked:
		h.setIssued(c.w, out.Issued)
		c.redirect(withMarker(out.Redirect, markerOIDC, oidcLinked))
	case account.OutcomeSteppedUp:
		h.setIssued(c.w, out.Issued)
		h.auditSuccess(c, nil, out.Issued.Session)
		c.redirect(withMarker(out.Redirect, markerOIDC, oidcSteppedUp))
	case account.OutcomeNotLinked:
		c.redirect(withMarker(h.signIn, markerOIDC, oidcNotLinked))
	case account.OutcomeConfirmed:
		c.redirect(withMarker(h.signIn, markerOIDC, oidcConfirmed))
	default:
		return fmt.Errorf("accesshttp: unknown OIDC outcome %d", out.Kind)
	}
	return nil
}

// redirectFailure answers a callback failure with auth_error: to target,
// the redirect OIDCFinish answered with the failure, else to SignInPath.
func (h *Handler) redirectFailure(c *call, err error, target string) {
	e := h.refusal(c, err)
	if target == "" {
		target = h.signIn
	}
	c.redirect(withMarker(target, markerError, string(e.Code)))
}

func serveOIDCPending(h *Handler, c *call) error {
	v, err := h.acct.PendingOIDC(c.client, c.r)
	if err != nil {
		return err
	}
	c.answer(PendingLinkResponse{
		Attempt: string(v.Attempt), Issuer: v.Issuer, UsernameHint: v.UsernameHint, Email: v.Email,
		CanCreate: v.CanCreate, SuggestedUsername: v.SuggestedUsername, Fresh: v.Fresh,
	})
	return nil
}

func serveOIDCCreatePending(h *Handler, c *call) error {
	req, err := decodeJSON[PendingCreateRequest](c.w, c.r)
	if err != nil {
		return err
	}
	attempt, err := requireAttempt(req.Attempt)
	if err != nil {
		return err
	}
	out, err := h.acct.CreatePendingOIDC(c.r.Context(), c.client, c.w, c.r, attempt, req.Username)
	if err != nil {
		return err
	}
	h.signedIn(c, out)
	return nil
}

func serveOIDCLinkByAdmin(h *Handler, c *call) error {
	req, err := decodeJSON[PendingLinkByAdminRequest](c.w, c.r)
	if err != nil {
		return err
	}
	attempt, err := requireAttempt(req.Attempt)
	if err != nil {
		return err
	}
	secret, err := requireSecret("temporary_password", req.TemporaryPassword)
	if err != nil {
		return err
	}
	c.username = canonical(req.Username)
	out, err := h.acct.LinkPendingOIDCByAdmin(c.r.Context(), c.client, c.w, c.r, attempt, req.Username, secret)
	if err != nil {
		return err
	}
	h.signedIn(c, out)
	return nil
}

// serveOIDCLinkPending answers the view the link committed with, so no
// later read can fail after the cookies are set.
func serveOIDCLinkPending(h *Handler, c *call) error {
	attempt, err := decodeAttempt(c)
	if err != nil {
		return err
	}
	is, me, err := h.acct.LinkPendingOIDC(c.r.Context(), c.p, c.w, c.r, attempt)
	if err != nil {
		return err
	}
	h.setIssued(c.w, is)
	c.answer(meResponse(&me))
	return nil
}

// decodeAttempt is the attempt a PendingAttemptRequest body names.
func decodeAttempt(c *call) (account.PendingAttempt, error) {
	req, err := decodeJSON[PendingAttemptRequest](c.w, c.r)
	if err != nil {
		return "", err
	}
	return requireAttempt(req.Attempt)
}

// requireAttempt is a decoded attempt member; an empty one is refused by
// its name, as a missing one is.
func requireAttempt(attempt string) (account.PendingAttempt, error) {
	if attempt == "" {
		return "", refusedField(access.CodeInvalidBody, "attempt", errcode.FieldRequired)
	}
	return account.PendingAttempt(attempt), nil
}

func serveOIDCUnlink(h *Handler, c *call) error {
	if err := h.acct.UnlinkOIDC(c.r.Context(), c.p); err != nil {
		return err
	}
	c.done()
	return nil
}
