package accesshttp

import (
	"errors"
	"fmt"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

func serveOIDCStartSignIn(h *Handler, c *call) error {
	authURL, err := h.acct.OIDCStart(c.client, c.w, c.r, queryOf[OIDCSignInQuery](c).Redirect)
	if err != nil {
		return err
	}
	c.redirect(authURL)
	return nil
}

func serveOIDCStartLink(h *Handler, c *call) error {
	req, err := sessionFlowRequest(c)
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
	req, err := sessionFlowRequest(c)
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

// serveOIDCStartConfirm reads the session a "link" confirm binds; a request
// with no session that verifies starts none, so account refuses it.
func serveOIDCStartConfirm(h *Handler, c *call) error {
	if err := sameOriginFetch(c); err != nil {
		return err
	}
	req, err := decodeJSON[PendingConfirmRequest](c.w, c.r)
	if err != nil {
		return err
	}
	in := account.PendingConfirm{Intent: req.Intent, Username: req.Username}
	switch {
	case in.Intent != account.ConfirmLink && in.Intent != account.ConfirmAdminLink && in.Intent != account.ConfirmCreate:
		return fieldRefused("intent")
	case (in.Intent == account.ConfirmAdminLink) != (in.Username != ""):
		return fieldRefused("username")
	}
	var p access.Principal
	if in.Intent == account.ConfirmLink {
		var authErr error
		if p, authErr = h.acct.Authenticator().Authenticate(c.r); errors.Is(authErr, access.ErrAuthBackend) {
			return authErr
		}
	}
	authURL, err := h.acct.OIDCStartConfirm(c.r.Context(), c.client, p, c.w, c.r, in)
	if err != nil {
		return err
	}
	c.answer(OIDCStartResponse{URL: authURL})
	return nil
}

// serveInviteAcceptOIDC begins an invite's acceptance by OIDC; the
// invite's hash travels sealed in the flow cookie.
func serveInviteAcceptOIDC(h *Handler, c *call) error {
	if err := sameOriginFetch(c); err != nil {
		return err
	}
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

// sameOriginFetch refuses a Sec-Fetch-Site other than same-origin, which
// the provider's begin refuses for every intent but sign-in; the check is
// the handler's own, because CrossOriginProtection admits "none".
func sameOriginFetch(c *call) error {
	if site, sent := c.r.Header["Sec-Fetch-Site"]; sent && !slices.Equal(site, []string{"same-origin"}) {
		return errCrossOrigin
	}
	return nil
}

// sessionFlowRequest is a link or step-up start's body, read once
// sameOriginFetch admits the request.
func sessionFlowRequest(c *call) (RedirectRequest, error) {
	if err := sameOriginFetch(c); err != nil {
		return RedirectRequest{}, err
	}
	return decodeJSON[RedirectRequest](c.w, c.r)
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

// serveOIDCContinue finishes a link or step-up whose callback landed on
// the continuation, under the request's own session.
func serveOIDCContinue(h *Handler, c *call) error {
	if err := sameOriginFetch(c); err != nil {
		return err
	}
	p, err := h.requestSession(c)
	if err != nil {
		return err
	}
	out, err := h.acct.OIDCContinue(c.r.Context(), c.client, p, c.w, c.r)
	if err != nil {
		return err
	}
	h.setIssued(c.w, c.client.Secure, out.Issued)
	switch out.Kind {
	case account.OutcomeLinked:
		c.answer(OIDCContinueResponse{Outcome: ContinueLinked})
	case account.OutcomeSteppedUp:
		h.auditSuccess(c, nil, out.Issued.Session)
		c.answer(OIDCContinueResponse{Outcome: ContinueSteppedUp})
	default:
		return fmt.Errorf("accesshttp: unknown OIDC continue outcome %d", out.Kind)
	}
	return nil
}

// land sets the cookies out carries and redirects.
func (h *Handler) land(c *call, out *account.OIDCOutcome) error {
	switch out.Kind {
	case account.OutcomeSignedIn:
		h.setSignedIn(c.w, c.client.Secure, out.SignedIn)
		h.auditSuccess(c, out.SignedIn.User, out.SignedIn.Session)
		c.redirect(out.Redirect)
	case account.OutcomeLinked:
		h.setIssued(c.w, c.client.Secure, out.Issued)
		c.redirect(withMarker(out.Redirect, markerOIDC, oidcLinked))
	case account.OutcomeSteppedUp:
		h.setIssued(c.w, c.client.Secure, out.Issued)
		h.auditSuccess(c, nil, out.Issued.Session)
		c.redirect(withMarker(out.Redirect, markerOIDC, oidcSteppedUp))
	case account.OutcomeNotLinked:
		c.redirect(withMarker(h.signIn, markerOIDC, oidcNotLinked))
	case account.OutcomeConfirmed:
		c.redirect(withMarker(h.signIn, markerOIDC, oidcConfirmed))
	case account.OutcomeContinue:
		c.redirect(withMarker(out.Redirect, markerOIDC, oidcContinue))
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
		Issuer: v.Issuer, UsernameHint: v.UsernameHint, Email: v.Email,
		CanCreate: v.CanCreate, SuggestedUsername: v.SuggestedUsername, Fresh: v.Fresh,
	})
	return nil
}

func serveOIDCCreatePending(h *Handler, c *call) error {
	req, err := decodeJSON[PendingCreateRequest](c.w, c.r)
	if err != nil {
		return err
	}
	out, err := h.acct.CreatePendingOIDC(c.r.Context(), c.client, c.w, c.r, req.Username)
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
	secret, err := requireSecret("temporary_password", req.TemporaryPassword)
	if err != nil {
		return err
	}
	c.username = canonical(req.Username)
	out, err := h.acct.LinkPendingOIDCByAdmin(c.r.Context(), c.client, c.w, c.r, req.Username, secret)
	if err != nil {
		return err
	}
	h.signedIn(c, out)
	return nil
}

// serveOIDCLinkPending answers the view the link committed with, so no
// later read can fail after the cookies are set.
func serveOIDCLinkPending(h *Handler, c *call) error {
	is, me, err := h.acct.LinkPendingOIDC(c.r.Context(), c.p, c.w, c.r)
	if err != nil {
		return err
	}
	h.setIssued(c.w, c.client.Secure, is)
	c.answer(meResponse(&me))
	return nil
}

func serveOIDCUnlink(h *Handler, c *call) error {
	if err := h.acct.UnlinkOIDC(c.r.Context(), c.p); err != nil {
		return err
	}
	c.done()
	return nil
}
