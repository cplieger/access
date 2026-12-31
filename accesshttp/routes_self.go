package accesshttp

import (
	"math"
	"strconv"
	"time"

	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

func serveMe(h *Handler, c *call) error {
	me, err := h.acct.Me(c.r.Context(), c.client, c.p)
	if err != nil {
		return err
	}
	c.answer(meResponse(h.acct.Rights(), &me))
	return nil
}

func serveProfile(h *Handler, c *call) error {
	req, err := decodeJSON[ProfileRequest](c.w, c.r)
	if err != nil {
		return err
	}
	me, err := h.acct.UpdateProfile(c.r.Context(), c.client, c.p, req.DisplayName)
	if err != nil {
		return err
	}
	c.answer(meResponse(h.acct.Rights(), &me))
	return nil
}

func serveAddressBegin(h *Handler, c *call) error {
	req, err := decodeJSON[AddressRequest](c.w, c.r)
	if err != nil {
		return err
	}
	me, err := h.acct.BeginAddress(c.r.Context(), c.client, c.p, req.Username)
	if err != nil {
		return err
	}
	c.answer(meResponse(h.acct.Rights(), &me))
	return nil
}

func serveAddressFinish(h *Handler, c *call) error {
	req, err := decodeJSON[AddressCodeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	me, err := h.acct.FinishAddress(c.r.Context(), c.client, c.p, req.Code)
	if err != nil {
		return err
	}
	c.answer(meResponse(h.acct.Rights(), &me))
	return nil
}

func serveStepUpPassword(h *Handler, c *call) error {
	req, err := decodeJSON[PasswordRequest](c.w, c.r)
	if err != nil {
		return err
	}
	password := masked.NewSecret(req.Password)
	is, err := h.acct.StepUpPassword(c.r.Context(), c.client, c.p, password, req.Code)
	if err != nil {
		return err
	}
	h.setIssued(c.w, is)
	h.auditSuccess(c, c.p.User, is.Session)
	c.done()
	return nil
}

// servePasswordSet passes an absent current password as the zero Secret:
// account decides whether the user holds one that it must prove.
func servePasswordSet(h *Handler, c *call) error {
	req, err := decodeJSON[PasswordChangeRequest](c.w, c.r)
	if err != nil {
		return err
	}
	set, err := h.acct.SetPassword(c.r.Context(), c.client, c.p, account.PasswordChange{
		Current: masked.NewSecret(req.CurrentPassword), Password: masked.NewSecret(req.Password), KeepKeys: req.KeepKeys,
	})
	if err != nil {
		return err
	}
	h.setIssued(c.w, set.Issued)
	c.answer(RecoveryCodeIssuedResponse{RecoveryCode: set.RecoveryCode.Reveal()})
	return nil
}

func servePasswordRemove(h *Handler, c *call) error {
	req, err := decodeJSON[PasswordRemoveRequest](c.w, c.r)
	if err != nil {
		return err
	}
	current := masked.NewSecret(req.CurrentPassword)
	is, err := h.acct.RemovePassword(c.r.Context(), c.client, c.p, current)
	if err != nil {
		return err
	}
	h.setIssued(c.w, is)
	c.done()
	return nil
}

func serveStepUpPasskeyBegin(h *Handler, c *call) error {
	pc, err := h.acct.StepUpPasskeyBegin(c.r.Context(), c.client, c.p)
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func serveStepUpPasskeyFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	is, err := h.acct.StepUpPasskeyFinish(c.r.Context(), c.client, c.p, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	h.setIssued(c.w, is)
	h.auditSuccess(c, c.p.User, is.Session)
	c.done()
	return nil
}

func servePasskeys(h *Handler, c *call) error {
	passkeys, err := h.acct.Passkeys(c.r.Context(), c.p)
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

func servePasskeyRegisterBegin(h *Handler, c *call) error {
	proof, err := decodeProof(c.w, c.r)
	if err != nil {
		return err
	}
	pc, err := h.acct.PasskeyRegisterBegin(c.r.Context(), c.client, c.p, proof)
	if err != nil {
		return err
	}
	writeCeremony(c, pc)
	return nil
}

func servePasskeyRegisterFinish(h *Handler, c *call) error {
	body, err := readCredential(c.w, c.r)
	if err != nil {
		return err
	}
	reg, err := h.acct.PasskeyRegisterFinish(c.r.Context(), c.p, c.r.Header.Get(CeremonyHeader), body)
	if err != nil {
		return err
	}
	h.setIssued(c.w, reg.Issued)
	c.answer(PasskeyRegisteredResponse{Passkey: passkeyView(&reg.Passkey), RecoveryCode: reg.RecoveryCode.Reveal()})
	return nil
}

func servePasskeyRename(h *Handler, c *call) error {
	req, err := decodeJSON[NameRequest](c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.RenamePasskey(c.r.Context(), c.p, c.id, req.Name); err != nil {
		return err
	}
	c.done()
	return nil
}

func servePasskeyRemove(h *Handler, c *call) error {
	rm, err := decodeRemoval(c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.RemovePasskey(c.r.Context(), c.client, c.p, c.id, rm); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveWebAuthnSignals(h *Handler, c *call) error {
	sig, err := h.acct.WebAuthnSignals(c.r.Context(), c.p)
	if err != nil {
		return err
	}
	c.answer(Signals(sig))
	return nil
}

func serveSessions(h *Handler, c *call) error {
	sessions, err := h.acct.Sessions(c.r.Context(), c.p)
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

func serveSessionRename(h *Handler, c *call) error {
	req, err := decodeJSON[NameRequest](c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.RenameSession(c.r.Context(), c.p, account.SessionLabel{ID: c.hexID, Label: req.Name}); err != nil {
		return err
	}
	c.done()
	return nil
}

// serveSessionRevoke clears the cookie when the caller ends its own
// session, whose token no longer authenticates.
func serveSessionRevoke(h *Handler, c *call) error {
	if err := h.acct.RevokeSession(c.r.Context(), c.p, c.hexID); err != nil {
		return err
	}
	if c.hexID == c.p.SessionID {
		h.speaksFor(c, nil, true)
		h.clearSession(c.w)
	}
	c.done()
	return nil
}

func serveSessionsRevokeOthers(h *Handler, c *call) error {
	if err := h.acct.RevokeOtherSessions(c.r.Context(), c.p); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveBrowsers(h *Handler, c *call) error {
	list, err := h.acct.Browsers(c.r.Context(), c.p)
	return answerBrowsers(c, list, err)
}

func answerBrowsers(c *call, list []account.ListedBrowser, err error) error {
	if err != nil {
		return err
	}
	views := make([]BrowserView, len(list))
	for i := range list {
		views[i] = browserView(&list[i])
	}
	c.answer(views)
	return nil
}

// serveBrowserForget clears the session cookie when the caller forgets its own
// browser. The browser's cookie stays: its token names nothing any more, and
// those beside it are other people's.
func serveBrowserForget(h *Handler, c *call) error {
	own, err := h.acct.ForgetBrowser(c.r.Context(), c.p, c.hexID)
	if err != nil {
		return err
	}
	if own {
		h.speaksFor(c, nil, true)
		h.clearSession(c.w)
	}
	c.done()
	return nil
}

func serveBrowsersForgetOthers(h *Handler, c *call) error {
	if err := h.acct.ForgetOtherBrowsers(c.r.Context(), c.p); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveActivity(h *Handler, c *call) error {
	q := queryOf[ActivityQuery](c)
	f, err := logFilter(q.Kind, q.Sort, q.SeqFrom, q.SeqTo, q.Limit)
	if err != nil {
		return err
	}
	page, err := h.acct.Activity(c.r.Context(), c.p, account.ActivityFilter{Kinds: f.Kinds, AfterSeq: f.AfterSeq, BeforeSeq: f.BeforeSeq, Limit: f.Limit, OldestFirst: f.OldestFirst})
	if err != nil {
		return err
	}
	c.answer(activityView(&page))
	return nil
}

func serveKeys(h *Handler, c *call) error {
	keys, err := h.acct.APIKeys(c.r.Context(), c.p)
	if err != nil {
		return err
	}
	views, now := make([]KeyView, len(keys)), time.Now()
	for i := range keys {
		views[i] = keyView(&keys[i], h.acct.CountingRights(&keys[i], c.p.User), "", now)
	}
	c.answer(views)
	return nil
}

func serveKeySelf(h *Handler, c *call) error {
	key, err := h.acct.KeySelf(c.r.Context(), c.p)
	if err != nil {
		return err
	}
	c.answer(keyView(&key, h.acct.CountingRights(&key, c.p.User), "", time.Now()))
	return nil
}

// serveKeyCreate mints a key for the caller's own user; a session caller's
// rotated session comes back in Issued, a key caller's is zero.
func serveKeyCreate(h *Handler, c *call) error {
	req, err := decodeJSON[NewKeyRequest](c.w, c.r)
	if err != nil {
		return err
	}
	in := account.NewKey{Label: req.Label, Rights: req.Rights, ExpiresIn: units(req.ExpiresInDays, 24*time.Hour)}
	created, err := h.acct.CreateAPIKey(c.r.Context(), account.As(c.p), c.p.User.ID, in)
	if err != nil {
		return err
	}
	if !created.Issued.Token.IsZero() {
		h.setIssued(c.w, created.Issued)
	}
	c.created(strconv.FormatInt(created.Key.ID, 10))
	c.answer(KeyCreatedResponse{Key: created.Plaintext.Reveal(), Details: keyView(&created.Key, h.acct.CountingRights(&created.Key, c.p.User), "", time.Now())})
	return nil
}

func serveKeyRename(h *Handler, c *call) error {
	req, err := decodeJSON[NameRequest](c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.RenameAPIKey(c.r.Context(), c.p, c.id, req.Name); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveKeyRights(h *Handler, c *call) error {
	req, err := decodeJSON[KeyRightsRequest](c.w, c.r)
	if err != nil {
		return err
	}
	if err := h.acct.SetAPIKeyRights(c.r.Context(), c.p, c.id, req.Rights); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveSessionPresent(h *Handler, c *call) error {
	if err := h.acct.PagePresent(c.r.Context(), c.p); err != nil {
		return err
	}
	c.done()
	return nil
}

// serveSessionRenew sets the new cookie when the session got one. The browser
// keeps the one it has otherwise, and a single sign-on under way in either
// case: the session is the one it began on.
func serveSessionRenew(h *Handler, c *call) error {
	session := h.acct.Authenticator().Cookie()
	got, err := h.acct.RenewSession(c.r.Context(), c.p, masked.NewSecret(session.ReadCookie(c.r)))
	if err != nil {
		return err
	}
	renewed := !got.Issued.Token.IsZero()
	if renewed {
		h.setSessionCookie(c.w, got.Issued.Token, &got.Issued.Session)
	}
	c.answer(SessionRenewedResponse{Renewed: renewed, NextMS: Count(got.Next.Milliseconds())})
	return nil
}

func serveKeyPause(h *Handler, c *call) error {
	if err := h.acct.PauseAPIKey(c.r.Context(), c.p, c.id); err != nil {
		return err
	}
	c.done()
	return nil
}

func serveKeyResume(h *Handler, c *call) error {
	if err := h.acct.ResumeAPIKey(c.r.Context(), c.p, c.id); err != nil {
		return err
	}
	c.done()
	return nil
}

// serveKeyRotate gives one of the session's keys a new secret; the
// rotated session comes back in Issued, as on serveKeyCreate.
func serveKeyRotate(h *Handler, c *call) error {
	rotated, err := h.acct.RotateAPIKey(c.r.Context(), account.As(c.p), c.id)
	if err != nil {
		return err
	}
	h.setIssued(c.w, rotated.Issued)
	c.answer(KeyCreatedResponse{Key: rotated.Plaintext.Reveal(), Details: keyView(&rotated.Key, h.acct.CountingRights(&rotated.Key, c.p.User), "", time.Now())})
	return nil
}

func serveKeyRevoke(h *Handler, c *call) error {
	if err := h.acct.RevokeAPIKey(c.r.Context(), c.p, c.id); err != nil {
		return err
	}
	c.done()
	return nil
}

// units is n units as a Duration, saturating where n units would overflow
// one, so account's own bounds see the sign and size the client sent
// rather than a wrapped value.
func units(n Count, unit time.Duration) time.Duration {
	limit := int64(math.MaxInt64 / unit)
	switch {
	case int64(n) > limit:
		return math.MaxInt64
	case int64(n) < -limit:
		return -math.MaxInt64
	}
	return time.Duration(n) * unit
}
