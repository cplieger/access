package account

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/cplieger/access"
)

// The pending cookie: its seal purpose and lifetime, and the bound on its
// name plus value, past which a user agent drops it (RFC 6265bis §5.6).
const (
	pendingLinkPurpose  = "oidc-pending"
	pendingLinkLifetime = 10 * time.Minute
	maxCookieBytes      = 4096
)

// pendingLink is a single sign-on identity no account is linked to yet, as
// the pending cookie seals it.
type pendingLink struct {
	// Provision is the role CreatePendingOIDC creates the account with, set
	// when provisioning admitted the identity but its name was taken.
	Provision *access.Role `json:"provision,omitempty"`
	// Invite is the stored hash of the invite CreatePendingOIDC accepts, set
	// instead when an invite's callback found its name taken.
	Invite       string `json:"invite,omitempty"`
	Issuer       string `json:"iss"`
	Subject      string `json:"sub"`
	UsernameHint string `json:"hint,omitempty"`  // preferred_username as sent, display only
	Email        string `json:"email,omitempty"` // only when email_verified
	// Suggested is the default name for CreatePendingOIDC, set only when it
	// may create one; it may be taken too.
	Suggested string `json:"suggested,omitempty"`
	// AuthTime is the callback's verified auth_time in Unix seconds, zero
	// when the provider stated none: the sign-in time of a session made
	// from the link.
	AuthTime int64 `json:"auth_time,omitempty"`
}

func (p *pendingLink) identity() access.OIDCIdentity {
	return access.OIDCIdentity{Issuer: p.Issuer, Subject: p.Subject}
}

func (p *pendingLink) invite() access.Hash { return access.NewHash(p.Invite) }

// authTime is p.AuthTime as a time, zero when the provider stated none.
func (p *pendingLink) authTime() time.Time {
	if p.AuthTime == 0 {
		return time.Time{}
	}
	return time.Unix(p.AuthTime, 0)
}

// canCreate reports whether CreatePendingOIDC may create an account for p.
func (p *pendingLink) canCreate() bool { return p.Provision != nil || p.Invite != "" }

// pendingCookie is the pending cookie's config, derived from the session
// cookie's.
func (s *Service) pendingCookie() access.CookieConfig {
	return s.authn.Cookie().Derive("oidc_pending", http.SameSiteLaxMode)
}

// setPending seals p into the pending cookie on w for a request secure as
// secure. A link Seal refuses as too large, or whose cookie name and value
// pass maxCookieBytes, sets no cookie and is ErrPendingTooLarge.
func (s *Service) setPending(ctx context.Context, w http.ResponseWriter, secure bool, p *pendingLink) error {
	payload, err := json.Marshal(p)
	if err != nil {
		return err
	}
	sealed, err := s.pendingSealer.Seal(pendingLinkPurpose, payload, s.now().Add(pendingLinkLifetime))
	cfg := s.pendingCookie()
	switch {
	case errors.Is(err, access.ErrSealTooLarge), err == nil && len(cfg.CookieName(secure))+len(sealed) > maxCookieBytes:
		s.logger().WarnContext(ctx, "account: the OIDC pending link does not fit its cookie; none set", "payload_bytes", len(payload))
		return ErrPendingTooLarge
	case err != nil:
		return err
	}
	cfg.SetCookie(w, secure, sealed, int(pendingLinkLifetime/time.Second))
	return nil
}

// openPending is the pending link r's cookie seals; false when there is
// none, it does not open, or it names no identity.
func (s *Service) openPending(r *http.Request, secure bool) (pendingLink, bool) {
	cfg := s.pendingCookie()
	sealed := cfg.ReadCookie(r, secure)
	if sealed == "" {
		return pendingLink{}, false
	}
	payload, err := s.pendingSealer.Open(pendingLinkPurpose, sealed, s.now())
	if err != nil {
		return pendingLink{}, false
	}
	var p pendingLink
	if err := json.Unmarshal(payload, &p); err != nil || p.Issuer == "" || p.Subject == "" {
		return pendingLink{}, false
	}
	return p, true
}

// clearPending clears the pending cookie on w.
func (s *Service) clearPending(w http.ResponseWriter, secure bool) {
	cfg := s.pendingCookie()
	cfg.ClearCookie(w, secure)
}

// PendingOIDC answers the pending link r's cookie holds, admitted as
// OIDCStart is before the cookie is read; a cookie that is absent, lapsed or
// does not open is ErrNotFound. It writes nothing.
func (s *Service) PendingOIDC(c Client, r *http.Request) (PendingLinkView, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	if _, _, err := s.admitOIDC(c); err != nil {
		return PendingLinkView{}, err
	}
	p, ok := s.openPending(r, c.Secure)
	if !ok {
		return PendingLinkView{}, ErrNotFound
	}
	return PendingLinkView{
		Issuer: p.Issuer, UsernameHint: p.UsernameHint, Email: p.Email,
		SuggestedUsername: p.Suggested, CanCreate: p.canCreate(),
	}, nil
}
