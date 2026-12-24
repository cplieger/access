package oidc

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc/internal/bodycap"
	"github.com/cplieger/access/oidc/internal/discovery"
	"github.com/cplieger/access/oidc/internal/jsonmember"
	"golang.org/x/oauth2"
)

const (
	// claimEmail is a claim and the scope that asks for it (Core 1.0 §5.4).
	claimEmail = "email"
	// claimGroups is no standard claim; the providers that have it agree on
	// it.
	claimGroups = "groups"
)

// userInfoClaims are what addUserInfo takes over. Nothing that says who
// somebody is, or when they proved it, ever comes from there.
var userInfoClaims = []string{"preferred_username", claimEmail, claimGroups}

// addUserInfo asks the UserInfo endpoint for what the ID token left out of c.
// An answer whose sub is not the ID token's must not be used (Core 1.0
// §5.3.2) and is access.ErrOIDCTokenInvalid; every other failure is only
// logged, for whoever has an account does not need these claims.
func (p *Provider) addUserInfo(ctx context.Context, tok *oauth2.Token, c *wiring.OIDCClaims) error {
	if c.PreferredUsername != "" && (!p.cfg.Groups || c.Strings[claimGroups] != nil) {
		return nil
	}
	m, err := p.askUserInfo(ctx, tok)
	if err == nil {
		if sub, ok := jsonmember.String(m["sub"]); !ok || sub != c.Identity.Subject {
			return fmt.Errorf("%w: the UserInfo answer is about another sub", access.ErrOIDCTokenInvalid)
		}
		err = fillClaims(c, m)
	}
	if err != nil {
		p.logger().WarnContext(ctx, "the login service did not say more about somebody than their ID token", "error", err)
	}
	return nil
}

// fillClaims fills what c lacks from m.
func fillClaims(c *wiring.OIDCClaims, m map[string]jsontext.Value) error {
	more, err := decodeClaims(m)
	if err != nil {
		return errors.New("oidc: a claim of the UserInfo answer is of the wrong kind")
	}
	if c.PreferredUsername == "" {
		c.PreferredUsername = more.PreferredUsername
	}
	if c.Email == "" {
		c.Email, c.EmailVerified = more.Email, more.EmailVerified
	}
	for name, v := range more.Strings {
		if c.Strings[name] == nil && slices.Contains(userInfoClaims, name) {
			c.Strings[name] = v
		}
	}
	return nil
}

// askUserInfo sends the access token as a Bearer header (RFC 6750 §2.1),
// follows no redirect, and reads one JSON object. No error names the URL.
func (p *Provider) askUserInfo(ctx context.Context, tok *oauth2.Token) (map[string]jsontext.Value, error) {
	if p.userInfo == "" {
		return nil, errors.New("oidc: the provider names no UserInfo endpoint with https")
	}
	if !strings.EqualFold(tok.Type(), "Bearer") {
		return nil, errors.New("oidc: the access token is no Bearer token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfo, http.NoBody)
	if err != nil {
		return nil, errors.New("oidc: the UserInfo endpoint is no address")
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Accept", "application/json")
	res, err := discovery.NoRedirect(p.cfg.HTTPClient).Do(req)
	if err != nil {
		return nil, errors.New("oidc: the UserInfo endpoint could not be reached")
	}
	defer res.Body.Close() //nolint:errcheck // read only
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: the UserInfo endpoint answered %d", res.StatusCode)
	}
	if kind, _, bad := mime.ParseMediaType(res.Header.Get("Content-Type")); bad != nil || kind != "application/json" {
		return nil, errors.New("oidc: the UserInfo answer is not JSON; a signed one is not supported")
	}
	body, err := io.ReadAll(res.Body)
	if errors.Is(err, bodycap.ErrTooLarge) {
		return nil, bodycap.ErrTooLarge
	}
	if err != nil {
		return nil, errors.New("oidc: the UserInfo answer broke off")
	}
	m, err := jsonmember.Object(body)
	if err != nil {
		return nil, errors.New("oidc: the UserInfo answer is not one JSON object")
	}
	return m, nil
}

func (p *Provider) logger() *slog.Logger {
	if p.cfg.Logger != nil {
		return p.cfg.Logger
	}
	return slog.Default()
}
