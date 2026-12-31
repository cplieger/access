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
	"net/url"
	"slices"
	"strings"

	"github.com/cplieger/access/internal/oidcfail"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc/internal/discovery"
	"github.com/cplieger/access/oidc/internal/jsonmember"
	"golang.org/x/oauth2"
)

// tokenOnly are the claims the ID token alone states: who signed in where,
// when, and how strongly (OpenID Connect Core 1.0 §2). UserInfo is about the
// person, not about this sign-in, so there they count for nothing.
var tokenOnly = []string{"iss", "sub", "aud", "azp", "exp", "iat", "nbf", "auth_time", "nonce", claimACR, claimAMR, "at_hash", "c_hash", "sid"}

// errUserInfo is an answer of the UserInfo endpoint that is not used.
var errUserInfo = errors.New("oidc: the UserInfo answer is not used")

// complement adds to c, the claims of the verified ID token m, what m does not
// state, or states as null, and the provider's UserInfo endpoint does: a claim
// of needed, which the caller's rules read, or the person's name. It asks once,
// with token, the access token of this sign-in, and only while one of them is
// missing. Without an answer a rule could not be judged, so a missing claim of needed fails the
// flow as a provider that could not be reached; a missing name is logged. It
// answers where each of needed, and the name, was stated.
func (p *Provider) complement(ctx context.Context, token *oauth2.Token, m map[string]jsontext.Value, needed []string, c *wiring.OIDCClaims) (stated, error) {
	from := inToken(m, needed, c)
	needed = unstated(m, needed)
	if p.userInfo == "" || c.Name() != "" && len(needed) == 0 {
		return from, nil
	}
	u, _, status, err := p.askUserInfo(ctx, token, c.Identity.Subject)
	switch {
	case err != nil && len(needed) > 0:
		return nil, oidcfail.Discovery(status, err)
	case err != nil:
		// A transport's own text can hold the endpoint, whose query can be a secret.
		reason := fmt.Sprintf("%T", err)
		if errors.Is(err, errUserInfo) {
			reason = err.Error()
		}
		p.log().WarnContext(ctx, "oidc: the provider's UserInfo endpoint gave no usable answer, so this sign-in has no name from it", "status", status, "reason", reason)
		return from, nil
	}
	if _, stated := nonNull(m, "email"); !stated {
		c.Email, c.EmailVerified = u.Email, u.EmailVerified
	}
	if _, stated := nonNull(m, "preferred_username"); !stated {
		c.PreferredUsername = u.PreferredUsername
	}
	for _, name := range needed {
		if v, answered := u.Strings[name]; answered {
			c.Strings[name] = v
			from[name] = atUserInfo
		}
	}
	if from[theName] == "" && c.Name() != "" {
		from[theName] = atUserInfo
	}
	return from, nil
}

// unstated are the claims of needed that UserInfo may state in the place of m.
// Its word on an address is about its own, not the token's.
func unstated(m map[string]jsontext.Value, needed []string) []string {
	_, address := nonNull(m, "email")
	return slices.DeleteFunc(slices.Clone(needed), func(name string) bool {
		_, stated := nonNull(m, name)
		return stated || slices.Contains(tokenOnly, name) || name == "email_verified" && address
	})
}

// askUserInfo is the UserInfo endpoint's claims about subject (Core 1.0 §5.3):
// one GET with token as a Bearer credential, following no redirect. An answer
// other than a 200 of one application/json object whose sub is subject is
// errUserInfo, with its status, 0 for a 200 that is not used. No error carries
// the token or the endpoint's query. A transport's own error is returned as it
// is, so its text goes to no log. It answers the members too.
func (p *Provider) askUserInfo(ctx context.Context, token *oauth2.Token, subject string) (c wiring.OIDCClaims, u map[string]jsontext.Value, status int, err error) {
	if token.AccessToken == "" || !strings.EqualFold(token.Type(), "Bearer") {
		return c, nil, 0, fmt.Errorf("%w: the token response had no Bearer access token", errUserInfo)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfo, http.NoBody)
	if err != nil {
		return c, nil, 0, errUserInfo
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := discovery.NoRedirect(p.cfg.HTTPClient).Do(req)
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		err = urlErr.Err
	}
	if err != nil {
		return c, nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c, nil, resp.StatusCode, errUserInfo
	}
	if kind, _, typeErr := mime.ParseMediaType(resp.Header.Get("Content-Type")); typeErr != nil || kind != "application/json" {
		return c, nil, 0, fmt.Errorf("%w: it is not application/json", errUserInfo)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return c, nil, 0, err
	}
	u, err = jsonmember.Object(body)
	if err != nil {
		return c, nil, 0, fmt.Errorf("%w: %w", errUserInfo, err)
	}
	if sub, ok := jsonmember.String(u["sub"]); !ok || sub != subject {
		return c, nil, 0, fmt.Errorf("%w: its sub is not the ID token's", errUserInfo)
	}
	for _, name := range tokenOnly {
		delete(u, name)
	}
	c, err = decodeClaims(u)
	if err != nil {
		return c, nil, 0, fmt.Errorf("%w: a claim is of the wrong type", errUserInfo)
	}
	return c, u, 0, nil
}

func (p *Provider) log() *slog.Logger {
	if p.cfg.Logger != nil {
		return p.cfg.Logger
	}
	return slog.Default()
}
