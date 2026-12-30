package accesswire

import (
	"context"
	"errors"
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpwire"
)

// SetupTokenHeader is the request header that carries the setup code from the
// server's log to a call [Guard.AdmitSetup] admits.
const SetupTokenHeader = "X-Auth-Setup-Token"

// CodeSetupRefused refuses a call of the first setup, with one of the reasons
// below. It is a 403: in httpwire a call's own refusal is never a 401, as the
// setup's own routes answer.
const CodeSetupRefused errcode.Code = "auth_setup_refused"

// The reasons of CodeSetupRefused.
const (
	ReasonSetupComplete      = "setup_complete"       // the app is set up, and such a call is over
	ReasonSetupTokenRequired = "setup_token_required" // the header is missing or empty
	ReasonSetupTokenInvalid  = "setup_token_invalid"  // it has another code than the live one
	ReasonSetupTooManyTries  = "too_many_tries"       // wrong codes from this address: wait RetryAfter
	ReasonSetupNeedsHTTPS    = "https_required"       // the code came in clear
)

// SetupSpecs is the catalog entry of CodeSetupRefused, a set for
// httpwire.NewCatalog or an adapter's Specs. Each call answers a new map.
func SetupSpecs() map[errcode.Code]httpwire.Spec {
	return map[errcode.Code]httpwire.Spec{CodeSetupRefused: {
		Status: http.StatusForbidden, NoEffect: true,
		Remediation: "Look up the setup code in the server's log and send it again. After the setup, sign in instead.",
	}}
}

// SetupCodes are the codes [Guard.AdmitSetup] refuses with, for the Codes of
// each row whose call asks it: CodeSetupRefused, and httpwire's
// store_unavailable while the accounts cannot be read.
func SetupCodes() []errcode.Code {
	return []errcode.Code{CodeSetupRefused, httpwire.CodeStoreUnavailable}
}

// AdmitSetup admits a call of the app's own that belongs to the first setup, on
// a Public row, before there is a person who could sign in: bringing a backup
// in, or choosing where the backups lie. It answers nil while nobody has set
// the app up and the request has the live setup code in [SetupTokenHeader],
// which stays good for the setup itself. It asks for the code in every app and
// from everywhere ([account.Service.AdmitSetup]). ctx is the call's, as this
// Guard's Admit gave it. A refusal is an *httpwire.Error to return as it is.
func (g *Guard) AdmitSetup(ctx context.Context) error {
	r, ok := ctx.Value(publicKey{}).(*http.Request)
	if !ok {
		return errNotPublic
	}
	c := account.Client{Host: r.Host, UserAgent: r.UserAgent(), ClientAddr: g.authn.ClientAddr(r)}
	err := g.cfg.Accounts.AdmitSetup(ctx, c, access.NewSecret(r.Header.Get(SetupTokenHeader)))
	limited, isLimited := errors.AsType[*ratelimit.RefusedError](err)
	refused := &httpwire.Error{Code: CodeSetupRefused}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, account.ErrSetupComplete):
		refused.Reason, refused.Message = ReasonSetupComplete, "The app is set up already."
	case errors.Is(err, account.ErrSetupTokenRequired):
		refused.Reason, refused.Message = ReasonSetupTokenRequired, "The setup code is missing."
	case errors.Is(err, access.ErrTokenInvalid):
		refused.Reason, refused.Message = ReasonSetupTokenInvalid, "The setup code is not right."
	case isLimited:
		refused.Reason, refused.Message, refused.RetryAfter = ReasonSetupTooManyTries, "Too many wrong codes. Try again later.", limited.RetryAfter
	case errors.Is(err, access.ErrHTTPSRequired):
		refused.Reason, refused.Message = ReasonSetupNeedsHTTPS, "The setup needs HTTPS."
	case errors.Is(err, access.ErrAuthBackend), errors.Is(err, account.ErrServiceClosed), errors.Is(err, account.ErrRulesInvalid):
		return &httpwire.Error{Code: httpwire.CodeStoreUnavailable}
	default:
		return err
	}
	return refused
}

var errNotPublic = errors.New("accesswire: AdmitSetup: the call is on no Public row this Guard admitted")
