package accesswire

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/httpwire"
)

// SetupTokenHeader is the request header of [SetupScheme].
const SetupTokenHeader = "X-Auth-Setup-Token" //nolint:gosec // G101: a header's name, not a credential

// CodeSetupRefused refuses a call on a [SetupAccess] row, with one of the
// reasons below.
const CodeSetupRefused errcode.Code = "auth_setup_refused"

// The reasons of CodeSetupRefused.
const (
	ReasonSetupComplete      = "setup_complete"       // the app is set up, and such a call is over
	ReasonSetupTokenRequired = "setup_token_required" //nolint:gosec // G101: a reason, not a credential: the header is missing or empty
	ReasonSetupTokenInvalid  = "setup_token_invalid"  // it has another code than the live one
	ReasonSetupTooManyTries  = "too_many_tries"       // wrong codes from this address: wait RetryAfter
	ReasonSetupNeedsHTTPS    = "https_required"       // the code came in clear
	ReasonSetupHolds         = "holds_connection"     // the row holds its connection, which would outlive the setup
)

// SetupScheme is the table scheme of the rows with [SetupAccess]: the setup code
// that a command on the server prints, in the header [SetupTokenHeader]. A table with such a
// row lists it beside [Guard.Schemes], and no other table does, since httpwire
// refuses a scheme no row takes.
func SetupScheme() httpwire.Scheme {
	return httpwire.Scheme{Name: policy.SchemeSetup, Kind: httpwire.SchemeAPIKeyHeader, Param: SetupTokenHeader}
}

// SetupAccess is the Access of a call of the app's own that belongs to the
// first setup, before there is a person who could sign in: bringing a backup in,
// or choosing where the backups lie. The Guard admits it while nobody has set
// the app up, for the live setup code alone, which stays good for the setup
// itself, and asks for the code in every app and from everywhere
// ([account.Service.AdmitSetup]). [Principal] answers false in its handler. The
// row does not hold its connection.
//
// An app whose setup needs no code at home sets [account.Locality.Copy], so that
// it needs one once there is a backup: whoever sets the app up reads the backups
// as its owner.
func SetupAccess() httpwire.Access {
	return httpwire.Access{Class: httpwire.Key, Schemes: []string{policy.SchemeSetup}}
}

// admitSetup is Admit on a SetupAccess row.
func (g *Guard) admitSetup(r *http.Request, row string, holds bool) httpwire.Admission {
	if holds {
		return httpwire.Refuse(httpwire.Principal{}, &httpwire.Error{Code: CodeSetupRefused, Reason: ReasonSetupHolds, Message: "A call of the setup holds no connection."}, "")
	}
	ctx := r.Context()
	c := account.Client{Host: r.Host, UserAgent: r.UserAgent(), ClientAddr: g.authn.ClientAddr(r)}
	err := g.cfg.Accounts.AdmitSetup(ctx, c, masked.NewSecret(r.Header.Get(SetupTokenHeader)))
	if err == nil {
		return httpwire.Admitted(ctx, httpwire.KeyPrincipal(policy.SchemeSetup, nil), policy.SchemeSetup)
	}
	refused, known := setupRefusal(err)
	if !known {
		g.unread(ctx, err)
		return httpwire.Unknown()
	}
	ev := access.AuditEvent{Kind: gate.KindForbidden, Reason: strings.TrimPrefix(string(CodeSetupRefused), "auth_")}
	if ip := c.IP(); ip.IsValid() {
		ev.IP = ip.String()
	}
	g.log().InfoContext(ctx, "auth.setup.refused", refusalAttrs(&ev, "route", row)...)
	if g.cfg.Audit != nil {
		g.cfg.Audit(r, ev)
	}
	return httpwire.Refuse(httpwire.Principal{}, refused, "")
}

// unread logs err, which says nothing of the setup code.
func (g *Guard) unread(ctx context.Context, err error) {
	if ctx.Err() == nil {
		g.log().WarnContext(ctx, "access.setup_token.unavailable", "error_type", fmt.Sprintf("%T", err))
	}
}

// setupRefusal is what err, an error of account.Service.AdmitSetup, refuses
// with; not known where it is no refusal.
func setupRefusal(err error) (refused *httpwire.Error, known bool) {
	refused = &httpwire.Error{Code: CodeSetupRefused}
	limited, isLimited := errors.AsType[*ratelimit.RefusedError](err)
	switch {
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
	default:
		return nil, false
	}
	return refused, true
}
