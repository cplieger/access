// Package admission is what the gate's rows and accesshttp's routes share
// before a class decides: the plain refusal, authentication under Passive,
// and the answer, log line and audit decision for an Authenticate or
// RecordUse error. Each tree keeps its own classes.
package admission

import (
	"cmp"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/core/errcode"
)

// Codes is every code Answer answers.
var Codes = []errcode.Code{
	access.CodeAuthRequired, access.CodeSessionExpired, access.CodeInvalidCredentials, access.CodeKeyInvalid,
	access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeMixedCredentials,
}

// Plain is a's refusal of r when r did not arrive over HTTPS: Authenticate's
// own, made with no credential read, not even an API key that access.Config.PlainKeys
// would let in, and with its unlisted-proxy WARN. It is nil for a secure request.
func Plain(a *access.Authenticator, r *http.Request) error {
	if a.ClientAddr(r).Secure {
		return nil
	}
	bare := r.WithContext(r.Context())
	bare.Header = r.Header.Clone()
	bare.Header.Del("Authorization")
	_, err := a.Authenticate(bare)
	return err
}

// Authenticate authenticates r, under access.Passive when passive, and
// returns r with the context its handler runs under.
func Authenticate(a *access.Authenticator, r *http.Request, passive bool) (*http.Request, access.Principal, error) {
	if passive {
		r = r.WithContext(access.Passive(r.Context()))
	}
	p, err := a.Authenticate(r)
	return r, p, err
}

// Refusal is Answer's answer to one error.
type Refusal struct {
	Method access.Method // the refused credential's, for the audit event
	Reason string        // the audit event's reason
	Error  access.Error
	KeyID  int64 // the refused key's, for the audit event
	// Audit reports a refused credential, the one refusal the caller
	// audits: no credential, auth_https_required and a 503 count as no
	// failed sign-in (the standard's rule 12.2), and a request carrying
	// more than one credential is refused before either is read, which
	// rule 10.5 leaves to the request log.
	Audit bool
}

// Answer answers err, an error of Plain, Authenticate or RecordUse, on the
// route tree names. An error access.ErrorFor maps outside Codes is the
// verifier's own breakage, answered 503 accounts_unavailable and logged at
// ERROR; an outage logs a WARN; an error carrying r's ended context logs at
// DEBUG, since only r.Context().Err() tells a client walking away.
func Answer(r *http.Request, log *slog.Logger, tree, route string, err error) Refusal {
	e, mapped := access.ErrorFor(err)
	mapped = mapped && slices.Contains(Codes, e.Code)
	ctx := r.Context()
	switch ctxErr := ctx.Err(); {
	case ctxErr != nil && errors.Is(err, ctxErr):
		log.DebugContext(ctx, "access.request.ended", "part", tree, "route", route, "error_type", errclass.Of(err))
	case !mapped:
		log.ErrorContext(ctx, "access.credential.error_unknown", "part", tree, "route", route, "error_type", errclass.Of(err))
	case e.Code == access.CodeAccountsUnavailable:
		log.WarnContext(ctx, "access.credential.unavailable", "part", tree, "route", route, "error_type", errclass.Of(err))
	default:
	}
	if !mapped {
		return Refusal{Error: access.NewError(access.CodeAccountsUnavailable, "", err)}
	}
	rf := Refusal{Error: e}
	switch e.Code {
	case access.CodeAuthRequired, access.CodeAccountsUnavailable, access.CodeHTTPSRequired, access.CodeMixedCredentials:
		return rf
	default:
	}
	rf.Audit = true
	// Only a custom verifier's refusal carries no reason.
	rf.Reason = cmp.Or(failreason.Of(err), failreason.CredentialInvalid)
	if ice, ok := errors.AsType[*access.InvalidCredentialError](err); ok {
		rf.Method, rf.KeyID = ice.Method, ice.KeyID
	}
	return rf
}
