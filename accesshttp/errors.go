package accesshttp

import (
	"errors"
	"net/http"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/ceremonyfail"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
)

// ceremony is the code a WebAuthn finish route answers its refusal with.
type ceremony int

const (
	ceremonyNone ceremony = iota
	ceremonyAssertion
	ceremonyRegistration
)

// requestError is a transport refusal of the body, query or path value,
// with the fields it refused.
type requestError struct {
	code   errcode.Code
	reason string
	fields errcode.FieldErrors
}

func (e *requestError) Error() string { return "accesshttp: " + string(e.code) + ": " + e.reason }

// refused is a requestError keeping, of fs, the first access.MaxFields that
// pass errcode.Field.Valid: a client's member name outside errcode's path
// grammar is left out while the refusal still answers.
func refused(code errcode.Code, reason string, fs ...errcode.Field) error {
	return &requestError{code: code, reason: reason, fields: validFields(fs)}
}

// refusedField is a refusal with one field at path, a member name.
func refusedField(code errcode.Code, path string, field errcode.Code) error {
	return refused(code, "", errcode.Field{Path: path, Code: field})
}

// sentinelCodes maps the plain sentinels; classify checks the
// authentication errors and the typed errors first, then these in order.
var sentinelCodes = []struct {
	err    error
	code   errcode.Code
	reason string
}{
	{errMethodNotAllowed, access.CodeMethodNotAllowed, ""},
	{errCrossOrigin, access.CodeCrossOrigin, ""},
	{errNoDocument, access.CodeNotFound, ""},
	{account.ErrSessionRequired, access.CodePersonRequired, ""},
	{access.ErrHashBusy, access.CodeBusy, ""},
	{access.ErrTaskRequired, access.CodeTaskRequired, ""},
	{account.ErrMailBusy, access.CodeMailBusy, ""},
	{account.ErrMailOff, access.CodeMailOff, ""},
	{access.ErrBreachCheckUnavailable, access.CodeBreachCheckUnavailable, ""},
	{account.ErrRulesInvalid, access.CodeAccountsUnavailable, ""},
	// These reach no route of ours. An app handler mapping one answers a store or a
	// wiring the operator must repair, or an app that is still to be set up.
	{account.ErrNoOwner, access.CodeAccountsUnavailable, ""},
	{account.ErrNotSetUp, access.CodeAccountsUnavailable, ""},
	{account.ErrNotSingleUser, access.CodeAccountsUnavailable, ""},
	{account.ErrTTLTooLong, access.CodeInvalidBody, ReasonTTLTooLong},
	{account.ErrTTLNegative, access.CodeInvalidBody, ReasonTTLNegative},
	{account.ErrNoChange, access.CodeInvalidBody, ReasonNoChange},
	{account.ErrNoRights, access.CodeInvalidBody, ReasonNoRights},
	{account.ErrKeyExpiryInvalid, access.CodeInvalidBody, ReasonExpiryInvalid},
	{access.ErrOIDCRedirectTooLong, access.CodeInvalidBody, ReasonRedirectTooLong},
	{account.ErrCurrentPasswordRequired, access.CodeInvalidBody, ReasonCurrentPasswordRequired},
	{access.ErrPasskeyResponseTooLarge, access.CodeBodyTooLarge, ""},
	{account.ErrUsernameTaken, access.CodeUsernameTaken, ""},
	{account.ErrKeyLabelTaken, access.CodeKeyLabelTaken, ""},
	{account.ErrPasswordOwnerOnly, access.CodePasswordOwnerOnly, ""},
	{account.ErrSetupComplete, access.CodeSetupComplete, ""},
	{account.ErrSetupTokenRequired, access.CodeSetupTokenRequired, ""},
	{access.ErrTokenInvalid, access.CodeTokenInvalid, ""},
	{account.ErrLastSecondFactor, access.CodeLastMethod, ReasonLastSecondFactor},
	{account.ErrOwnerNeedsBreakGlass, access.CodeLastMethod, account.ReasonOwnerNeedsBreakGlass},
	{account.ErrLastMethod, access.CodeLastMethod, ""},
	{account.ErrKeyRequired, access.CodeKeyRequired, ""},
	{account.ErrTreeChanged, access.CodeTreeChanged, ""},
	{account.ErrOIDCIdentityTaken, access.CodeIdentityTaken, ""},
	{account.ErrAlreadyLinked, access.CodeAlreadyLinked, ""},
	{account.ErrDuplicateCredential, access.CodeDuplicateCredential, ""},
	{account.ErrUnknownRight, access.CodeUnknownRight, ""},
	{account.ErrPasskeysUnavailable, access.CodePasskeysUnavailable, ""},
	{access.ErrCeremonyInvalid, access.CodeCeremonyInvalid, ""},
	{access.ErrNotDiscoverable, access.CodeNotDiscoverable, ""},
	{access.ErrUnknownCredential, access.CodeUnknownCredential, ""},
	{account.ErrOIDCUnavailable, access.CodeOIDCUnavailable, ""},
	{access.ErrOIDCKeysStale, access.CodeOIDCProviderUnavailable, ""},
	{access.ErrOIDCDiscovery, access.CodeOIDCProviderUnavailable, ""},
	{access.ErrOIDCProviderInvalid, access.CodeOIDCProviderUnavailable, ""},
	{account.ErrSessionGone, access.CodeSessionExpired, ReasonSessionGone},
	{account.ErrPendingTooLarge, access.CodeOIDCFailed, ReasonPendingTooLarge},
	{account.ErrConfirmRequired, access.CodeOIDCFailed, ReasonConfirmRequired},
	{access.ErrOIDCStaleAuthentication, access.CodeOIDCFailed, ReasonStaleAuthentication},
	{access.ErrOIDCFlowInvalid, access.CodeOIDCFailed, ReasonFlowInvalid},
	{access.ErrOIDCStateLost, access.CodeOIDCStateLost, ""},
	{access.ErrOIDCExchange, access.CodeOIDCFailed, ReasonExchangeFailed},
	{access.ErrOIDCTokenInvalid, access.CodeOIDCFailed, ReasonTokenInvalid},
	{access.ErrOIDCNonceMismatch, access.CodeOIDCFailed, ReasonNonceMismatch},
	{account.ErrProvisioningDisabled, access.CodeForbidden, ReasonProvisioningDisabled},
	{account.ErrNotAdmitted, access.CodeForbidden, ReasonNotAdmitted},
	{account.ErrNotFound, access.CodeNotFound, ""},
	{account.ErrInvalidCredentials, access.CodeInvalidCredentials, ""},
	{account.ErrCodeInvalid, access.CodeCodeInvalid, ""},
	{account.ErrCodeMalformed, access.CodeInvalidBody, ""},
	{account.ErrSecondFactorProofRequired, access.CodeInvalidBody, ReasonSecondFactorProofRequired},
	{account.ErrSecondFactorHeld, access.CodeSecondFactorRequired, ReasonSecondFactorHeld},
	{account.ErrPasswordRequired, access.CodeForbidden, ReasonTOTPNeedsPassword},
	{account.ErrEnrolNeedsKnownDevice, access.CodeSecondFactorRequired, ReasonEnrolNeedsKnownDevice},
	{account.ErrResetLeavesEnrolment, access.CodeSecondFactorRequired, ReasonEnrolNeedsKnownDevice},
	{account.ErrEnableWithoutSecondFactor, access.CodeSecondFactorRequired, ReasonEnableWithoutSecondFactor},
	{account.ErrSecondFactorRequired, access.CodeSecondFactorRequired, ""},
	{account.ErrNoUsableMethod, access.CodeForbidden, ReasonNoUsableMethod},
	{account.ErrSecondFactorUnusable, access.CodeForbidden, ReasonNoUsableMethod},
	{account.ErrSecondFactorUnavailable, access.CodeSecondFactorUnavailable, ""},
	{account.ErrTOTPDisabled, access.CodeTOTPDisabled, ""},
	{account.ErrRegistrationClosed, access.CodeRegistrationClosed, ""},
	{account.ErrRegistrationFull, access.CodeRegistrationClosed, ReasonRegistrationFull},
	{account.ErrSSOOnly, access.CodeSSOOnly, ""},
	{account.ErrUnknownSSOMode, access.CodeInvalidBody, ""},
}

// routeError maps err for a route answering codes. broken reports a code
// outside them, or an error the mapping does not name: a contract break
// with account, so a route never answers a code its descriptor lacks.
func routeError(err error, cer ceremony, codes []errcode.Code) (e access.Error, broken bool) {
	e, ok := classify(err, cer)
	if pe, is := errors.AsType[*account.PolicyError](err); is && e.Code == access.CodeRightRequired && !slices.Contains(codes, e.Code) {
		// The app's own Policy asks a right of an operation access asks none of.
		e = access.NewError(access.CodeForbidden, pe.Reason, err)
		e.Right = pe.Right
	}
	return e, !ok || !slices.Contains(codes, e.Code)
}

// classify is the one error-to-code mapping. It reports false for an error the
// table does not name, which the caller answers as a contract break.
func classify(err error, cer ceremony) (access.Error, bool) {
	if e, ok := access.ErrorFor(err); ok {
		return e, true
	}
	if right, ok := missingRight(err); ok {
		return access.RightRequired(right, err), true
	}
	code, reason, ok := typedCode(err)
	if !ok {
		code, reason, ok = sentinelCode(err)
	}
	if !ok {
		if _, refused := errors.AsType[*ceremonyfail.Error](err); !refused {
			return access.Error{}, false
		}
		if code, ok = ceremonyCode(cer); !ok {
			return access.Error{}, false
		}
	}
	e := access.NewError(code, reason, err)
	if refused, isRefused := errors.AsType[*ratelimit.RefusedError](err); isRefused {
		e.RetryAfter = refused.RetryAfter
	}
	return e, true
}

// missingRight is the right whose lack err refuses its principal for.
func missingRight(err error) (right string, ok bool) {
	if re, is := errors.AsType[*account.RightError](err); is {
		return re.Right, true
	}
	if pe, is := errors.AsType[*account.PolicyError](err); is && pe.Reason == account.ReasonRightRequired {
		return pe.Right, true
	}
	return "", false
}

func sentinelCode(err error) (code errcode.Code, reason string, ok bool) {
	for _, s := range sentinelCodes {
		if errors.Is(err, s.err) {
			return s.code, s.reason, true
		}
	}
	return "", "", false
}

// ceremonyCode is cer's code for a finish's refusal the table does not
// otherwise name (a *ceremonyfail.Error); false off a WebAuthn finish.
func ceremonyCode(cer ceremony) (errcode.Code, bool) {
	switch cer {
	case ceremonyAssertion:
		return access.CodeAssertionFailed, true
	case ceremonyRegistration:
		return access.CodeRegistrationFailed, true
	default:
		return "", false
	}
}

// providerCode maps what a login service answered, or did not.
func providerCode(err error) (code errcode.Code, reason string, ok bool) {
	if ee, is := errors.AsType[*access.OIDCExchangeError](err); is && !ownRefusal(ee) {
		return access.CodeOIDCProviderUnavailable, ReasonExchangeFailed, true
	}
	if pe, is := errors.AsType[*access.OIDCProviderError](err); is {
		code := access.CodeOIDCProviderUnavailable
		switch pe.Code {
		// OpenID Connect Core 1.0 §3.1.2.6 has more answers about the person,
		// and Keycloak says temporarily_unavailable to somebody who signed in
		// from another tab meanwhile.
		case "access_denied", "other", "temporarily_unavailable":
			code = access.CodeOIDCFailed
		}
		return code, providerErrorPrefix + pe.Code, true
	}
	return "", "", false
}

// ownRefusal reports whether a token endpoint refused what the person brought:
// their code (invalid_grant), or by a code RFC 6749 §5.2 does not have, such as
// Entra's interaction_required. Its other codes, a failure and no answer are
// about the app or the provider.
func ownRefusal(e *access.OIDCExchangeError) bool {
	return e.Code == "invalid_grant" || e.Code == "other" && e.Status < http.StatusInternalServerError
}

// typedCode maps the error types whose fields carry the Reason.
func typedCode(err error) (code errcode.Code, reason string, ok bool) {
	if re, is := errors.AsType[*requestError](err); is {
		return re.code, re.reason, true
	}
	if _, is := errors.AsType[*http.MaxBytesError](err); is {
		return access.CodeBodyTooLarge, "", true
	}
	if _, is := errors.AsType[*ratelimit.RefusedError](err); is {
		return access.CodeRateLimited, "", true
	}
	if ue, is := errors.AsType[*account.UsernameError](err); is {
		return access.CodeUsernameInvalid, ue.Reason, true
	}
	if te, is := errors.AsType[*account.TextError](err); is {
		return access.CodeInvalidBody, textReason(te.Field, te.Reason), true
	}
	if le, is := errors.AsType[*account.LogFilterError](err); is {
		return access.CodeBadQuery, le.Reason, true
	}
	if pe, is := errors.AsType[*access.PasswordError](err); is {
		return access.CodePasswordRejected, string(pe.Reason), true
	}
	if oe, is := errors.AsType[*access.OriginError](err); is {
		return access.CodeOriginRefused, string(oe.Reason), true
	}
	if ce, is := errors.AsType[*account.CodeError](err); is {
		return access.CodeCodeInvalid, ce.Reason, true
	}
	if _, is := errors.AsType[*account.MalformedError](err); is {
		return access.CodeInvalidBody, "", true
	}
	if pe, is := errors.AsType[*account.PolicyError](err); is {
		return access.CodeForbidden, pe.Reason, true
	}
	return providerCode(err)
}
