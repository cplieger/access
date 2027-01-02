package accesshttp

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
)

// The access.Error Reason values accesshttp assigns itself, in Reasons order.
const (
	ReasonTTLTooLong              = "ttl_too_long"
	ReasonTTLNegative             = "ttl_negative"
	ReasonNoChange                = "no_change"
	ReasonNoRights                = "no_rights" // a user, an invite or a key without a single right
	ReasonExpiryInvalid           = "expiry_invalid"
	ReasonRedirectTooLong         = "redirect_too_long"
	ReasonCurrentPasswordRequired = "current_password_required"
	ReasonSessionGone             = "session_gone"
	ReasonPendingTooLarge         = "pending_too_large"
	ReasonStaleAuthentication     = "stale_authentication"
	ReasonFlowInvalid             = "flow_invalid"
	ReasonExchangeFailed          = "exchange_failed"
	ReasonTokenInvalid            = "token_invalid"
	ReasonNonceMismatch           = "nonce_mismatch"
	ReasonProvisioningDisabled    = "provisioning_disabled"
	ReasonNotAdmitted             = "not_admitted"
	ReasonConfirmRequired         = "confirm_required"         // auth_oidc_failed: the pending link needs a new provider sign-in
	ReasonTrailingData            = "trailing_data"            // bad_body: data after the JSON value
	ReasonMalformedJSON           = "malformed_json"           // bad_body: the body is not one JSON value, repeats a member name or holds invalid UTF-8
	ReasonContentType             = "content_type"             // unsupported_media_type: the body is not application/json
	ReasonBody                    = "body"                     // bad_body: the body is unreadable; invalid_body: it is not an object
	ReasonUnknownField            = "unknown_field"            // invalid_body: a key the request type lacks
	ReasonTokenInQuery            = "token_in_query"           // bad_query: a token route got a token in its URL
	ReasonRegistrationFull        = "full"                     // auth_registration_closed: sign-up is open but at its cap
	ReasonEnrolNeedsKnownDevice   = "enrol_needs_known_device" // auth_second_factor_required at a password sign-in
	ReasonNoUsableMethod          = "no_usable_method"         // auth_forbidden: the app allows no next step
	// ReasonSecondFactorProofRequired is invalid_body: a change that
	// needs a current second factor carried none.
	ReasonSecondFactorProofRequired = "second_factor_proof_required"
	ReasonLastSecondFactor          = "last_second_factor"  // auth_last_method: the rule needs the factor kept
	ReasonSecondFactorHeld          = "second_factor_held"  // auth_second_factor_required: step up with the factor
	ReasonTOTPNeedsPassword         = "totp_needs_password" // auth_forbidden: TOTP protects only a password
	// ReasonEnableWithoutSecondFactor is auth_second_factor_required: an
	// admin turning the rule on holds no usable second factor.
	ReasonEnableWithoutSecondFactor = "enable_without_second_factor"
	// ReasonFullSignIn is auth_recent_auth_required: the action needs a
	// recent full sign-in, which an authenticator-app code alone is not.
	ReasonFullSignIn = failreason.FullSignIn
	// ReasonOldCookie is auth_session_expired: the session ended because a
	// cookie it had before its last change came back after the new one was in
	// use, so two hold copies of it. Say so on the sign-in page.
	ReasonOldCookie = failreason.OldCookie
	// ReasonKeyManages is auth_https_required: the API key may manage people, API keys or
	// backups, or set up the sign-in, so it works over HTTPS alone, where another key works over plain HTTP at home
	// (access.Config.PlainKeys). It was sent in clear: say that a new one is due.
	ReasonKeyManages = failreason.KeyManages
	// ReasonSecretInClear is auth_https_required on a row of the app's own, by the guard of
	// accesswire: the call can carry a secret, so an API key makes it over HTTPS alone. If
	// it did, the secret was sent in clear: say that it has to be changed.
	ReasonSecretInClear = failreason.SecretInClear
)

// ownReasons is accesshttp's part of Reasons.
var ownReasons = []string{
	ReasonTTLTooLong, ReasonTTLNegative, ReasonNoChange, ReasonNoRights, ReasonExpiryInvalid, ReasonRedirectTooLong,
	ReasonCurrentPasswordRequired, ReasonSessionGone, ReasonPendingTooLarge, ReasonStaleAuthentication,
	ReasonFlowInvalid, ReasonExchangeFailed, ReasonTokenInvalid, ReasonNonceMismatch,
	ReasonProvisioningDisabled, ReasonNotAdmitted, ReasonConfirmRequired,
	ReasonTrailingData, ReasonMalformedJSON, ReasonContentType, ReasonBody,
	ReasonUnknownField, ReasonTokenInQuery, ReasonRegistrationFull, ReasonEnrolNeedsKnownDevice, ReasonNoUsableMethod,
	ReasonSecondFactorProofRequired, ReasonLastSecondFactor, ReasonSecondFactorHeld, ReasonTOTPNeedsPassword,
	ReasonEnableWithoutSecondFactor, ReasonFullSignIn, ReasonOldCookie, ReasonKeyManages, ReasonSecretInClear,
}

// providerErrorPrefix starts the Reason of an IdP's own error answer, which
// carries the IdP's error code after it.
const providerErrorPrefix = "provider_error:"

// Reasons returns every fixed access.Error Reason, each once, in a stable order:
// accesshttp's own, then access's PasswordRejections, account's PolicyReasons,
// CodeReasons, UsernameReasons, TextErrors and LogFilterReasons, and access's
// OriginRejections.
// One family stays open and is not listed: "provider_error:" followed by
// an IdP's error code on auth_oidc_failed.
func Reasons() []string {
	all := append([]string{}, ownReasons...)
	for _, r := range access.PasswordRejections() {
		all = append(all, string(r))
	}
	all = append(all, account.PolicyReasons()...)
	all = append(all, account.CodeReasons()...)
	all = append(all, account.UsernameReasons()...)
	for _, te := range account.TextErrors() {
		all = append(all, textReason(te.Field, te.Reason))
	}
	all = append(all, account.LogFilterReasons()...)
	all = append(all, originReasons...)
	seen := make(map[string]bool, len(all))
	out := all[:0]
	for _, r := range all {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// textReason is the wire Reason of a *account.TextError.
func textReason(field, reason string) string { return field + "_" + reason }
