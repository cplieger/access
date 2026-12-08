package accesshttp

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
)

// The access.Error Reason values accesshttp assigns itself, in Reasons order.
const (
	ReasonTTLTooLong               = "ttl_too_long"
	ReasonTTLNegative              = "ttl_negative"
	ReasonNoChange                 = "no_change"
	ReasonExpiryInvalid            = "expiry_invalid"
	ReasonRedirectTooLong          = "redirect_too_long"
	ReasonCurrentPasswordRequired  = "current_password_required"
	ReasonSessionGone              = "session_gone"
	ReasonPendingTooLarge          = "pending_too_large"
	ReasonStaleAuthentication      = "stale_authentication"
	ReasonFlowInvalid              = "flow_invalid"
	ReasonExchangeFailed           = "exchange_failed"
	ReasonTokenInvalid             = "token_invalid"
	ReasonNonceMismatch            = "nonce_mismatch"
	ReasonProvisioningDisabled     = "provisioning_disabled"
	ReasonNotAdmitted              = "not_admitted"
	ReasonConfirmRequired          = "confirm_required" // auth_oidc_failed: the pending link needs a new provider sign-in
	ReasonReenableNeedsOtherMethod = failreason.ReenableNeedsOtherMethod
	ReasonTrailingData             = "trailing_data"            // auth_bad_request: data after the JSON value
	ReasonMalformedJSON            = "malformed_json"           // auth_bad_request: the body is not one JSON value, repeats a member name or holds invalid UTF-8
	ReasonContentType              = "content_type"             // auth_bad_request: the body is not application/json
	ReasonBody                     = "body"                     // auth_bad_request: the body is unreadable or not an object
	ReasonUnknownField             = "unknown_field"            // auth_bad_request: a key the request type lacks
	ReasonTokenInQuery             = "token_in_query"           // auth_bad_request: a token route got a token in its URL
	ReasonEnrolNeedsKnownDevice    = "enrol_needs_known_device" // auth_second_factor_required at a password sign-in
	ReasonNoUsableMethod           = "no_usable_method"         // auth_forbidden: the app allows no next step
	// ReasonSecondFactorProofRequired is auth_bad_request: a change that
	// needs a current second factor carried none.
	ReasonSecondFactorProofRequired = "second_factor_proof_required"
	ReasonLastSecondFactor          = "last_second_factor"  // auth_last_method: the rule needs the factor kept
	ReasonSecondFactorHeld          = "second_factor_held"  // auth_second_factor_required: step up with the factor
	ReasonTOTPNeedsPassword         = "totp_needs_password" // auth_forbidden: TOTP protects only a password
	// ReasonEnableWithoutSecondFactor is auth_second_factor_required: an
	// admin turning the rule on holds no usable second factor.
	ReasonEnableWithoutSecondFactor = "enable_without_second_factor"
	ReasonLinked                    = "linked" // auth_sso_only: a temporary password for a linked account
	// ReasonMixedCredentials is auth_bad_request: a session cookie and a
	// Bearer credential on one request.
	ReasonMixedCredentials = failreason.MixedCredentials
	// ReasonFullSignIn is auth_recent_auth_required: the action needs a
	// recent full sign-in, which an authenticator-app code alone is not.
	ReasonFullSignIn = failreason.FullSignIn
	// ReasonOIDCAssurance is auth_second_factor_required: the identity
	// provider's token carries no multi-factor evidence.
	ReasonOIDCAssurance = "oidc_assurance"
	// ReasonOIDCMultiFactorUnset is auth_oidc_unavailable: the second factor
	// is required and no multi-factor claim is configured.
	ReasonOIDCMultiFactorUnset = "oidc_multi_factor_unset"
)

// ownReasons is accesshttp's part of Reasons.
var ownReasons = []string{
	ReasonTTLTooLong, ReasonTTLNegative, ReasonNoChange, ReasonExpiryInvalid, ReasonRedirectTooLong,
	ReasonCurrentPasswordRequired, ReasonSessionGone, ReasonPendingTooLarge, ReasonStaleAuthentication,
	ReasonFlowInvalid, ReasonExchangeFailed, ReasonTokenInvalid, ReasonNonceMismatch,
	ReasonProvisioningDisabled, ReasonNotAdmitted, ReasonConfirmRequired,
	ReasonReenableNeedsOtherMethod, ReasonTrailingData, ReasonMalformedJSON, ReasonContentType, ReasonBody,
	ReasonUnknownField, ReasonTokenInQuery, ReasonEnrolNeedsKnownDevice, ReasonNoUsableMethod,
	ReasonSecondFactorProofRequired, ReasonLastSecondFactor, ReasonSecondFactorHeld, ReasonTOTPNeedsPassword,
	ReasonEnableWithoutSecondFactor, ReasonLinked, ReasonMixedCredentials, ReasonFullSignIn,
	ReasonOIDCAssurance, ReasonOIDCMultiFactorUnset,
}

// providerErrorPrefix starts the Reason of an IdP's own error answer, which
// carries the IdP's error code after it.
const providerErrorPrefix = "provider_error:"

// Reasons returns every fixed access.Error Reason, each once, in a stable order:
// accesshttp's own, then access's PasswordRejections, account's PolicyReasons,
// CodeReasons, UsernameReasons, TextErrors and LogFilterReasons, and access's
// OriginRejections.
// Two families stay open and are not listed: "provider_error:" followed by
// an IdP's error code on auth_oidc_failed, and on auth_bad_request the name
// of the body field, path value or query key that was refused; the
// refusals of the body or URL as a whole are listed.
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
	for _, r := range access.OriginRejections() {
		all = append(all, string(r))
	}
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
