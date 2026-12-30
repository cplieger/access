package access

// AuditEvent is one request-level outcome that changes no state: a
// failure, a refusal or a rate limit, and the sign-ins beside them. It
// carries no raw request text: no user agent, no provider
// error_description, no typed name that is no account's.
type AuditEvent struct {
	Kind     string // "login.success", "login.pending", "login.failure", "login.rate_limited", "setup.failure", ...
	Username string // of the account the event is about, "" for none
	IP       string
	Method   Method
	// Reason is a code-like class: "invalid_credentials", "method_locked",
	// "provider_error:access_denied", "exchange_failed".
	Reason    string
	SessionID string
	UserID    int64
	KeyID     int64
	Success   bool
	// UnknownName marks a refused or pending sign-in, setup or registration that
	// typed a name no account had, or that access refused before it looked. The
	// name stands nowhere, and nothing made from it either: it may be a password
	// somebody typed into the wrong field.
	UnknownName bool
}
