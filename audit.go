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
	Reason string
	// UnknownName stands for the name typed at a refused sign-in or
	// registration where no account has it, or access refused before it looked:
	// account.Service.NamePrint. The name itself may be a password somebody typed
	// into the wrong field.
	UnknownName string
	SessionID   string
	UserID      int64
	KeyID       int64
	Success     bool
}
