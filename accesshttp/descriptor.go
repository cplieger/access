package accesshttp

import (
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// Class is who a route admits; its guard enforces it.
type Class string

// The classes.
const (
	ClassPublic     Class = "public"
	ClassSession    Class = "session"
	ClassRecentAuth Class = "recent_auth"
	// ClassKey: an API key alone, whatever it may do.
	ClassKey Class = "key"
	// ClassKeyRight: a session, or a key with Right on itself and its user
	// (account.Service.RequireKeyRight).
	ClassKeyRight Class = "key_right"
	// ClassRecentOrKeyRight: ClassKeyRight with a recent sign-in for a session
	// (account.Service.RequireRecentOrKeyRight).
	ClassRecentOrKeyRight Class = "recent_or_key_right"
)

// Kind is how a route answers: JSON bodies, or a redirect.
type Kind string

// The kinds.
const (
	KindJSON     Kind = "json"
	KindRedirect Kind = "redirect"
)

// ResendClass is what sending a write route's request a second time does.
type ResendClass string

// The resend classes.
const (
	// ResendReplacesSecret: a resend issues a new secret or ceremony for the
	// same target, and only the newest is live.
	ResendReplacesSecret ResendClass = "replaces_secret"
	// ResendCreatesRevocable: a resend creates another item the user sees
	// and can revoke, such as a key or a session.
	ResendCreatesRevocable ResendClass = "creates_revocable"
	// ResendSingleUse: a resend is refused and stores no session cookie.
	ResendSingleUse ResendClass = "single_use"
	// ResendRotatesSession: a resend may rotate the session again.
	ResendRotatesSession ResendClass = "rotates_session"
	// ResendConverging: a resend reaches the same state or is refused.
	ResendConverging ResendClass = "converging"
)

// Answer is one code a route can answer, with the Reason values it
// carries there.
type Answer struct {
	Code errcode.Code
	// Reasons are the Reason values the route fixes, sorted, "" being the
	// answer with none.
	Reasons []string
	// Open: the code also carries a Reason the route does not fix, an
	// IdP's error code on auth_oidc_failed, a Policy's on auth_forbidden or
	// an Admit, AdmitCaller or FirstOwner hook's on its codes.
	Open bool
}

// ParamType is the type of a path parameter's value.
type ParamType string

// The path parameter types.
const (
	ParamInteger   ParamType = "integer"    // a decimal int64
	ParamSessionID ParamType = "session_id" // a session's 32 lowercase hex characters
	ParamBrowserID ParamType = "browser_id" // a browser's 32 lowercase hex characters
	ParamInviteID  ParamType = "invite_id"  // an invite's 32 lowercase hex characters
)

// Param is a path wildcard of a route's Path, written {Name}, and the type
// its value must have; any other value answers not_found.
type Param struct {
	Name string
	Type ParamType
}

// Marker is a query key a redirect route adds to its target, with every
// value it can take.
type Marker struct {
	Key    string
	Values []string
}

func cloneAnswers(as []Answer) []Answer {
	out := slices.Clone(as)
	for i := range out {
		out[i].Reasons = slices.Clone(out[i].Reasons)
	}
	return out
}

func cloneMarkers(ms []Marker) []Marker {
	out := slices.Clone(ms)
	for i := range out {
		out[i].Values = slices.Clone(out[i].Values)
	}
	return out
}

// Descriptor states one route for an app's mux, gate, census and code
// generator.
type Descriptor struct {
	Request  reflect.Type // nil when there is no JSON body
	Query    reflect.Type // the accepted query arguments; nil when none
	Response reflect.Type // nil when the 2xx body is not decoded
	Name     string       // stable, a valid TS identifier, e.g. "authLoginPassword"
	Method   string       // GET, POST, or DELETE with no body; every GET route but authOIDCCallback also answers HEAD
	Path     string       // full path including the configured prefix
	Class    Class
	Right    string // what a key needs on ClassKeyRight and ClassRecentOrKeyRight; the operation asks a session's user itself
	Kind     Kind
	Doc      string      // one present-tense sentence saying what the route does
	Resend   ResendClass // what a second send does; empty on a GET route
	// Codes is every code this route can answer: its class guard's, its
	// transport's and its account operation's in [access.Codes] order, then
	// [Config.AdmitCodes] in theirs.
	Codes []errcode.Code
	// Answers is each of Codes, in its order, with its reasons.
	Answers []Answer
	Params  []Param  // one per wildcard of Path
	Markers []Marker // a redirect route's query keys on its target
	// RequestHeaders are the headers the route requires beyond its
	// credential and Content-Type: CeremonyHeader on a passkey finish.
	RequestHeaders []string
	// ResponseHeaders are the headers a success carries for the client to
	// read: Location on a 201 or a 302.
	ResponseHeaders []string
	// Status is the status a success answers: 200, 201 with a Location
	// naming the item made, 204 with no body, or 302 to its Location.
	Status  int
	Passive bool // verification does not count as activity
	Array   bool // Response is a JSON array of Response
	// PersonOnly: only a signed-in person's session is admitted, never a
	// key (classes session and recent_auth).
	PersonOnly bool
	// PlainHTTP: the route is served over plain HTTP, since it takes,
	// presents and issues no credential; every other route answers a
	// plain request auth_https_required before reading one.
	PlainHTTP bool
	// FullSignIn marks a route whose operation needs a recent full sign-in
	// of a session (account.Service.RequireRecentFullAuth): its guard
	// answers a session without one auth_recent_auth_required with reason
	// full_sign_in, so the client asks for a full sign-in and not a code.
	// A key's admission keeps its class's check.
	FullSignIn bool
	// SetsSession: a success may set or clear the session cookie, so an
	// answer that breaks off must leave none behind.
	SetsSession bool
	// TrustsDevice: the route reads TrustedDeviceHeader, since it can sign
	// somebody in or starts a sign-in at the provider.
	TrustsDevice bool
	// WellKnown: Path is a fixed RFC 8615 /.well-known/ path at the app's
	// root, outside both prefixes, which password and credential managers
	// read; the client calls none.
	WellKnown bool
}

// pathID is the kind of a route's {id} path value.
type pathID int

const (
	pathNone pathID = iota
	pathInt
	pathSession
	pathBrowser
	pathInvite
)

// paramType is the wire type of the path value.
func (p pathID) paramType() ParamType {
	switch p {
	case pathSession:
		return ParamSessionID
	case pathBrowser:
		return ParamBrowserID
	case pathInvite:
		return ParamInviteID
	default:
		return ParamInteger
	}
}

// pathKey is the name of the path wildcard, which a route's path holds as
// {id}.
const pathKey = "id"

// reasonSet is the Reason values one code can carry on a route: each of
// listed, "" being the answer with none, and, when open, one the route
// does not fix: an IdP's error code on auth_oidc_failed, the Policy's on
// auth_forbidden.
type reasonSet struct {
	listed []string
	open   bool
}

// answer is one code a part of a route can answer, with its reasons there.
type answer struct {
	code errcode.Code
	reasonSet
}

// answers is what one part of a route can answer, each code once.
type answers []answer

// none is codes, each answered with no Reason.
func none(codes ...errcode.Code) answers {
	as := make(answers, len(codes))
	for i, c := range codes {
		as[i] = answer{code: c, listed: []string{""}}
	}
	return as
}

// with adds code, answered with one of reasons, "" for none.
func (as answers) with(code errcode.Code, reasons ...string) answers {
	return append(as, answer{code: code, listed: reasons})
}

// open adds code marked open, beside the reasons it carries fixed.
func (as answers) open(code errcode.Code, reasons ...string) answers {
	return append(as, answer{code: code, listed: reasons, open: true})
}

// merged is as's codes in access.Codes order, each with the union of its
// listed reasons, and open when any part marks it open.
func (as answers) merged() []Answer {
	codes := as.codes()
	out := make([]Answer, len(codes))
	for i, c := range codes {
		out[i].Code = c
		for _, a := range as {
			if a.code == c {
				out[i].Reasons = append(out[i].Reasons, a.listed...)
				out[i].Open = out[i].Open || a.open
			}
		}
		slices.Sort(out[i].Reasons)
		out[i].Reasons = slices.Compact(out[i].Reasons)
	}
	return out
}

// codes is as's codes, deduped, in access.Codes order.
func (as answers) codes() []errcode.Code {
	codes := make([]errcode.Code, len(as))
	for i := range as {
		codes[i] = as[i].code
	}
	return inCodesOrder(codes)
}

// routeSpec is one route's static facts; descriptor derives its Descriptor
// under a DescriptorConfig.
type routeSpec struct {
	request, query, response reflect.Type
	serve                    serveFunc
	name, method, path, doc  string
	op                       string // the account operation, a key of opAnswers
	audit                    string // the access.AuditEvent kind prefix; "" is the route's name
	class                    Class
	resend                   ResendClass
	right                    string // Descriptor.Right
	pathID                   pathID
	success                  int // the status the route writes; a JSON route's refusal carries its code's
	// cer is set where the body is a credential, a WebAuthn finish, or may
	// carry one, a SecondFactorProof; its fallback code names a refused
	// assertion.
	cer                      ceremony
	oidc                     bool // Path is under OIDCPrefix
	people                   bool // about somebody else than the one person of an app, or how they come in
	passive, redirect, array bool
	tokenBody                bool // a token is accepted only in the body
	limited                  bool // its admission charges the IP's request window before anything else
	plainOK                  bool // Descriptor.PlainHTTP
	fullSignIn               bool // Descriptor.FullSignIn
	firstOwner               bool // it may create the first owner, under account.Config.FirstOwner
	wellKnown                bool // Descriptor.WellKnown; it reads no credential
	setsSession              bool // Descriptor.SetsSession
	trusts                   bool // Descriptor.TrustsDevice
	asksCaller               bool // public, and AdmitCaller decides on the session it acts on
}

// Names more than one spec shares, and the callback's, which the query
// decode names too.
const (
	auditSetup        = "setup"
	auditLogin        = "login"
	auditStepUp       = "stepup"
	auditRegister     = "register"
	auditInvite       = "invite.accept"
	routeOIDCCallback = "authOIDCCallback"
	routeSecurityLog  = "authAdminSecurityLog"
	opWellKnown       = "WellKnown"      // the passkey document's opAnswers key; no account operation
	opChangePassword  = "ChangePassword" // the change-password redirect's, which asks account nothing
)

func typeOf[T any]() reflect.Type { return reflect.TypeFor[T]() }

// specs is every route, in Routes order.
var specs = []routeSpec{
	{name: "authState", method: http.MethodGet, path: "/state", doc: "Answers what the sign-in screen offers: setup, the sign-in methods and what needs HTTPS.", success: http.StatusOK, class: ClassPublic, passive: true, response: typeOf[StateResponse](), op: "State", serve: serveState, plainOK: true},
	{name: "authSetupPassword", method: http.MethodPost, path: "/setup/password", doc: "Creates the first account with a password and answers a session or a pending sign-in.", success: http.StatusOK, class: ClassPublic, request: typeOf[SetupPasswordRequest](), response: typeOf[SignInOutcome](), tokenBody: true, setsSession: true, op: "SetupWithPassword", audit: auditSetup, serve: serveSetupPassword, resend: ResendSingleUse, firstOwner: true, trusts: true},
	{name: "authLoginTask", method: http.MethodPost, path: "/login/task", doc: "Answers a task whose proof a password sign-in brings when it is asked for one; it names nobody, counts once, and is there only in an app that asks for such proofs.", success: http.StatusOK, class: ClassPublic, response: typeOf[LoginTaskResponse](), op: "SignInTask", serve: serveLoginTask, resend: ResendConverging},
	{name: "authLoginPassword", method: http.MethodPost, path: "/login/password", doc: "Signs in with a password and answers a session or a pending sign-in.", success: http.StatusOK, class: ClassPublic, request: typeOf[LoginRequest](), response: typeOf[SignInOutcome](), setsSession: true, op: "PasswordLogin", audit: auditLogin, serve: serveLoginPassword, resend: ResendCreatesRevocable, trusts: true},
	{name: "authLoginCode", method: http.MethodPost, path: "/login/code", doc: "Completes a pending sign-in with an authenticator app code or, after a temporary password or a link by mail, answers the step that sets a new credential.", success: http.StatusOK, class: ClassPublic, request: typeOf[CodeRequest](), response: typeOf[SignInOutcome](), setsSession: true, op: "SignInWithCode", audit: auditLogin, serve: serveLoginCode, resend: ResendSingleUse, trusts: true},
	{name: "authLoginSecondPasskeyBegin", method: http.MethodPost, path: "/login/second-passkey/begin", doc: "Starts the passkey assertion that completes a pending sign-in.", success: http.StatusOK, class: ClassPublic, request: typeOf[TicketRequest](), response: typeOf[CeremonyResponse](), op: "SecondFactorPasskeyBegin", serve: serveLoginSecondPasskeyBegin, resend: ResendReplacesSecret},
	{name: "authLoginSecondPasskeyFinish", method: http.MethodPost, path: "/login/second-passkey/finish", doc: "Finishes the passkey assertion that completes a pending sign-in or, after a temporary password or a link by mail, answers the step that sets a new credential.", success: http.StatusOK, class: ClassPublic, cer: ceremonyAssertion, response: typeOf[PasskeyStepOutcome](), setsSession: true, op: "SecondFactorPasskeyFinish", audit: auditLogin, serve: serveLoginSecondPasskeyFinish, resend: ResendSingleUse, trusts: true},
	{name: "authLoginRecoveryCode", method: http.MethodPost, path: "/login/recovery-code", doc: "Checks a recovery code on a pending sign-in and answers the next step: enrolling a new second factor or, after a temporary password or a link by mail, setting a new credential.", success: http.StatusOK, class: ClassPublic, request: typeOf[CodeRequest](), response: typeOf[SignInOutcome](), setsSession: true, op: "SignInWithRecoveryCode", audit: auditLogin, serve: serveLoginRecoveryCode, resend: ResendSingleUse},
	{name: "authPasswordForgot", method: http.MethodPost, path: "/password/forgot", doc: "Sends a link for a new password by mail to the address, when an account has it that may use one; the answer is the same for every address.", success: http.StatusAccepted, class: ClassPublic, request: typeOf[PasswordForgotRequest](), limited: true, op: "ForgotPassword", serve: servePasswordForgot, resend: ResendConverging},
	{name: "authLoginLink", method: http.MethodPost, path: "/login/link", doc: "Opens a link for a new password and answers the step that asks for the second factor or for the new password; the old one stays in force until the last step.", success: http.StatusOK, class: ClassPublic, request: typeOf[TokenRequest](), response: typeOf[SignInOutcome](), tokenBody: true, setsSession: true, op: "OpenLink", audit: auditLogin, serve: serveLoginLink, resend: ResendReplacesSecret},
	{name: "authLoginSetPassword", method: http.MethodPost, path: "/login/set-password", doc: "Sets the password chosen after a temporary password or a link by mail and answers the credential set, with no session, or a pending sign-in.", success: http.StatusOK, class: ClassPublic, request: typeOf[SetPasswordRequest](), response: typeOf[SignInOutcome](), setsSession: true, op: "SetCredentialPassword", audit: auditLogin, serve: serveLoginSetPassword, resend: ResendSingleUse},
	{name: "authLoginSetPasskeyBegin", method: http.MethodPost, path: "/login/set-passkey/begin", doc: "Starts the passkey registration that replaces a temporary password, or the password a link by mail is for.", success: http.StatusOK, class: ClassPublic, request: typeOf[SetPasskeyBeginRequest](), response: typeOf[CeremonyResponse](), op: "SetCredentialPasskeyBegin", serve: serveLoginSetPasskeyBegin, resend: ResendReplacesSecret},
	{name: "authLoginSetPasskeyFinish", method: http.MethodPost, path: "/login/set-passkey/finish", doc: "Finishes the passkey registration that replaces a temporary password, or the password a link by mail is for, and answers the credential set, with no session.", success: http.StatusOK, class: ClassPublic, cer: ceremonyRegistration, response: typeOf[SignInOutcome](), setsSession: true, op: "SetCredentialPasskeyFinish", audit: auditLogin, serve: serveLoginSetPasskeyFinish, resend: ResendSingleUse},
	{name: "authPendingTOTPBegin", method: http.MethodPost, path: "/pending/totp/begin", doc: "Draws an authenticator app secret for a pending sign-in to enrol.", success: http.StatusOK, class: ClassPublic, request: typeOf[TicketRequest](), response: typeOf[PendingTOTPBeginResponse](), op: "PendingTOTPBegin", serve: servePendingTOTPBegin, resend: ResendReplacesSecret},
	{name: "authPendingTOTPFinish", method: http.MethodPost, path: "/pending/totp/finish", doc: "Enrols a pending sign-in's authenticator app with its first code and signs in, or answers a temporary password's replacement set, with no session.", success: http.StatusOK, class: ClassPublic, request: typeOf[CodeRequest](), response: typeOf[EnrolmentOutcome](), setsSession: true, op: "PendingTOTPFinish", audit: auditLogin, serve: servePendingTOTPFinish, resend: ResendSingleUse, firstOwner: true, trusts: true},
	{name: "authPendingPasskeyBegin", method: http.MethodPost, path: "/pending/passkey/begin", doc: "Starts the passkey registration a pending sign-in enrols.", success: http.StatusOK, class: ClassPublic, request: typeOf[TicketRequest](), response: typeOf[CeremonyResponse](), op: "PendingPasskeyBegin", serve: servePendingPasskeyBegin, resend: ResendReplacesSecret},
	{name: "authPendingPasskeyFinish", method: http.MethodPost, path: "/pending/passkey/finish", doc: "Finishes a pending sign-in's passkey registration and signs in, or answers a temporary password's replacement set, with no session.", success: http.StatusOK, class: ClassPublic, cer: ceremonyRegistration, response: typeOf[EnrolmentOutcome](), setsSession: true, op: "PendingPasskeyFinish", audit: auditLogin, serve: servePendingPasskeyFinish, resend: ResendSingleUse, firstOwner: true, trusts: true},
	{name: "authLoginPasskeyBegin", method: http.MethodPost, path: "/login/passkey/begin", doc: "Starts a passkey sign-in.", success: http.StatusOK, class: ClassPublic, response: typeOf[CeremonyResponse](), op: "PasskeyLoginBegin", serve: serveLoginPasskeyBegin, resend: ResendConverging},
	{name: "authLoginPasskeyFinish", method: http.MethodPost, path: "/login/passkey/finish", doc: "Finishes a passkey sign-in and answers the session.", success: http.StatusOK, class: ClassPublic, cer: ceremonyAssertion, response: typeOf[PasskeySignedInResponse](), setsSession: true, op: "PasskeyLoginFinish", audit: auditLogin, serve: serveLoginPasskeyFinish, resend: ResendSingleUse, trusts: true},
	{name: "authLogout", method: http.MethodPost, path: "/logout", doc: "Ends the presented session and clears its cookie.", success: http.StatusNoContent, class: ClassPublic, asksCaller: true, setsSession: true, op: "Logout", serve: serveLogout, resend: ResendConverging},
	{name: "authOIDCStartSignIn", method: http.MethodPost, path: "/start/signin", doc: "Answers the identity provider URL that signs in.", success: http.StatusOK, oidc: true, class: ClassPublic, request: typeOf[RedirectRequest](), response: typeOf[OIDCStartResponse](), limited: true, op: "OIDCStart", audit: "oidc.start", serve: serveOIDCStartSignIn, resend: ResendReplacesSecret, trusts: true},
	{name: "authOIDCStartLink", method: http.MethodPost, path: "/start/link", doc: "Answers the identity provider URL that links an identity to the signed-in account.", success: http.StatusOK, oidc: true, class: ClassRecentAuth, request: typeOf[RedirectRequest](), response: typeOf[OIDCStartResponse](), op: "OIDCStartLink", serve: serveOIDCStartLink, resend: ResendReplacesSecret},
	{name: "authOIDCStartStepUp", method: http.MethodPost, path: "/start/stepup", doc: "Answers the identity provider URL that steps up the current session.", success: http.StatusOK, oidc: true, class: ClassSession, request: typeOf[RedirectRequest](), response: typeOf[OIDCStartResponse](), op: "OIDCStartStepUp", serve: serveOIDCStartStepUp, resend: ResendReplacesSecret},
	{name: "authOIDCStartConfirm", method: http.MethodPost, path: "/start/confirm", doc: "Answers the identity provider URL that asks the waiting identity to sign in again, so it can be linked.", success: http.StatusOK, oidc: true, class: ClassPublic, request: typeOf[PendingAttemptRequest](), response: typeOf[OIDCStartResponse](), limited: true, op: "OIDCStartConfirm", serve: serveOIDCStartConfirm, resend: ResendReplacesSecret, trusts: true},
	{name: "authOIDCStartRecover", people: true, method: http.MethodPost, path: "/start/recover", doc: "Answers the identity provider URL that recovers an account: the identity waits to be linked by an admin's temporary password, and no account is created or signed in.", success: http.StatusOK, oidc: true, class: ClassPublic, response: typeOf[OIDCStartResponse](), limited: true, op: "OIDCStartRecover", serve: serveOIDCStartRecover, resend: ResendReplacesSecret, trusts: true},
	{name: "authInviteAcceptOIDC", people: true, method: http.MethodPost, path: "/start/invite", doc: "Answers the identity provider URL that accepts an invite by single sign-on.", success: http.StatusOK, oidc: true, class: ClassPublic, request: typeOf[TokenRequest](), response: typeOf[OIDCStartResponse](), tokenBody: true, limited: true, op: "AcceptInviteOIDCBegin", audit: "oidc.invite", serve: serveInviteAcceptOIDC, resend: ResendReplacesSecret, trusts: true},
	{name: routeOIDCCallback, method: http.MethodGet, path: "/callback", doc: "Completes a flow the identity provider sent back and redirects into the app.", success: http.StatusFound, oidc: true, class: ClassPublic, redirect: true, query: typeOf[OIDCCallbackQuery](), limited: true, setsSession: true, op: "OIDCFinish", audit: "oidc.callback", serve: serveOIDCCallback},
	{name: "authOIDCPending", method: http.MethodGet, path: "/oidc/pending", doc: "Answers the identity waiting to be linked or turned into an account.", success: http.StatusOK, class: ClassPublic, passive: true, response: typeOf[PendingLinkResponse](), limited: true, op: "PendingOIDC", serve: serveOIDCPending},
	{name: "authOIDCCreatePending", people: true, method: http.MethodPost, path: "/oidc/pending/create-account", doc: "Creates an account for the waiting identity under a chosen username and signs it in.", success: http.StatusOK, class: ClassPublic, request: typeOf[PendingCreateRequest](), response: typeOf[SignedInResponse](), limited: true, setsSession: true, op: "CreatePendingOIDC", audit: "oidc.create", serve: serveOIDCCreatePending, resend: ResendSingleUse, trusts: true},
	{name: "authOIDCLinkByAdmin", people: true, method: http.MethodPost, path: "/oidc/pending/link-by-admin", doc: "Links the waiting identity to an account named with the temporary password an admin issued it, and signs it in.", success: http.StatusOK, class: ClassPublic, request: typeOf[PendingLinkByAdminRequest](), response: typeOf[SignedInResponse](), limited: true, setsSession: true, op: "LinkPendingOIDCByAdmin", audit: "oidc.admin_link", serve: serveOIDCLinkByAdmin, resend: ResendSingleUse, trusts: true},
	{name: "authOIDCLinkPending", method: http.MethodPost, path: "/oidc/link", doc: "Links the waiting identity to the signed-in account.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[PendingAttemptRequest](), response: typeOf[MeResponse](), setsSession: true, op: "LinkPendingOIDC", serve: serveOIDCLinkPending, resend: ResendSingleUse},
	{name: "authOIDCUnlink", method: http.MethodDelete, path: "/oidc/link", doc: "Unlinks the signed-in account's single sign-on identity.", success: http.StatusNoContent, class: ClassRecentAuth, op: "UnlinkOIDC", serve: serveOIDCUnlink, resend: ResendConverging},
	{name: "authInviteAcceptPassword", people: true, method: http.MethodPost, path: "/invite/password", doc: "Accepts an invite with a password and answers a session or a pending sign-in.", success: http.StatusOK, class: ClassPublic, request: typeOf[InviteAcceptRequest](), response: typeOf[SignInOutcome](), tokenBody: true, setsSession: true, op: "AcceptInvitePassword", audit: auditInvite, serve: serveInviteAcceptPassword, resend: ResendSingleUse, trusts: true},
	{name: "authInviteAcceptPasskeyBegin", people: true, method: http.MethodPost, path: "/invite/passkey/begin", doc: "Starts the passkey registration that accepts an invite without a password.", success: http.StatusOK, class: ClassPublic, request: typeOf[TokenRequest](), response: typeOf[CeremonyResponse](), tokenBody: true, op: "AcceptInvitePasskeyBegin", audit: auditInvite, serve: serveInviteAcceptPasskeyBegin, resend: ResendReplacesSecret},
	{name: "authInviteAcceptPasskeyFinish", people: true, method: http.MethodPost, path: "/invite/passkey/finish", doc: "Finishes the passkey registration that accepts an invite and answers the session.", success: http.StatusOK, class: ClassPublic, cer: ceremonyRegistration, response: typeOf[SignedInResponse](), setsSession: true, op: "AcceptInvitePasskeyFinish", audit: auditInvite, serve: serveInviteAcceptPasskeyFinish, resend: ResendSingleUse, trusts: true},
	{name: "authRegisterPassword", people: true, method: http.MethodPost, path: "/register/password", doc: "Creates an account with a password where sign-ups are open and answers a session, a pending sign-in or that the account waits for approval.", success: http.StatusOK, class: ClassPublic, request: typeOf[RegisterPasswordRequest](), response: typeOf[RegistrationOutcome](), setsSession: true, op: "RegisterPassword", audit: auditRegister, serve: serveRegisterPassword, resend: ResendConverging, trusts: true},
	{name: "authRegisterPasskeyBegin", people: true, method: http.MethodPost, path: "/register/passkey/begin", doc: "Starts the passkey registration that creates an account where sign-ups are open.", success: http.StatusOK, class: ClassPublic, request: typeOf[RegisterPasskeyBeginRequest](), response: typeOf[CeremonyResponse](), op: "RegisterPasskeyBegin", audit: auditRegister, serve: serveRegisterPasskeyBegin, resend: ResendConverging},
	{name: "authRegisterPasskeyFinish", people: true, method: http.MethodPost, path: "/register/passkey/finish", doc: "Finishes the passkey registration that creates an account and answers a session or that the account waits for approval.", success: http.StatusOK, class: ClassPublic, cer: ceremonyRegistration, response: typeOf[EnrolmentOutcome](), setsSession: true, op: "RegisterPasskeyFinish", audit: auditRegister, serve: serveRegisterPasskeyFinish, resend: ResendSingleUse, trusts: true},
	{name: "authMe", method: http.MethodGet, path: "/me", doc: "Answers the signed-in account, its session and its sign-in methods.", success: http.StatusOK, class: ClassSession, passive: true, response: typeOf[MeResponse](), op: "Me", serve: serveMe},
	{name: "authProfile", method: http.MethodPost, path: "/profile/set-display-name", doc: "Updates the signed-in account's profile.", success: http.StatusOK, class: ClassSession, request: typeOf[ProfileRequest](), response: typeOf[MeResponse](), op: "UpdateProfile", serve: serveProfile, resend: ResendConverging},
	{name: "authAddressBegin", method: http.MethodPost, path: "/address/begin", doc: "Sends six digits to the address the signed-in account wants to have, or confirms with them the one it has; without mail the new address is the account's at once.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[AddressRequest](), response: typeOf[MeResponse](), op: "BeginAddress", serve: serveAddressBegin, resend: ResendReplacesSecret},
	{name: "authAddressFinish", method: http.MethodPost, path: "/address/finish", doc: "Takes the six digits and gives the signed-in account the address they were sent to, confirmed.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[AddressCodeRequest](), response: typeOf[MeResponse](), op: "FinishAddress", serve: serveAddressFinish, resend: ResendSingleUse},
	{name: "authStepUpPassword", method: http.MethodPost, path: "/stepup/password", doc: "Steps up the current session with the account's password, and a code of the authenticator app beside it for whoever has one.", success: http.StatusNoContent, class: ClassSession, request: typeOf[PasswordRequest](), setsSession: true, op: "StepUpPassword", audit: auditStepUp, serve: serveStepUpPassword, resend: ResendRotatesSession},
	{name: "authStepUpPasskeyBegin", method: http.MethodPost, path: "/stepup/passkey/begin", doc: "Starts the passkey assertion that steps up the current session.", success: http.StatusOK, class: ClassSession, response: typeOf[CeremonyResponse](), op: "StepUpPasskeyBegin", serve: serveStepUpPasskeyBegin, resend: ResendConverging},
	{name: "authStepUpPasskeyFinish", method: http.MethodPost, path: "/stepup/passkey/finish", doc: "Finishes the passkey assertion that steps up the current session.", success: http.StatusNoContent, class: ClassSession, cer: ceremonyAssertion, setsSession: true, op: "StepUpPasskeyFinish", audit: auditStepUp, serve: serveStepUpPasskeyFinish, resend: ResendSingleUse},
	{name: "authStepUpCode", method: http.MethodPost, path: "/stepup/code", doc: "Steps up the current session with an authenticator app code.", success: http.StatusNoContent, class: ClassSession, request: typeOf[StepUpCodeRequest](), setsSession: true, op: "StepUpCode", audit: auditStepUp, serve: serveStepUpCode, resend: ResendSingleUse},
	{name: "authPasswordSet", method: http.MethodPost, path: "/password/set", doc: "Sets or changes the account's password and answers any new recovery code.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[PasswordChangeRequest](), response: typeOf[RecoveryCodeIssuedResponse](), setsSession: true, op: "SetPassword", audit: "password.set", serve: servePasswordSet, resend: ResendSingleUse},
	{name: "authPasswordRemove", method: http.MethodPost, path: "/password/remove", doc: "Removes the account's password.", success: http.StatusNoContent, class: ClassRecentAuth, request: typeOf[PasswordRemoveRequest](), setsSession: true, op: "RemovePassword", audit: "password.remove", serve: servePasswordRemove, resend: ResendConverging},
	{name: "authTOTPBegin", method: http.MethodPost, path: "/totp/begin", doc: "Draws a new authenticator app secret for the account to enrol.", success: http.StatusOK, class: ClassRecentAuth, response: typeOf[TOTPBeginResponse](), op: "BeginTOTP", serve: serveTOTPBegin, resend: ResendReplacesSecret},
	{name: "authTOTPFinish", method: http.MethodPost, path: "/totp/finish", doc: "Enrols or replaces the account's authenticator app and answers any new recovery code.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[TOTPFinishRequest](), response: typeOf[RecoveryCodeIssuedResponse](), op: "FinishTOTP", serve: serveTOTPFinish, resend: ResendSingleUse},
	{name: "authRecoveryCodeRegenerate", method: http.MethodPost, path: "/recovery-code", doc: "Replaces the account's recovery code after a second-factor proof.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[SecondFactorProof](), cer: ceremonyAssertion, response: typeOf[RecoveryCodeResponse](), op: "RegenerateRecoveryCode", serve: serveRecoveryCodeRegenerate, resend: ResendSingleUse},
	{name: "authTOTPRemove", method: http.MethodPost, path: "/totp/remove", doc: "Removes the account's authenticator app.", success: http.StatusNoContent, class: ClassSession, request: typeOf[FactorRemovalRequest](), cer: ceremonyAssertion, op: "RemoveTOTP", serve: serveTOTPRemove, resend: ResendConverging},
	{name: "authPasskeys", method: http.MethodGet, path: "/passkeys", doc: "Lists the account's passkeys.", success: http.StatusOK, class: ClassSession, response: typeOf[PasskeyView](), array: true, op: "Passkeys", serve: servePasskeys},
	{name: "authPasskeyRegisterBegin", method: http.MethodPost, path: "/passkeys/begin", doc: "Starts registering a new passkey on the account.", success: http.StatusOK, class: ClassRecentAuth, request: typeOf[SecondFactorProof](), cer: ceremonyAssertion, response: typeOf[CeremonyResponse](), op: "PasskeyRegisterBegin", serve: servePasskeyRegisterBegin, resend: ResendConverging},
	{name: "authPasskeyRegisterFinish", method: http.MethodPost, path: "/passkeys/finish", doc: "Finishes registering a passkey and answers it with any new recovery code.", success: http.StatusOK, class: ClassRecentAuth, cer: ceremonyRegistration, response: typeOf[PasskeyRegisteredResponse](), setsSession: true, op: "PasskeyRegisterFinish", serve: servePasskeyRegisterFinish, resend: ResendSingleUse},
	{name: "authPasskeyRename", method: http.MethodPost, path: "/passkeys/{id}/rename", doc: "Renames one of the account's passkeys.", success: http.StatusNoContent, class: ClassSession, pathID: pathInt, request: typeOf[NameRequest](), op: "RenamePasskey", serve: servePasskeyRename, resend: ResendConverging},
	{name: "authPasskeyRemove", method: http.MethodPost, path: "/passkeys/{id}/remove", doc: "Removes one of the account's passkeys.", success: http.StatusNoContent, class: ClassRecentAuth, pathID: pathInt, request: typeOf[FactorRemovalRequest](), cer: ceremonyAssertion, op: "RemovePasskey", serve: servePasskeyRemove, resend: ResendConverging},
	{name: "authWebAuthnSignals", method: http.MethodGet, path: "/webauthn/signals", doc: "Answers the passkeys and user details the browser's WebAuthn signal calls report.", success: http.StatusOK, class: ClassSession, response: typeOf[Signals](), op: "WebAuthnSignals", serve: serveWebAuthnSignals},
	{name: "authSessions", method: http.MethodGet, path: "/sessions", doc: "Lists the account's sessions.", success: http.StatusOK, class: ClassSession, response: typeOf[SessionView](), array: true, op: "Sessions", serve: serveSessions},
	{name: "authSessionRename", method: http.MethodPost, path: "/sessions/{id}/rename", doc: "Renames one of the account's sessions.", success: http.StatusNoContent, class: ClassSession, pathID: pathSession, request: typeOf[NameRequest](), op: "RenameSession", serve: serveSessionRename, resend: ResendConverging},
	{name: "authSessionRevoke", method: http.MethodDelete, path: "/sessions/{id}", doc: "Ends one of the account's sessions.", success: http.StatusNoContent, class: ClassSession, pathID: pathSession, setsSession: true, op: "RevokeSession", serve: serveSessionRevoke, resend: ResendConverging},
	{name: "authSessionRenew", method: http.MethodPost, path: "/session/renew", doc: "Gives the current session another cookie once its own is an hour old, when the page of somebody using it asks.", success: http.StatusOK, class: ClassSession, response: typeOf[SessionRenewedResponse](), setsSession: true, op: "RenewSession", serve: serveSessionRenew, resend: ResendRotatesSession},
	{name: "authSessionPresent", method: http.MethodPost, path: "/session/present", doc: "Reports that a page of the current session is open in front of its person, which counts as a use of it.", success: http.StatusNoContent, class: ClassSession, op: "PagePresent", serve: serveSessionPresent, resend: ResendConverging},
	{name: "authSessionsRevokeOthers", method: http.MethodPost, path: "/sessions/revoke-others", doc: "Ends every session of the account but the current one.", success: http.StatusNoContent, class: ClassRecentAuth, op: "RevokeOtherSessions", serve: serveSessionsRevokeOthers, resend: ResendConverging},
	{name: "authBrowsers", method: http.MethodGet, path: "/browsers", doc: "Lists the browsers the account knows, since the person has signed in on them.", success: http.StatusOK, class: ClassSession, response: typeOf[BrowserView](), array: true, op: "Browsers", serve: serveBrowsers},
	{name: "authBrowserForget", method: http.MethodDelete, path: "/browsers/{id}", doc: "Forgets one of the account's browsers and ends its sessions.", success: http.StatusNoContent, class: ClassSession, pathID: pathBrowser, setsSession: true, op: "ForgetBrowser", serve: serveBrowserForget, resend: ResendConverging},
	{name: "authBrowsersForgetOthers", method: http.MethodPost, path: "/browsers/forget-others", doc: "Ends every session of the account but the current one, and forgets every browser but its own.", success: http.StatusNoContent, class: ClassRecentAuth, op: "ForgetOtherBrowsers", serve: serveBrowsersForgetOthers, resend: ResendConverging},
	{name: "authActivity", method: http.MethodGet, path: "/activity", doc: "Answers a page of what happened on the account, and the tries to sign in that failed.", success: http.StatusOK, class: ClassSession, query: typeOf[ActivityQuery](), response: typeOf[ActivityView](), op: "Activity", serve: serveActivity},
	{name: "authKeys", method: http.MethodGet, path: "/apikeys", doc: "Lists the account's API keys, which a person needs no permission for and an API key needs api_keys for.", success: http.StatusOK, class: ClassKeyRight, right: access.RightAPIKeys, response: typeOf[KeyView](), array: true, op: "APIKeys", serve: serveKeys},
	{name: "authKeyCreate", method: http.MethodPost, path: "/apikeys", doc: "Creates an API key and answers its secret once.", success: http.StatusCreated, class: ClassRecentOrKeyRight, right: access.RightAPIKeys, request: typeOf[NewKeyRequest](), response: typeOf[KeyCreatedResponse](), setsSession: true, op: "CreateAPIKey", fullSignIn: true, serve: serveKeyCreate, resend: ResendConverging},
	{name: "authKeySelf", method: http.MethodGet, path: "/apikeys/self", doc: "Answers the API key the request came with: what it may do and when it ends.", success: http.StatusOK, class: ClassKey, response: typeOf[KeyView](), op: "KeySelf", serve: serveKeySelf},
	{name: "authKeyRename", method: http.MethodPost, path: "/apikeys/{id}/rename", doc: "Renames one of the account's API keys, which a person needs no permission for and an API key needs api_keys for.", success: http.StatusNoContent, class: ClassKeyRight, right: access.RightAPIKeys, pathID: pathInt, request: typeOf[NameRequest](), op: "RenameAPIKey", serve: serveKeyRename, resend: ResendConverging},
	{name: "authKeyRights", method: http.MethodPost, path: "/apikeys/{id}/rights", doc: "Changes what one of the account's API keys may do, without a new secret.", success: http.StatusNoContent, class: ClassRecentAuth, fullSignIn: true, pathID: pathInt, request: typeOf[KeyRightsRequest](), op: "SetAPIKeyRights", serve: serveKeyRights, resend: ResendConverging},
	{name: "authKeyPause", method: http.MethodPost, path: "/apikeys/{id}/pause", doc: "Switches one of the account's API keys off, with every key below it, until it is resumed.", success: http.StatusNoContent, class: ClassSession, pathID: pathInt, op: "PauseAPIKey", serve: serveKeyPause, resend: ResendConverging},
	{name: "authKeyResume", method: http.MethodPost, path: "/apikeys/{id}/resume", doc: "Switches a paused API key on again, with the keys below it that were off for its sake.", success: http.StatusNoContent, class: ClassRecentAuth, fullSignIn: true, pathID: pathInt, op: "ResumeAPIKey", serve: serveKeyResume, resend: ResendConverging},
	{name: "authKeyRotate", method: http.MethodPost, path: "/apikeys/{id}/rotate", doc: "Replaces an API key's secret and answers the new one once.", success: http.StatusOK, class: ClassRecentAuth, pathID: pathInt, response: typeOf[KeyCreatedResponse](), setsSession: true, op: "RotateAPIKey", fullSignIn: true, serve: serveKeyRotate, resend: ResendReplacesSecret},
	{name: "authKeyRevoke", method: http.MethodDelete, path: "/apikeys/{id}", doc: "Revokes one of the account's API keys, which a person needs no permission for and an API key needs api_keys for.", success: http.StatusNoContent, class: ClassKeyRight, right: access.RightAPIKeys, pathID: pathInt, op: "RevokeAPIKey", serve: serveKeyRevoke, resend: ResendConverging},
	{name: "authRights", method: http.MethodGet, path: "/rights", doc: "Lists what people and API keys may do in this app, as a form shows it.", success: http.StatusOK, class: ClassSession, response: typeOf[account.Right](), array: true, op: "Rights", serve: serveRights},
	{name: "authAdminUsers", people: true, method: http.MethodGet, path: "/users", doc: "Lists the app's accounts with their sign-in methods.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, response: typeOf[UserView](), array: true, op: "Users", serve: serveAdminUsers},
	{name: "authAdminUserCreate", people: true, method: http.MethodPost, path: "/users", doc: "Creates an account with no sign-in method.", success: http.StatusCreated, class: ClassRecentOrKeyRight, right: access.RightUsers, request: typeOf[NewUserRequest](), response: typeOf[UserView](), op: "CreateUser", serve: serveAdminUserCreate, resend: ResendConverging},
	{name: "authAdminUserUpdate", people: true, method: http.MethodPost, path: "/users/{id}/update", doc: "Changes an account's rights, whether it is enabled, or its username.", success: http.StatusOK, class: ClassRecentOrKeyRight, right: access.RightUsers, pathID: pathInt, request: typeOf[UserUpdateRequest](), response: typeOf[UserView](), op: "UpdateUser", serve: serveAdminUserUpdate, resend: ResendConverging},
	{name: "authAdminOwner", people: true, method: http.MethodPost, path: "/users/{id}/set-owner", doc: "Makes an account an owner or removes its owner flag.", success: http.StatusOK, class: ClassRecentAuth, pathID: pathInt, request: typeOf[OwnerRequest](), response: typeOf[UserView](), op: "SetOwner", serve: serveAdminOwner, resend: ResendConverging},
	{name: "authAdminTemporaryPassword", people: true, method: http.MethodPost, path: "/users/{id}/temporary-password", doc: "Gives an account that forgot its password a temporary one, for the admin to hand over.", success: http.StatusOK, class: ClassRecentAuth, fullSignIn: true, pathID: pathInt, request: typeOf[TemporaryPasswordRequest](), response: typeOf[TemporaryPasswordResponse](), op: "GiveTemporaryPassword", serve: serveAdminTemporaryPassword, resend: ResendReplacesSecret},
	{name: "authAdminUserFactors", people: true, method: http.MethodGet, path: "/users/{id}/factors", doc: "Answers an account's authenticator app, recovery code and passkeys, for an admin who helps somebody after a loss.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, pathID: pathInt, response: typeOf[FactorsView](), op: "Factors", serve: serveAdminUserFactors},
	{name: "authAdminFactorsRemove", people: true, method: http.MethodPost, path: "/users/{id}/factors/remove", doc: "Takes from an account what its person has lost, such as their phone, and opens the way back: by a link to their address, or by a temporary password to hand over.", success: http.StatusOK, class: ClassRecentAuth, fullSignIn: true, pathID: pathInt, request: typeOf[LostRequest](), response: typeOf[WayBackResponse](), op: "RemoveFactors", serve: serveAdminFactorsRemove, resend: ResendReplacesSecret},
	{name: "authAdminUserBrowsers", people: true, method: http.MethodGet, path: "/users/{id}/browsers", doc: "Lists the browsers an account knows and where it is signed in, for an admin who helps somebody after a theft.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, pathID: pathInt, response: typeOf[BrowserView](), array: true, op: "UserBrowsers", serve: serveAdminUserBrowsers},
	{name: "authAdminUserBrowsersForget", people: true, method: http.MethodPost, path: "/users/{id}/browsers/forget", doc: "Ends an account's sign-ins on one browser or on all of them, and forgets it.", success: http.StatusNoContent, class: ClassRecentAuth, pathID: pathInt, request: typeOf[BrowserForgetRequest](), op: "ForgetUserBrowsers", serve: serveAdminUserBrowsersForget, resend: ResendConverging},
	{name: "authAdminSSOReadiness", method: http.MethodGet, path: "/sso/readiness", doc: "Answers what applying a single sign-on mode would change, or why it is refused.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, query: typeOf[SSOReadinessQuery](), response: typeOf[Readiness](), op: "SSOReadiness", serve: serveAdminSSOReadiness},
	{name: "authAdminSSOApply", method: http.MethodPost, path: "/sso/apply", doc: "Applies a single sign-on mode to the app.", success: http.StatusNoContent, class: ClassRecentOrKeyRight, right: access.RightSignIn, request: typeOf[SSORequest](), op: "ApplySSO", fullSignIn: true, serve: serveAdminSSOApply, resend: ResendConverging},
	{name: "authAdminUsersDelete", people: true, method: http.MethodPost, path: "/users/delete", doc: "Deletes the listed accounts and API keys, all of them or none.", success: http.StatusOK, class: ClassRecentOrKeyRight, right: access.RightUsers, request: typeOf[DeleteRequest](), response: typeOf[DeletedResponse](), op: "DeleteUsers", serve: serveAdminUsersDelete, resend: ResendConverging},
	{name: "authAdminOIDCUnlink", people: true, method: http.MethodDelete, path: "/users/{id}/oidc", doc: "Unlinks an account's single sign-on identity, unless it is the account's only way to sign in.", success: http.StatusNoContent, class: ClassRecentOrKeyRight, right: access.RightUsers, pathID: pathInt, op: "AdminUnlinkOIDC", serve: serveAdminOIDCUnlink, resend: ResendConverging},
	{name: "authAdminInvite", people: true, method: http.MethodPost, path: "/invites", doc: "Creates an invite for a named account and answers its token once, or sends it to the address by mail.", success: http.StatusCreated, class: ClassRecentOrKeyRight, right: access.RightUsers, request: typeOf[InviteRequest](), response: typeOf[TokenResponse](), op: "CreateInvite", serve: serveAdminInvite, resend: ResendCreatesRevocable},
	{name: "authAdminKeys", people: true, method: http.MethodGet, path: "/admin/apikeys", doc: "Lists every account's API keys.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, response: typeOf[KeyView](), array: true, op: "AllAPIKeys", serve: serveAdminKeys},
	{name: "authAdminKeyRevoke", people: true, method: http.MethodDelete, path: "/admin/apikeys/{id}", doc: "Revokes an account's API key; the keys of somebody who manages users are for an owner's session to revoke, and for their own.", success: http.StatusNoContent, class: ClassKeyRight, right: access.RightUsers, pathID: pathInt, op: "RevokeAnyAPIKey", serve: serveAdminKeyRevoke, resend: ResendConverging},
	{name: "authAdminInviteRevoke", people: true, method: http.MethodDelete, path: "/invites/{id}", doc: "Withdraws one live invite, by its listed ID.", success: http.StatusNoContent, class: ClassRecentOrKeyRight, right: access.RightUsers, pathID: pathInvite, op: "RevokeInvite", serve: serveAdminInviteRevoke, resend: ResendConverging},
	{name: "authAdminInviteSend", people: true, method: http.MethodPost, path: "/invites/{id}/send", doc: "Sends a live invite to its address by mail: a new one takes its place, and the link from before ends.", success: http.StatusOK, class: ClassRecentOrKeyRight, right: access.RightUsers, pathID: pathInvite, response: typeOf[TokenResponse](), op: "SendInvite", serve: serveAdminInviteSend, resend: ResendConverging},
	{name: "authAdminTokens", people: true, method: http.MethodGet, path: "/tokens", doc: "Lists the unspent one-time tokens, such as invites.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, response: typeOf[TokenView](), array: true, op: "Tokens", serve: serveAdminTokens},
	{name: routeSecurityLog, method: http.MethodGet, path: "/security-log", doc: "Answers a page of the security log.", success: http.StatusOK, class: ClassKeyRight, right: access.RightUsers, query: typeOf[AdminSecurityLogQuery](), response: typeOf[SecurityLogView](), op: "SecurityLog", serve: serveAdminSecurityLog},
	{name: "authWellKnownChangePassword", method: http.MethodGet, path: "/.well-known/change-password", doc: "Redirects a password manager to the app's change-password page.", success: http.StatusFound, wellKnown: true, class: ClassPublic, redirect: true, op: opChangePassword, serve: serveWellKnownChangePassword},
	{name: "authWellKnownPasskeyEndpoints", method: http.MethodGet, path: "/.well-known/passkey-endpoints", doc: "Answers a credential manager the app's passkey pages and the algorithms a registration offers while passkeys work.", success: http.StatusOK, wellKnown: true, class: ClassPublic, response: typeOf[PasskeyEndpointsResponse](), op: opWellKnown, serve: serveWellKnownPasskeyEndpoints},
}

// The reasons each of these codes carries wherever it is answered, read
// from the lists their owners publish.
var (
	// originReasons is the relying party's CheckOrigin refusals of a page
	// origin, its policy and list stages; no begin parses an Origin header.
	originReasons = reasonStrings([]access.OriginRejection{
		access.OriginRejectNoOrigin, access.OriginRejectInsecureScheme, access.OriginRejectIPHost,
		access.OriginRejectHostNotCovered, access.OriginRejectNotAllowlisted,
	})
	usernameReasons = account.UsernameReasons()
	// passwordReasons is a chosen password's refusals; the password
	// replacing a temporary one is also refused as that temporary password,
	// and a change as the current password.
	passwordReasons = []string{
		string(access.PasswordTooShort), string(access.PasswordTooLong), string(access.PasswordContainsUsername),
		string(access.PasswordContainsForbiddenWord), string(access.PasswordCommon), string(access.PasswordBreached),
	}
)

func reasonStrings[R ~string](rs []R) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out
}

// oidcSessionStartAnswers are the link and step-up starts' shared answers:
// the begin's redirect refusal, and no limiter charge.
var oidcSessionStartAnswers = none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
	with(access.CodeOIDCUnavailable, "").
	with(access.CodeInvalidBody, ReasonRedirectTooLong)

// opAnswers is the codes each account operation's errors map to, with
// their reasons, the third part of a route's answers; the class guard and
// the transport add theirs. An operation that rereads its caller's session
// or user answers ErrSessionGone, which maps to CodeSessionExpired.
var opAnswers = map[string]answers{
	"State":          none(access.CodeAccountsUnavailable),
	opWellKnown:      none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound),
	opChangePassword: none(access.CodeHTTPSRequired, access.CodeNotFound),
	"SetupWithPassword": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeBreachCheckUnavailable, access.CodeSetupComplete, access.CodeSetupTokenRequired, access.CodeTokenInvalid).
		open(access.CodeForbidden, ReasonNoUsableMethod).
		with(access.CodeUsernameInvalid, usernameReasons...).
		with(access.CodePasswordRejected, passwordReasons...),
	"SignInTask": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeNotFound),
	"PasswordLogin": none(access.CodeHTTPSRequired, access.CodeInvalidCredentials, access.CodeRateLimited, access.CodeTaskRequired, access.CodeBusy, access.CodeAccountsUnavailable).
		with(access.CodeForbidden, ReasonNoUsableMethod).
		with(access.CodeUsernameInvalid, account.ReasonEmpty, account.ReasonDisallowedCharacter, account.ReasonTooLong).
		with(access.CodeSecondFactorRequired, "", ReasonEnrolNeedsKnownDevice),
	"SignInWithCode": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled).
		with(access.CodeInvalidBody, "").
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked),
	"SecondFactorPasskeyBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodePasskeysUnavailable).
		with(access.CodeOriginRefused, originReasons...),
	"SecondFactorPasskeyFinish": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeUnknownCredential, access.CodeAssertionFailed).
		with(access.CodeForbidden, ReasonNoUsableMethod),
	"SignInWithRecoveryCode": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeTokenInvalid).
		with(access.CodeForbidden, ReasonNoUsableMethod).
		with(access.CodeInvalidBody, "").
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonMethodLocked),
	"ForgotPassword": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable),
	"OpenLink": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid).
		with(access.CodeForbidden, ReasonNoUsableMethod),
	"SetCredentialPassword": none(access.CodeHTTPSRequired, access.CodePasswordOwnerOnly, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodeBreachCheckUnavailable).
		with(access.CodeForbidden, ReasonNoUsableMethod).
		with(access.CodePasswordRejected, slices.Concat(passwordReasons, []string{string(access.PasswordIsTemporary)})...),
	"SetCredentialPasskeyBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodePasskeysUnavailable).
		with(access.CodeOriginRefused, originReasons...),
	"SetCredentialPasskeyFinish": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeNotDiscoverable, access.CodeRegistrationFailed, access.CodeDuplicateCredential),
	"PendingTOTPBegin":           none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodeTOTPDisabled),
	"PendingTOTPFinish": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodeTOTPDisabled, access.CodeSetupComplete, access.CodeSetupTokenRequired, access.CodeUsernameTaken, access.CodeSSOOnly).
		with(access.CodeRegistrationClosed, "", ReasonRegistrationFull).
		open(access.CodeForbidden, account.ReasonSingleOwner).
		with(access.CodeInvalidBody, "").
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid),
	"PendingPasskeyBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodePasskeysUnavailable).
		with(access.CodeOriginRefused, originReasons...),
	"PendingPasskeyFinish": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeNotDiscoverable, access.CodeRegistrationFailed, access.CodeDuplicateCredential, access.CodeSetupComplete, access.CodeSetupTokenRequired, access.CodeUsernameTaken, access.CodeSSOOnly).
		with(access.CodeRegistrationClosed, "", ReasonRegistrationFull).
		open(access.CodeForbidden, account.ReasonSingleOwner),
	"RegisterPassword": none(access.CodeHTTPSRequired, access.CodePasswordOwnerOnly, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeUsernameTaken, access.CodeBreachCheckUnavailable, access.CodeSSOOnly).
		with(access.CodeRegistrationClosed, "", ReasonRegistrationFull).
		open(access.CodeForbidden, ReasonNoUsableMethod).
		with(access.CodeUsernameInvalid, usernameReasons...).
		with(access.CodePasswordRejected, passwordReasons...),
	"RegisterPasskeyBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeSSOOnly).
		with(access.CodeRegistrationClosed, "", ReasonRegistrationFull).
		open(access.CodeForbidden).
		with(access.CodeUsernameInvalid, usernameReasons...).
		with(access.CodeOriginRefused, originReasons...),
	"RegisterPasskeyFinish": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeUsernameTaken, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeNotDiscoverable, access.CodeRegistrationFailed, access.CodeSSOOnly).
		with(access.CodeRegistrationClosed, "", ReasonRegistrationFull).
		open(access.CodeForbidden),
	"StepUpCode": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled, access.CodeSSOOnly).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, "").
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked),
	"BeginTOTP": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTOTPDisabled, access.CodeSSOOnly).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeForbidden, ReasonTOTPNeedsPassword),
	"FinishTOTP": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled, access.CodeSSOOnly).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeForbidden, ReasonTOTPNeedsPassword).
		with(access.CodeInvalidBody, "", ReasonSecondFactorProofRequired).
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked, account.ReasonCurrentCodeInvalid),
	"RegenerateRecoveryCode": none(access.CodeHTTPSRequired, access.CodeSSOOnly, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeCeremonyInvalid, access.CodeAssertionFailed, access.CodeUnknownCredential, access.CodePasskeysUnavailable, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, "", ReasonSecondFactorProofRequired).
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked),
	"RemoveTOTP": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeCeremonyInvalid, access.CodeAssertionFailed, access.CodeUnknownCredential, access.CodePasskeysUnavailable, access.CodeSecondFactorUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeRecentAuthRequired, "").
		with(access.CodeInvalidBody, "", ReasonSecondFactorProofRequired).
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked).
		with(access.CodeLastMethod, ReasonLastSecondFactor, account.ReasonOwnerNeedsBreakGlass),
	"PasskeyLoginBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable).
		with(access.CodeOriginRefused, originReasons...),
	"PasskeyLoginFinish": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeInvalidCredentials, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeUnknownCredential, access.CodeAssertionFailed),
	"Logout":             none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable),
	"AcceptInvitePassword": none(access.CodeHTTPSRequired, access.CodePasswordOwnerOnly, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeBreachCheckUnavailable, access.CodeTokenInvalid, access.CodeSSOOnly).
		open(access.CodeForbidden, ReasonNoUsableMethod, account.ReasonSingleOwner).
		with(access.CodePasswordRejected, passwordReasons...),
	"AcceptInvitePasskeyBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeTokenInvalid, access.CodeSSOOnly).
		open(access.CodeForbidden, account.ReasonSingleOwner).
		with(access.CodeOriginRefused, originReasons...),
	"AcceptInvitePasskeyFinish": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeNotDiscoverable, access.CodeRegistrationFailed, access.CodeTokenInvalid, access.CodeSSOOnly).
		open(access.CodeForbidden, account.ReasonSingleOwner),
	"OIDCStart": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable).
		with(access.CodeOIDCUnavailable, "").
		with(access.CodeInvalidBody, ReasonRedirectTooLong),
	"AcceptInviteOIDCBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid).
		with(access.CodeOIDCUnavailable, "").
		open(access.CodeForbidden, account.ReasonSingleOwner),
	"OIDCStartLink":   oidcSessionStartAnswers,
	"OIDCStartStepUp": oidcSessionStartAnswers.with(access.CodeNotFound, "").with(access.CodeSessionExpired, ReasonSessionGone),
	"OIDCStartConfirm": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeOIDCUnavailable, ""),
	"OIDCStartRecover": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable).
		with(access.CodeOIDCUnavailable, ""),
	"OIDCFinish": none(access.CodeHTTPSRequired, access.CodeInvalidCredentials, access.CodeRecentAuthRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeTokenInvalid, access.CodeIdentityTaken, access.CodeAlreadyLinked, access.CodeNotFound, access.CodePersonRequired).
		with(access.CodeOIDCUnavailable, "").
		open(access.CodeOIDCProviderUnavailable, "", ReasonExchangeFailed).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, ReasonNotAdmitted, account.ReasonSingleOwner).
		open(access.CodeOIDCFailed, ReasonExchangeFailed, ReasonFlowInvalid, ReasonNonceMismatch, ReasonPendingTooLarge, ReasonStaleAuthentication, ReasonTokenInvalid).
		with(access.CodeOIDCStateLost, ""),
	"CreatePendingOIDC": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeUsernameTaken, access.CodeIdentityTaken, access.CodeNotFound).
		with(access.CodeOIDCUnavailable, "").
		open(access.CodeForbidden, ReasonProvisioningDisabled, ReasonNotAdmitted, account.ReasonSingleOwner).
		with(access.CodeOIDCFailed, ReasonConfirmRequired).
		with(access.CodeUsernameInvalid, usernameReasons...),
	"LinkPendingOIDCByAdmin": none(access.CodeHTTPSRequired, access.CodeInvalidCredentials, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeIdentityTaken, access.CodeAlreadyLinked, access.CodeNotFound).
		with(access.CodeOIDCUnavailable, "").
		with(access.CodeForbidden, ReasonNotAdmitted).
		with(access.CodeOIDCFailed, ReasonConfirmRequired),
	"PendingOIDC": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeOIDCUnavailable, ""),
	"LinkPendingOIDC": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeIdentityTaken, access.CodeAlreadyLinked, access.CodeNotFound).
		with(access.CodeOIDCUnavailable, "").
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeForbidden, ReasonNotAdmitted).
		with(access.CodeOIDCFailed, ReasonConfirmRequired),
	"UnlinkOIDC": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeLastMethod, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"StepUpPassword": none(access.CodeHTTPSRequired, access.CodePasswordOwnerOnly, access.CodeInvalidCredentials, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled, access.CodeSSOOnly).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, "").
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked).
		with(access.CodeSecondFactorRequired, ReasonSecondFactorHeld),
	"SetPassword": none(access.CodeHTTPSRequired, access.CodePasswordOwnerOnly, access.CodeInvalidCredentials, access.CodeSSOOnly, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeBreachCheckUnavailable).
		with(access.CodeInvalidBody, ReasonCurrentPasswordRequired).
		with(access.CodePasswordRejected, slices.Concat(passwordReasons, []string{string(access.PasswordUnchanged)})...).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"RemovePassword": none(access.CodeHTTPSRequired, access.CodeInvalidCredentials, access.CodeRateLimited, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeLastMethod, "", account.ReasonOwnerNeedsBreakGlass).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"Me": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"BeginAddress": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodeSSOOnly, access.CodeUsernameTaken, access.CodeMailBusy).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeUsernameInvalid, account.ReasonEmpty, account.ReasonDisallowedCharacter, account.ReasonTooLong, account.ReasonNotAnAddress),
	"FinishAddress": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeSSOOnly, access.CodeUsernameTaken).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, "").
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeExpired),
	"UpdateProfile": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, textReason(account.TextFieldDisplayName, account.ReasonDisallowedCharacter), textReason(account.TextFieldDisplayName, account.ReasonTooLong)),
	"StepUpPasskeyBegin": none(access.CodeHTTPSRequired, access.CodeRateLimited, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeNotFound, access.CodeSSOOnly).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeOriginRefused, originReasons...),
	"StepUpPasskeyFinish": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeUnknownCredential, access.CodeAssertionFailed, access.CodeSSOOnly).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"Passkeys": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"PasskeyRegisterBegin": none(access.CodeHTTPSRequired, access.CodeSSOOnly, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable, access.CodeRateLimited, access.CodeCeremonyInvalid, access.CodeAssertionFailed, access.CodeUnknownCredential, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeOriginRefused, originReasons...).
		with(access.CodeInvalidBody, "", ReasonSecondFactorProofRequired).
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked),
	"PasskeyRegisterFinish": none(access.CodeHTTPSRequired, access.CodeSSOOnly, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeDuplicateCredential, access.CodePasskeysUnavailable, access.CodeCeremonyInvalid, access.CodeNotDiscoverable, access.CodeRegistrationFailed).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, ReasonSecondFactorProofRequired),
	"RenamePasskey": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, textReason(account.TextFieldLabel, account.ReasonDisallowedCharacter), textReason(account.TextFieldLabel, account.ReasonTooLong)),
	"RemovePasskey": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeRateLimited, access.CodeCeremonyInvalid, access.CodeAssertionFailed, access.CodeUnknownCredential, access.CodePasskeysUnavailable, access.CodeSecondFactorUnavailable, access.CodeTOTPDisabled).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeLastMethod, "", ReasonLastSecondFactor).
		with(access.CodeInvalidBody, "", ReasonSecondFactorProofRequired).
		with(access.CodeCodeInvalid, account.ReasonCodeInvalid, account.ReasonCodeReused, account.ReasonMethodLocked),
	"WebAuthnSignals": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodePasskeysUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"Sessions": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable),
	"RenameSession": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, textReason(account.TextFieldLabel, account.ReasonDisallowedCharacter), textReason(account.TextFieldLabel, account.ReasonTooLong)),
	"RevokeSession": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"RenewSession": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"PagePresent": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ""),
	"RevokeOtherSessions": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"Browsers": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable),
	"ForgetBrowser": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"ForgetOtherBrowsers": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"Activity": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		with(access.CodeBadQuery, account.ReasonLogKind, account.ReasonLogLimit, account.ReasonLogRange),
	"APIKeys": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent),
	"CreateAPIKey": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeUnknownRight, access.CodeKeyLabelTaken).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeRecentAuthRequired, ReasonFullSignIn).
		open(access.CodeForbidden, account.ReasonExpiryAfterParent, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonLineageTooDeep, account.ReasonOtherUser, account.ReasonRightNotHeld, account.ReasonTargetNotEligible).
		with(access.CodeInvalidBody, ReasonExpiryInvalid, ReasonNoRights, textReason(account.TextFieldLabel, account.ReasonDisallowedCharacter), textReason(account.TextFieldLabel, account.ReasonEmpty), textReason(account.TextFieldLabel, account.ReasonTooLong)),
	"RenameAPIKey": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeKeyLabelTaken).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent).
		with(access.CodeInvalidBody, textReason(account.TextFieldLabel, account.ReasonDisallowedCharacter), textReason(account.TextFieldLabel, account.ReasonEmpty), textReason(account.TextFieldLabel, account.ReasonTooLong)),
	"SetAPIKeyRights": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeUnknownRight).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeRecentAuthRequired, ReasonFullSignIn).
		open(access.CodeForbidden, account.ReasonRightNotHeld).
		with(access.CodeInvalidBody, ReasonNoRights),
	"PauseAPIKey": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone),
	"ResumeAPIKey": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeRecentAuthRequired, ReasonFullSignIn).
		open(access.CodeForbidden),
	"RotateAPIKey": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeRecentAuthRequired, ReasonFullSignIn).
		open(access.CodeForbidden, account.ReasonKeyExpired),
	"KeySelf": none(access.CodeKeyRequired, access.CodeAccountsUnavailable, access.CodeNotFound),
	"RevokeAPIKey": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent),
	"Rights": none(access.CodeHTTPSRequired),
	"Users": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable).
		open(access.CodeForbidden),
	"CreateUser": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeUnknownRight, access.CodeAccountsUnavailable, access.CodeUsernameTaken).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonNotOwner, account.ReasonRightNotHeld, account.ReasonSingleOwner).
		with(access.CodeInvalidBody, ReasonNoRights).
		with(access.CodeUsernameInvalid, usernameReasons...),
	"UpdateUser": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeUnknownRight, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeUsernameTaken).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonLastOwner, account.ReasonOwnerNeedsBreakGlass, account.ReasonNotOwner, account.ReasonOwnerRights, account.ReasonOwnerTarget, account.ReasonRightNotHeld, account.ReasonSingleOwner).
		with(access.CodeInvalidBody, ReasonNoChange, ReasonNoRights).
		with(access.CodeUsernameInvalid, usernameReasons...),
	"DeleteUsers": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeTreeChanged).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, ReasonNoChange).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonKeyNotCurrent, account.ReasonLastOwner, account.ReasonOwnerAlone, account.ReasonOwnerTarget),
	"SetOwner": none(access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonLastOwner, account.ReasonNotOwner, account.ReasonOwnerNeedsBreakGlass, account.ReasonOwnerTarget),
	"GiveTemporaryPassword": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeSSOOnly, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonLinkOnly, account.ReasonNotEnabledUser, account.ReasonOutOfBandOnly, account.ReasonOwnerTarget, account.ReasonRightNotHeld, ReasonNoUsableMethod),
	"RemoveFactors": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeSSOOnly, access.CodeBusy, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeMailBusy).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeInvalidBody, ReasonNoChange).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonNotEnabledUser, account.ReasonOutOfBandOnly, account.ReasonOwnerTarget, account.ReasonRightNotHeld, ReasonNoUsableMethod),
	"Factors": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		open(access.CodeForbidden),
	"UserBrowsers": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		open(access.CodeForbidden),
	"ForgetUserBrowsers": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonOwnerTarget),
	"AdminUnlinkOIDC": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound, access.CodeLastMethod).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonOwnerTarget),
	"SSOReadiness": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeOIDCUnavailable).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent).
		with(access.CodeBadQuery, ""),
	"ApplySSO": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable).
		with(access.CodeSessionExpired, ReasonSessionGone).
		with(access.CodeOIDCUnavailable, "").
		with(access.CodeRecentAuthRequired, ReasonFullSignIn).
		with(access.CodeForbidden, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonNotOwner, account.ReasonOwnerNeedsBreakGlass, account.ReasonRegistrationEnabled, account.ReasonSingleOwner).
		with(access.CodeInvalidBody, ""),
	"CreateInvite": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeUnknownRight, access.CodeAccountsUnavailable, access.CodeUsernameTaken, access.CodeRateLimited, access.CodeMailBusy, access.CodeMailOff).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonNotOwner, account.ReasonRightNotHeld, account.ReasonSingleOwner).
		with(access.CodeInvalidBody, ReasonNoRights, ReasonTTLNegative, ReasonTTLTooLong).
		with(access.CodeUsernameInvalid, usernameReasons...),
	"SendInvite": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeUsernameTaken, access.CodeNotFound, access.CodeRateLimited, access.CodeMailBusy, access.CodeMailOff).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent, account.ReasonKeyRetiring, account.ReasonNotOwner, account.ReasonRightNotHeld, account.ReasonSingleOwner),
	"RevokeInvite": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent, account.ReasonSingleOwner),
	"AllAPIKeys": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable).
		open(access.CodeForbidden, account.ReasonKeyNotCurrent),
	"RevokeAnyAPIKey": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable, access.CodeNotFound).
		with(access.CodeSessionExpired, ReasonSessionGone).
		open(access.CodeForbidden, account.ReasonAdminTarget, account.ReasonKeyNotCurrent),
	"Tokens": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable).
		open(access.CodeForbidden),
	"SecurityLog": none(access.CodeHTTPSRequired, access.CodeRightRequired, access.CodeAccountsUnavailable).
		open(access.CodeForbidden).
		with(access.CodeBadQuery, account.ReasonLogID, account.ReasonLogKind, account.ReasonLogLimit, account.ReasonLogRange),
}

// guardAnswers is what a class's guard can answer: the Authenticator's
// refusals on every class that authenticates, auth_https_required for
// every plain request among them, then the class predicate's. On a fullSignIn
// route a
// session's recent-auth refusal carries full_sign_in.
func guardAnswers(c Class, fullSignIn bool) answers {
	if c == ClassPublic {
		return nil
	}
	as := none(access.CodeAuthRequired, access.CodeKeyInvalid, access.CodeAccountsUnavailable, access.CodeHTTPSRequired).with(access.CodeSessionExpired, "", ReasonOldCookie)
	recent := none(access.CodeRecentAuthRequired)
	if fullSignIn {
		recent = answers{}.with(access.CodeRecentAuthRequired, ReasonFullSignIn)
	}
	switch c {
	case ClassSession:
		as = append(as, none(access.CodePersonRequired)...)
	case ClassRecentAuth:
		as = slices.Concat(as, none(access.CodePersonRequired), recent)
	case ClassKey:
		as = append(as, none(access.CodeKeyRequired)...).with(access.CodeHTTPSRequired, "", ReasonKeyManages)
	case ClassKeyRight:
		as = append(as, none(access.CodePersonRequired, access.CodeRightRequired)...)
	case ClassRecentOrKeyRight:
		as = slices.Concat(as, none(access.CodePersonRequired, access.CodeRightRequired), recent)
	default:
	}
	return as
}

// transportAnswers is what the transport can answer before or around the
// operation: method, origin, mixed-credentials, body, path, query and
// limiter refusals. A plain request's refusal is listed with its
// operation's (opAnswers), which mount answers first on every route but
// State.
func (s *routeSpec) transportAnswers() answers {
	as := none(access.CodeMethodNotAllowed, access.CodeMixedCredentials)
	if s.method != http.MethodGet {
		as = append(as, none(access.CodeCrossOrigin)...)
	}
	if s.request != nil || s.cer != ceremonyNone {
		as = append(as, none(access.CodeBodyTooLarge)...).with(access.CodeUnsupportedMediaType, ReasonContentType).
			with(access.CodeBadBody, ReasonBody, ReasonMalformedJSON, ReasonTrailingData)
		if s.request != nil {
			as = as.with(access.CodeInvalidBody, "", ReasonBody, ReasonUnknownField)
		} else {
			as = as.with(access.CodeInvalidBody, ReasonBody)
		}
	}
	switch {
	case s.query != nil && !s.redirect:
		as = as.with(access.CodeBadQuery, append([]string{""}, tokenInQuery(s)...)...)
	case s.tokenBody:
		as = as.with(access.CodeBadQuery, ReasonTokenInQuery)
	}
	if s.pathID != pathNone {
		as = append(as, none(access.CodeNotFound)...)
	}
	if s.limited {
		as = append(as, none(access.CodeRateLimited)...)
	}
	return as
}

// tokenInQuery is token_in_query on a route taking its token in the body.
func tokenInQuery(s *routeSpec) []string {
	if s.tokenBody {
		return []string{ReasonTokenInQuery}
	}
	return nil
}

// DescriptorConfig is what a route's Path, access level and codes read:
// Config's two prefixes, AdmitCodes and AdmitCallerCodes, and
// account.Config's FirstOwner's OwnerCodes, which join the codes of the
// routes that may create the first owner: nil without a hook, empty for one that
// declares none (account.Service.OwnerCodes).
type DescriptorConfig struct {
	Prefix           string
	OIDCPrefix       string
	AdmitCodes       []errcode.Code
	AdmitCallerCodes []errcode.Code
	OwnerCodes       []errcode.Code
	// OnePerson is an app whose Policy admits one account (account.Service.OnePerson):
	// it has no route about other people, and its security log asks an API key for
	// access.RightAPIKeys.
	OnePerson bool
}

// Descriptors returns every route's Descriptor, in Routes order, with no
// Account: for values New accepts it equals the Descriptors of New's Routes.
func Descriptors(cfg DescriptorConfig) []Descriptor {
	rows := specsFor(cfg.OnePerson)
	out := make([]Descriptor, len(rows))
	for i := range rows {
		out[i] = rows[i].descriptor(&cfg)
	}
	return out
}

// specsFor is the routes of an app with several people or one.
func specsFor(onePerson bool) []routeSpec {
	if !onePerson {
		return specs
	}
	rows := slices.DeleteFunc(slices.Clone(specs), func(s routeSpec) bool { return s.people })
	for i := range rows {
		if rows[i].name == routeSecurityLog {
			rows[i].right = access.RightAPIKeys // nobody has access.RightUsers there
		}
	}
	return rows
}

// answers is every code the route can answer, with its
// reasons: its guard's, its transport's and its operation's.
func (s *routeSpec) answers() answers {
	return slices.Concat(guardAnswers(s.class, s.fullSignIn), s.transportAnswers(), opAnswers[s.op])
}

// admitsCaller reports a route on which AdmitCaller runs.
func (s *routeSpec) admitsCaller() bool { return s.class != ClassPublic || s.asksCaller }

func (s *routeSpec) descriptor(dc *DescriptorConfig) Descriptor {
	path := dc.Prefix + s.path
	switch {
	case s.oidc:
		path = dc.OIDCPrefix + s.path
	case s.wellKnown:
		path = s.path
	}
	kind := KindJSON
	if s.redirect {
		kind = KindRedirect
	}
	hooks := hookAnswers(dc.AdmitCodes)
	if s.admitsCaller() {
		hooks = append(hooks, hookAnswers(dc.AdmitCallerCodes)...)
	}
	answers := slices.Concat(s.answers(), hooks, s.ownerAnswers(dc.OwnerCodes)).merged()
	codes := make([]errcode.Code, len(answers))
	for i := range answers {
		codes[i] = answers[i].Code
	}
	var params []Param
	if s.pathID != pathNone {
		params = []Param{{Name: pathKey, Type: s.pathID.paramType()}}
	}
	var markers []Marker
	if s.redirect && !s.wellKnown {
		markers = []Marker{
			{Key: markerOIDC, Values: []string{oidcConfirmed, oidcLink, oidcNotLinked, oidcSteppedUp}},
			{Key: markerError, Values: reasonStrings(codes)},
		}
	}
	return Descriptor{
		Name:            s.name,
		Method:          s.method,
		Path:            path,
		Class:           s.class,
		Right:           s.right,
		Passive:         s.passive,
		Kind:            kind,
		FullSignIn:      s.fullSignIn,
		Request:         s.wireRequest(),
		Query:           s.query,
		Response:        s.response,
		Array:           s.array,
		Codes:           codes,
		Answers:         answers,
		Params:          params,
		Markers:         markers,
		Status:          s.success,
		RequestHeaders:  s.requestHeaders(),
		ResponseHeaders: s.responseHeaders(),
		Resend:          s.resend,
		PersonOnly:      s.class == ClassSession || s.class == ClassRecentAuth,
		PlainHTTP:       s.plainOK,
		SetsSession:     s.setsSession,
		TrustsDevice:    s.trusts,
		WellKnown:       s.wellKnown,
		Doc:             s.docText(),
	}
}

// answersHead reports a GET route also answering HEAD (RFC 9110 §9.1),
// but the callback, whose GET spends its flow and sets the session.
func (s *routeSpec) answersHead() bool {
	return s.method == http.MethodGet && s.name != routeOIDCCallback
}

// serves reports whether s answers method: its own, and HEAD beside a GET
// that answers it.
func (s *routeSpec) serves(method string) bool {
	return method == s.method || method == http.MethodHead && s.answersHead()
}

// allow is the methods s serves, as Allow lists them.
func (s *routeSpec) allow() []string {
	if s.answersHead() {
		return []string{s.method, http.MethodHead}
	}
	return []string{s.method}
}

// docText is s.doc, with the check samePage adds to a passkey begin.
func (s *routeSpec) docText() string {
	if s.response == ceremonyResponse {
		return strings.TrimSuffix(s.doc, ".") + ", unless the request's Origin header names another page."
	}
	return s.doc
}

// requestHeaders is what the route requires besides its credential: a
// passkey finish's body is the browser's credential JSON as it came, so
// the ceremony its begin answered travels in CeremonyHeader.
func (s *routeSpec) requestHeaders() []string {
	if s.request == nil && s.cer != ceremonyNone {
		return []string{CeremonyHeader}
	}
	return nil
}

// responseHeaders is what a success carries for the client to read: the
// Location of a create (RFC 9110 §15.3.2) or of a redirect (§15.4.3).
func (s *routeSpec) responseHeaders() []string {
	if s.success == http.StatusCreated || s.success == http.StatusFound {
		return []string{"Location"}
	}
	return nil
}

// wireRequest is the route's body type: its request, or on a WebAuthn
// finish the credential JSON the handler reads raw.
func (s *routeSpec) wireRequest() reflect.Type {
	switch {
	case s.request != nil:
		return s.request
	case s.cer == ceremonyAssertion:
		return typeOf[AuthenticationResponseJSON]()
	case s.cer == ceremonyRegistration:
		return typeOf[RegistrationResponseJSON]()
	default:
		return nil
	}
}

// ownerAnswers is hookAnswers of codes on a route that may create the
// first owner, none on any other. codes is nil without a hook; one that
// declares no code can fail all the same, so it brings internal_error.
func (s *routeSpec) ownerAnswers(codes []errcode.Code) answers {
	if !s.firstOwner || codes == nil {
		return nil
	}
	return append(none(access.CodeInternalError), hookAnswers(codes)...)
}

// hookAnswers is what a hook declaring codes can answer: each of
// them with a reason of its own, and internal_error.
func hookAnswers(codes []errcode.Code) answers {
	if len(codes) == 0 {
		return nil
	}
	as := none(access.CodeInternalError)
	for _, c := range codes {
		as = as.open(c, "")
	}
	return as
}

// codeRank is each code's position in access.Codes().
var codeRank = func() map[errcode.Code]int {
	codes := access.Codes()
	m := make(map[errcode.Code]int, len(codes))
	for i, c := range codes {
		m[c] = i
	}
	return m
}()

// inCodesOrder dedupes codes and orders them as access.Codes() does, a code
// it does not list after them in first-seen order.
func inCodesOrder(codes []errcode.Code) []errcode.Code {
	out := make([]errcode.Code, 0, len(codes))
	for _, c := range codes {
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b errcode.Code) int { return rank(a) - rank(b) })
	return out
}

func rank(c errcode.Code) int {
	if r, ok := codeRank[c]; ok {
		return r
	}
	return len(codeRank)
}
