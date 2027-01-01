import { createPresence } from "./presence.js";
import { createRenewal } from "./renew.js";
import type {
  AuthErr,
  AuthMethod,
  AuthRequestOptions,
  AuthResult,
  AuthTransport,
} from "./transport.js";
import {
  list,
  parseActivityView,
  parseBrowserView,
  parseCreationCeremonyResponse,
  parseRequestCeremonyResponse,
  parseKeyCreatedResponse,
  parseKeyView,
  parseMeResponse,
  parseSessionRenewedResponse,
  parseOIDCStartResponse,
  parsePasskeyView,
  parsePendingLinkResponse,
  parseReadiness,
  parseSecurityLogView,
  parseSessionView,
  parseSignInOutcome,
  parsePasskeySignedInResponse,
  parsePasskeyStepOutcome,
  parseSignedInResponse,
  parseStateResponse,
  parseTOTPBeginResponse,
  parsePendingTOTPBeginResponse,
  parseEnrolmentOutcome,
  parseRegistrationOutcome,
  parseRecoveryCodeIssuedResponse,
  authCode,
  parseLoginTaskResponse,
  parseRecoveryCodeResponse,
  parsePasskeyRegisteredResponse,
  parseTokenResponse,
  parseTokenView,
  parseRight,
  parseTemporaryPasswordResponse,
  parseFactorsView,
  parseWayBackResponse,
  parseDeletedResponse,
  parseUserView,
  parseWebAuthnSignals,
} from "./wire.js";
import type {
  ActivityView,
  AssertionJSON,
  AttestationJSON,
  BrowserForgetRequest,
  BrowserView,
  CeremonyResponse,
  InviteAcceptRequest,
  InviteRequest,
  KeyCreatedResponse,
  KeyView,
  LoginRequest,
  LoginTaskResponse,
  MeResponse,
  SessionRenewedResponse,
  NameRequest,
  KeyRightsRequest,
  NewKeyRequest,
  NewUserRequest,
  OIDCStartResponse,
  OwnerRequest,
  TemporaryPasswordRequest,
  TemporaryPasswordResponse,
  PasskeyView,
  PasswordChangeRequest,
  PasswordRemoveRequest,
  PasswordRequest,
  PendingAttemptRequest,
  PendingCreateRequest,
  PendingLinkByAdminRequest,
  PendingLinkResponse,
  FactorsView,
  LostRequest,
  WayBackResponse,
  AddressCodeRequest,
  AddressRequest,
  ProfileRequest,
  Readiness,
  RedirectRequest,
  RegisterPasskeyBeginRequest,
  RegisterPasswordRequest,
  RegistrationOutcome,
  SecondFactorProof,
  FactorRemovalRequest,
  SecurityLogView,
  SessionView,
  SetupPasswordRequest,
  SignInOutcome,
  PasskeySignedInResponse,
  PasskeyStepOutcome,
  SignedInResponse,
  StateResponse,
  TOTPBeginResponse,
  PendingTOTPBeginResponse,
  EnrolmentOutcome,
  TOTPFinishRequest,
  RecoveryCodeIssuedResponse,
  RecoveryCodeResponse,
  PasskeyRegisteredResponse,
  PasswordForgotRequest,
  SetPasskeyBeginRequest,
  TicketRequest,
  TokenRequest,
  TokenResponse,
  TokenView,
  UserUpdateRequest,
  Right,
  DeleteRequest,
  DeletedResponse,
  UserView,
  Validator,
  WebAuthnSignals,
  SSOMode,
} from "./wire.js";

/** What the client reads from an error answer's body. */
export interface Refusal {
  readonly code?: string;
  readonly reason?: string;
}

export interface AuthClientOptions {
  /** The app's transport, `@cplieger/reactive`'s `createFetch` instance or any `AuthTransport`. */
  readonly fetch: AuthTransport;
  /**
   * The absolute URL every route path resolves against. Unset, the page's `location.href`; with
   * neither, `createAuthClient` throws a `TypeError`. A route path starts with `/`, so only its
   * origin counts: `prefix` and `oidcPrefix` place the routes on it.
   */
  readonly base?: string;
  /** accesshttp.Config.Prefix. */
  readonly prefix: string;
  /** accesshttp.Config.OIDCPrefix. */
  readonly oidcPrefix: string;
  /**
   * Reads `code` and `reason` from the app's error body, for an app whose ErrorWriter nests them.
   * Unset, they are read at the body's top level. What it answers is the failure's code and reason.
   * It must return for any parsed body: one that throws rejects the call.
   */
  readonly refusal?: (body: unknown) => Refusal;
  /**
   * Whether the person ticked "This is a trusted device", asked at each call that can sign them
   * in or sends them to the provider. Their session then lasts the app's longer time since its
   * last use and outlives the browser's close. Unset, no device is trusted.
   */
  readonly trustedDevice?: () => boolean;
}

/** loginPassword's option. */
export interface LoginPasswordOptions {
  /**
   * Answers the proof of a task, or undefined when the person has left: the refusal is the answer
   * then. @cplieger/ui's worker does it.
   */
  readonly solve?: (task: string) => Promise<string | undefined>;
}

/** A factor removal's option. */
export interface RemovalOptions {
  /** Remove and end all other sessions of the user, in the removal's one write. */
  readonly endOtherSessions?: boolean;
}

/** A finish route's body as the ceremonies build it. */
export type PublicKeyCredentialJSON = AttestationJSON | AssertionJSON;

declare const settledMark: unique symbol;

/**
 * A result whose error answer the client read through `refusal`, once: what each of its calls
 * returns, `request` included. The mark is in the type alone, so a copy stays settled, and
 * `withStepUp` takes only a settled result.
 */
export type Settled<T> = AuthResult<T> & { readonly [settledMark]: true };

/**
 * One method per JSON route of accesshttp under the two prefixes, each decoded through wire.ts: a
 * 2xx body that is not the route's type is the fetch instance's "decode" failure. The OIDC
 * callback, a redirect, is the identity provider's navigation back to the app, and password and
 * credential managers read the two `.well-known` routes, so none of the three has a method.
 */
export interface AuthClient {
  readonly prefix: string;
  readonly oidcPrefix: string;
  /**
   * An app's own call: path resolves against the origin of `base`, with no prefix, through the
   * transport and destination rule of every call, a redirect refused. Its error answer's code and
   * reason come from `refusal`, so `authCode`, `authReason` and `withStepUp` read it as they read
   * the client's. With a decoder, an empty 2xx answer's data is undefined.
   */
  request<T>(
    method: AuthMethod,
    path: `/${string}`,
    options: Omit<AuthRequestOptions<T>, "redirect"> & { readonly decoder: (body: unknown) => T },
  ): Promise<Settled<T | undefined>>;
  request(
    method: AuthMethod,
    path: `/${string}`,
    options?: Omit<AuthRequestOptions<unknown>, "redirect">,
  ): Promise<Settled<unknown>>;
  state(): Promise<Settled<StateResponse>>;
  /** pending enrol under "Require a second factor", with nothing created yet. */
  setupPassword(r: SetupPasswordRequest): Promise<Settled<SignInOutcome>>;
  /**
   * A task for a password sign-in: fetch one while state().login_task and solve it while the
   * person types, then send its proof with loginPassword.
   */
  loginTask(): Promise<Settled<LoginTaskResponse>>;
  /**
   * With `solve`, a sign-in the server wants a proof for ("auth_task_required") fetches a task,
   * has it solved and goes out again, once. That takes seconds: say so on the page.
   */
  loginPassword(r: LoginRequest, o?: LoginPasswordOptions): Promise<Settled<SignInOutcome>>;
  /** A pending sign-in's code step; continue with the answer's newest ticket. */
  loginCode(ticket: string, code: string): Promise<Settled<SignInOutcome>>;
  /** loginSecondPasskey's begin: a ceremony limited to the ticket's user's passkeys. */
  loginSecondPasskeyBegin(
    r: TicketRequest,
  ): Promise<Settled<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>>;
  loginSecondPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<PasskeyStepOutcome>>;
  /** A pending sign-in's recovery-code step: a pending enrolment marked recovered, never a session. */
  loginRecoveryCode(ticket: string, code: string): Promise<Settled<SignInOutcome>>;
  /**
   * Asks for a link for a new password, while state().password_link. The answer is the same for
   * every address: say that a link is on its way if this account can get mail.
   */
  passwordForgot(r: PasswordForgotRequest): Promise<Settled<void>>;
  /**
   * Opens the link a mail brought: a pending sign-in with by_link, whose steps end in
   * credential_set and never in a session. Call it when the person presses a button, never as the
   * page loads, since mail scanners open links. It may be opened again until the new password is
   * set; auth_token_invalid then.
   */
  loginLink(r: TokenRequest): Promise<Settled<SignInOutcome>>;
  /**
   * A set_credential step's password: credential_set, or pending enrol under "Require a second
   * factor". o.keepKeys is the person's choice after a link (Pending.by_link).
   */
  loginSetPassword(
    ticket: string,
    password: string,
    o?: { readonly keepKeys?: boolean },
  ): Promise<Settled<SignInOutcome>>;
  /** loginSetPasskey's begin: a registration for the ticket's user. */
  loginSetPasskeyBegin(
    r: SetPasskeyBeginRequest,
  ): Promise<Settled<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  loginSetPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<SignInOutcome>>;
  /** A pending enrolment's TOTP begin; the ticket keeps the secret for pendingTOTPFinish. */
  pendingTOTPBegin(r: TicketRequest): Promise<Settled<PendingTOTPBeginResponse>>;
  /** Binds the authenticator pendingTOTPBegin showed: signed in, or credential_set after a temporary password. */
  pendingTOTPFinish(ticket: string, code: string): Promise<Settled<EnrolmentOutcome>>;
  /** pendingPasskey's begin: a registration for the ticket's user. */
  pendingPasskeyBegin(
    r: TicketRequest,
  ): Promise<Settled<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  pendingPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<EnrolmentOutcome>>;
  /** A modal and a conditional sign-in begin alike; signInWithPasskey sets the mediation. */
  loginPasskeyBegin(): Promise<Settled<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>>;
  loginPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<PasskeySignedInResponse>>;
  logout(): Promise<Settled<void>>;
  /** Sign in by single sign-on: go to the answer's URL. */
  oidcStartSignIn(r: RedirectRequest): Promise<Settled<OIDCStartResponse>>;
  oidcStartLink(r: RedirectRequest): Promise<Settled<OIDCStartResponse>>;
  oidcStartStepUp(r: RedirectRequest): Promise<Settled<OIDCStartResponse>>;
  /** Renew the pending identity's proof: go to the answer's URL, which returns with oidc=confirmed. */
  oidcStartConfirm(r: PendingAttemptRequest): Promise<Settled<OIDCStartResponse>>;
  /**
   * Recover an account by single sign-on: go to the answer's URL, which returns with
   * oidc=not_linked and the identity waiting for oidcLinkByAdmin. It creates and signs in no account.
   */
  oidcStartRecover(): Promise<Settled<OIDCStartResponse>>;
  /** Accept an invite by single sign-on: go to the answer's URL. The token travels in the body only. */
  inviteAcceptOIDC(r: TokenRequest): Promise<Settled<OIDCStartResponse>>;
  oidcPending(): Promise<Settled<PendingLinkResponse>>;
  /** The pending screen's "Create a new account"; a taken name keeps the pending state. */
  oidcCreatePending(r: PendingCreateRequest): Promise<Settled<SignedInResponse>>;
  /** Under sso "only": link the pending identity to an account with its admin's temporary password. */
  oidcLinkByAdmin(r: PendingLinkByAdminRequest): Promise<Settled<SignedInResponse>>;
  oidcLinkPending(r: PendingAttemptRequest): Promise<Settled<MeResponse>>;
  oidcUnlink(): Promise<Settled<void>>;
  /**
   * Creates the account the invite names: signed in, or a pending enrol under "Require a second
   * factor", with the invite not yet spent. An invite whose name was taken since answers as a spent
   * one, `auth_token_invalid`.
   */
  inviteAcceptPassword(r: InviteAcceptRequest): Promise<Settled<SignInOutcome>>;
  /** acceptInviteWithPasskey's begin. */
  inviteAcceptPasskeyBegin(
    r: TokenRequest,
  ): Promise<Settled<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  inviteAcceptPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<SignedInResponse>>;
  /** Only while state().registration is not "off": signed in, pending enrol under the rule, or waiting. */
  registerPassword(r: RegisterPasswordRequest): Promise<Settled<RegistrationOutcome>>;
  /** signUpWithPasskey's begin. */
  registerPasskeyBegin(
    r: RegisterPasskeyBeginRequest,
  ): Promise<Settled<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  registerPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<EnrolmentOutcome>>;
  /**
   * Who is signed in. Once the page has an account, somebody else, whom another tab signed in, is
   * the error `account_mismatch` and no data: load the page again then.
   */
  me(): Promise<Settled<MeResponse>>;
  updateProfile(r: ProfileRequest): Promise<Settled<MeResponse>>;
  /**
   * Sends six digits to an address the person wants as their name, or to the one they have, which
   * confirms it. me().address_waiting is there while they are on their way. Without mail a new
   * address is theirs at once, and address_waiting is absent. Call it through withStepUp.
   */
  addressBegin(r: AddressRequest): Promise<Settled<MeResponse>>;
  /**
   * Takes the digits. After auth_code_invalid read me() again: address_waiting says how many tries
   * are left, and is gone with the digits. auth_username_taken is told here, never before.
   */
  addressFinish(r: AddressCodeRequest): Promise<Settled<MeResponse>>;
  stepUpPassword(r: PasswordRequest): Promise<Settled<void>>;
  /** Offered only while methods.totp.usable. */
  stepUpCode(code: string): Promise<Settled<void>>;
  /** From Account under recent sign-in and HTTPS, for a user with a password. */
  beginTOTP(): Promise<Settled<TOTPBeginResponse>>;
  /** current_code is the replaced authenticator's code, required when one is enrolled. */
  finishTOTP(r: TOTPFinishRequest): Promise<Settled<RecoveryCodeIssuedResponse>>;
  /**
   * A proof while methods.totp.usable; none for an authenticator the app turned off, which
   * needs a recent sign-in instead (withStepUp). o.endOtherSessions also ends every other session.
   */
  removeTOTP(proof?: SecondFactorProof, o?: RemovalOptions): Promise<Settled<void>>;
  /** Under recent sign-in and HTTPS, with a current code or passkey: the new code, shown once. */
  regenerateRecoveryCode(proof: SecondFactorProof): Promise<Settled<RecoveryCodeResponse>>;
  stepUpPasskeyBegin(): Promise<Settled<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>>;
  stepUpPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<void>>;
  /** recovery_code is set when a first password issued one: show it once. */
  setPassword(r: PasswordChangeRequest): Promise<Settled<RecoveryCodeIssuedResponse>>;
  removePassword(r: PasswordRemoveRequest): Promise<Settled<void>>;
  passkeys(): Promise<Settled<readonly PasskeyView[]>>;
  /** proof while methods.second_factor_held. */
  passkeyRegisterBegin(
    proof?: SecondFactorProof,
  ): Promise<Settled<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  passkeyRegisterFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<Settled<PasskeyRegisteredResponse>>;
  renamePasskey(id: number, r: NameRequest): Promise<Settled<void>>;
  /** proof while methods.second_factor_held; o.endOtherSessions also ends every other session. */
  removePasskey(id: number, proof?: SecondFactorProof, o?: RemovalOptions): Promise<Settled<void>>;
  webauthnSignals(): Promise<Settled<WebAuthnSignals>>;
  sessions(): Promise<Settled<readonly SessionView[]>>;
  renameSession(id: string, r: NameRequest): Promise<Settled<void>>;
  revokeSession(id: string): Promise<Settled<void>>;
  /**
   * Gives this session another cookie once its own is an hour old, and does nothing before that.
   * After a me() the client asks by itself while somebody uses the page, so an app need not.
   */
  renewSession(): Promise<Settled<SessionRenewedResponse>>;
  /**
   * Reports that the page is open in front of the person, which counts as a use. After a me() the
   * client does so by itself while the page can be seen, so an app need not.
   */
  reportPresence(): Promise<Settled<void>>;
  revokeOtherSessions(): Promise<Settled<void>>;
  /** The browsers the account knows; with sessions() by browser_id, one list of both. */
  browsers(): Promise<Settled<readonly BrowserView[]>>;
  /** Also ends the sessions on it, this one included. */
  forgetBrowser(id: string): Promise<Settled<void>>;
  /** revokeOtherSessions() that also forgets every browser but this one. */
  forgetOtherBrowsers(): Promise<Settled<void>>;
  /** What happened on the account, with adminSecurityLog()'s order, bounds and page sizes. */
  activity(q?: {
    readonly seqFrom?: number;
    readonly seqTo?: number;
    readonly kind?: readonly string[];
    readonly limit?: number;
    readonly sort?: "seq" | "-seq";
  }): Promise<Settled<ActivityView>>;
  /** A session or a key with the right api_keys; renameKey and revokeKey admit the same, and a key may revoke itself. */
  keys(): Promise<Settled<readonly KeyView[]>>;
  /**
   * A label another unexpired key of the user carries, compared after NFC and
   * case folding, is auth_key_label_taken; an empty one is invalid_body with
   * reason label_empty.
   */
  createKey(r: NewKeyRequest): Promise<Settled<KeyCreatedResponse>>;
  /** The label follows createKey's rule; the key's own label is free, so a key can be recased. */
  renameKey(id: number, r: NameRequest): Promise<Settled<void>>;
  /**
   * What the key may do, without a new secret, which needs a recent full
   * sign-in. A key made by it loses what it loses.
   */
  setKeyRights(id: number, r: KeyRightsRequest): Promise<Settled<void>>;
  /** Switches the key off, and every key made by it, until resumeKey. */
  pauseKey(id: number): Promise<Settled<void>>;
  /**
   * Needs a recent full sign-in. A key made by it that was paused by itself
   * stays off, and so does this one while a key above it is paused.
   */
  resumeKey(id: number): Promise<Settled<void>>;
  /**
   * A new secret for the same key, which needs recent auth. The secret the
   * key's clients use keeps working until the new one is first used or
   * details.previous_until passes. Rotating again while it still works keeps
   * it and its previous_until, and the secret the earlier rotation answered
   * stops working at once. A leaked key is revoked, not rotated.
   */
  rotateKey(id: number): Promise<Settled<KeyCreatedResponse>>;
  revokeKey(id: number): Promise<Settled<void>>;
  /** What people and API keys may do in this app, in the order a form shows it. */
  rights(): Promise<Settled<readonly Right[]>>;
  adminUsers(): Promise<Settled<readonly UserView[]>>;
  adminCreateUser(r: NewUserRequest): Promise<Settled<UserView>>;
  adminUpdateUser(id: number, r: UserUpdateRequest): Promise<Settled<UserView>>;
  /** Owners only, under recent auth; an owner needs a password or a passkey. */
  adminSetOwner(id: number, r: OwnerRequest): Promise<Settled<UserView>>;
  /**
   * A temporary password for somebody who forgot theirs, to show once and hand over. It needs a
   * recent full sign-in, and never works on an owner or on somebody of single sign-on.
   */
  adminTemporaryPassword(
    id: number,
    r?: TemporaryPasswordRequest,
  ): Promise<Settled<TemporaryPasswordResponse>>;
  /** Where somebody is signed in and which browsers their account knows, as `browsers()` says it of one's own. */
  adminUserBrowsers(id: number): Promise<Settled<readonly BrowserView[]>>;
  /**
   * Ends somebody's sign-ins on one browser, or on all of them with `{}`, and forgets it: for a
   * stolen laptop. Their password, passkeys and API keys stay, and the temporary passwords they
   * gave to others end. It needs a recent sign-in, and of somebody who manages users only an owner
   * does it.
   */
  adminForgetBrowsers(id: number, r: BrowserForgetRequest): Promise<Settled<void>>;
  /** What somebody has beside a password: ask them which of it is lost. */
  adminUserFactors(id: number): Promise<Settled<FactorsView>>;
  /**
   * Takes from somebody what they have lost and opens the way back: a link goes to their confirmed
   * address, or the answer has a temporary password to hand over. Every sign-in and the password
   * end. It needs a recent full sign-in, and whoever does it can get into the account. For somebody
   * with a passkey alone it takes the place of adminTemporaryPassword, which answers link_only.
   */
  adminRemoveFactors(id: number, r: LostRequest): Promise<Settled<WayBackResponse>>;
  /** A session or a key with the right users, with no step-up. A refusal is the body's: an owner sees its own change's. */
  adminSSOReadiness(mode: SSOMode): Promise<Settled<Readiness>>;
  /** An owner under recent auth, or a key with the right sign_in: answers exactly the refusal adminSSOReadiness showed. */
  adminApplySSO(mode: SSOMode): Promise<Settled<void>>;
  /**
   * Deletes the listed users and keys, all of them or none. belowUser and belowKey show what stands
   * below one, and treeUsers lists it.
   */
  adminDeleteUsers(r: DeleteRequest): Promise<Settled<DeletedResponse>>;
  /** Removes the user's identity-provider link and ends all their sessions; refused as auth_last_method when the link is the only way in. */
  adminUnlinkOIDC(id: number): Promise<Settled<void>>;
  /** Names the account the invite creates; a name an account holds is `auth_username_taken`. */
  adminInvite(r: InviteRequest): Promise<Settled<TokenResponse>>;
  adminTokens(): Promise<Settled<readonly TokenView[]>>;
  /** Withdraws one live invite by its TokenView id; a withdrawn, spent or expired one is `not_found`. */
  adminRevokeInvite(id: string): Promise<Settled<void>>;
  /**
   * Sends a live invite to its address by mail, while me().mail. A new one takes its place, so read
   * the list again: the link from before ends.
   */
  adminSendInvite(id: string): Promise<Settled<TokenResponse>>;
  adminKeys(): Promise<Settled<readonly KeyView[]>>;
  adminRevokeKey(id: number): Promise<Settled<void>>;
  /**
   * Newest first, or oldest first with sort "seq"; seqFrom and seqTo are the first and the last
   * entry that may come. kind empty or absent is every kind.
   */
  adminSecurityLog(q?: {
    readonly user?: number;
    readonly actor?: number;
    readonly actorKey?: number;
    readonly seqFrom?: number;
    readonly seqTo?: number;
    readonly kind?: readonly string[];
    readonly limit?: number;
    readonly sort?: "seq" | "-seq";
  }): Promise<Settled<SecurityLogView>>;
}

// signedIn reports whether a step's answer has signed somebody in: a pending or waiting one, the
// address of a login service and a new password have not.
function signedIn(out: unknown): boolean {
  return typeof out === "object" && out !== null && ("signed_in" in out || "session_id" in out);
}

// The fetch instance's decoder contract is to throw on a mismatch, which it turns into a
// "decode" failure; a wire.ts validator answers undefined instead.
export function decoder<T>(validate: Validator<T>): (v: unknown) => T {
  return (v) => {
    const out = validate(v);
    if (out === undefined) {
      throw new TypeError("response body is not the route's wire type");
    }
    return out;
  };
}

// An array value is one key per element, the form the server reads a repeated key in.
function query(params: Readonly<Record<string, string | readonly string[] | undefined>>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    for (const one of typeof v === "string" ? [v] : (v ?? [])) {
      q.append(k, one);
    }
  }
  const s = q.toString();
  return s === "" ? "" : `?${s}`;
}

// unsent is a refusal the client made before sending: no answer arrived, so none is read.
const unsent = (e: AuthErr): Settled<never> => e as Settled<never>;

const invalid = (error: string): Settled<never> =>
  unsent({ ok: false, status: 0, sent: false, code: "invalid", error });

// RFC 3986 §5.2.4 removes "." and ".." segments, and "" names the collection, so none of the
// three can address one resource; the request is refused before it is sent.
function withSegment<T>(
  id: string,
  send: (seg: string) => Promise<Settled<T>>,
): Promise<Settled<T>> {
  if (id === "" || id === "." || id === "..") {
    return Promise.resolve(invalid("the path segment is empty or a dot segment"));
  }
  return send(encodeURIComponent(id));
}

// W3C Secure Contexts, "Is origin potentially trustworthy?": https, and http on localhost,
// 127.0.0.0/8 or ::1, the hosts configuration.md lets a server mark Secure. WHATWG URL parsing
// has already lowercased the host and written an IPv4 literal in dotted decimal.
function secureOrigin(u: URL): boolean {
  if (u.protocol === "https:") {
    return true;
  }
  const h = u.hostname;
  return (
    u.protocol === "http:" && (h === "localhost" || h === "[::1]" || /^127(\.\d+){3}$/.test(h))
  );
}

// One destination rule for every call, state() and request included: to a secure origin, to the
// origin of base, and to the page's own origin where a page exists. The transport may add a
// credential to any call, so nothing is sent elsewhere.
function localRefusal(u: URL, root: URL): AuthErr | undefined {
  if (!secureOrigin(u)) {
    return {
      ok: false,
      status: 0,
      sent: false,
      code: "auth_https_required",
      error: "This needs HTTPS.",
    };
  }
  const page = (globalThis as { readonly location?: Location }).location;
  if (u.origin !== root.origin || (page !== undefined && u.origin !== page.origin)) {
    return {
      ok: false,
      status: 0,
      sent: false,
      code: "auth_cross_origin",
      error: "Cross-origin requests are refused.",
    };
  }
  return undefined;
}

function topLevel(body: unknown): Refusal {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return {};
  }
  const b = body as Record<string, unknown>;
  const text = (k: string): string | undefined => {
    const v = Object.hasOwn(b, k) ? b[k] : undefined;
    return typeof v === "string" && v !== "" ? v : undefined;
  };
  const code = text("code");
  const reason = text("reason");
  return { ...(code === undefined ? {} : { code }), ...(reason === undefined ? {} : { reason }) };
}

// An error answer with a body takes its code and reason from the refusal hook alone, so a code
// the transport lifted from the body's top level never stands beside a nested one. Each field is
// read by name, so one a transport's failure holds on its prototype is kept.
function settle(e: AuthErr, read: (body: unknown) => Refusal): AuthErr {
  const { status, sent, error, serverMessage, requestId, redirected, body, headers } = e;
  if (status < 400 || status > 599 || body === undefined) {
    return e;
  }
  const r = read(body);
  const code = typeof r.code === "string" && r.code !== "" ? r.code : undefined;
  const reason = typeof r.reason === "string" && r.reason !== "" ? r.reason : undefined;
  return {
    ok: false,
    status,
    error,
    body,
    ...(sent === undefined ? {} : { sent }),
    ...(serverMessage === undefined ? {} : { serverMessage }),
    ...(requestId === undefined ? {} : { requestId }),
    ...(redirected === undefined ? {} : { redirected }),
    ...(headers === undefined ? {} : { headers }),
    ...(code === undefined ? {} : { code }),
    ...(reason === undefined ? {} : { reason }),
  };
}

// The options a call hands the transport, each read by name, so one held on a prototype, such as
// a class's decoder, is kept, and redirect "error" on every call.
function byName<T>(o: Omit<AuthRequestOptions<T>, "redirect">): AuthRequestOptions<T> {
  const { body, headers, signal, decoder, ignoreBody, expect } = o;
  return {
    redirect: "error",
    ...(body === undefined ? {} : { body }),
    ...(headers === undefined ? {} : { headers }),
    ...(signal === undefined ? {} : { signal }),
    ...(decoder === undefined ? {} : { decoder }),
    ...(ignoreBody === undefined ? {} : { ignoreBody }),
    ...(expect === undefined ? {} : { expect }),
  };
}

// The account an answer's Account-Hint names: one RFC 9651 String, whose quotes and escapes the
// transport puts on again.
function hintOf(headers: Headers): string | undefined {
  const quoted = /^"((?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\[\\"])*)"$/.exec(
    headers.get("Account-Hint") ?? "",
  );
  return quoted?.[1]?.replace(/\\([\\"])/g, "$1");
}

const num = (n: number | undefined): string | undefined =>
  n === undefined ? undefined : String(n);

export function createAuthClient(opts: AuthClientOptions): AuthClient {
  const { fetch: transport, prefix, oidcPrefix } = opts;
  const read = opts.refusal ?? topLevel;
  const settled = <T>(r: AuthResult<T>): Settled<T> => (r.ok ? r : settle(r, read)) as Settled<T>;
  const page = (globalThis as { readonly location?: Location }).location;
  const base = opts.base ?? page?.href;
  if (base === undefined) {
    throw new TypeError("createAuthClient needs a base URL where no page exists");
  }
  const root = new URL(base);
  root.username = "";
  root.password = "";

  // The account this page writes for, as the server named it in Account-Hint with the last sign-in
  // or sign-out of this page, else with a me(): undefined until then, and from a server that names
  // none. Any other answer leaves it, a sign-in's that has signed nobody in yet too: it names whom
  // another tab may have signed in, and a write of this page is refused then.
  let account: string | undefined;
  let changes = 0;
  async function shows<T>(
    call: Promise<Settled<T>>,
    changed: (data: unknown) => boolean = () => true,
  ): Promise<Settled<T>> {
    const res = await call;
    if (res.ok && changed(res.data)) {
      account = hintOf(res.headers);
      changes++;
    }
    return res;
  }
  // A me() names the account while the page has none. Somebody else's data never reaches the page:
  // a form made of it would show one person and write for the other.
  async function reads<T>(call: Promise<Settled<T>>): Promise<Settled<T>> {
    const asked = changes;
    const res = await call;
    if (!res.ok) {
      return res;
    }
    const { status, headers } = res;
    const named = hintOf(headers);
    if (named !== account && ((account ?? "") !== "" || asked !== changes)) {
      const error = "Somebody else is signed in now.";
      return { ok: false, status, code: "account_mismatch", error, headers } as Settled<never>;
    }
    account = named;
    return res;
  }
  // An option and no header: createFetch sets the header itself and refuses one from outside.
  function forAccount<T>(o: AuthRequestOptions<T>): AuthRequestOptions<T> {
    return account === undefined || o.expect !== undefined ? o : { ...o, expect: account };
  }

  // Every call refuses a redirect: a followed 307 or 308 resends the body, a password included,
  // to the redirect's target (Fetch standard, HTTP-redirect fetch). base's userinfo is removed
  // above, so only a path's own reaches the check below.
  async function send<T>(
    method: AuthMethod,
    path: unknown,
    o: Omit<AuthRequestOptions<T>, "redirect"> | null | undefined,
  ): Promise<Settled<T>> {
    if (typeof path !== "string" || !path.startsWith("/")) {
      return invalid("the path is not a string that starts with /");
    }
    let url: URL;
    try {
      url = new URL(path, root);
    } catch {
      return invalid("the path does not resolve to a URL");
    }
    const refused = localRefusal(url, root);
    if (refused !== undefined) {
      return unsent(refused);
    }
    if (url.username !== "" || url.password !== "") {
      return invalid("the path carries credentials in the URL");
    }
    let options: AuthRequestOptions<T>;
    try {
      options = method === "GET" ? byName(o ?? {}) : forAccount(byName(o ?? {}));
    } catch {
      return invalid("the request options cannot be read");
    }
    return settled(await transport.requestRaw<T>(method, url.href, options));
  }
  function request<T>(
    method: AuthMethod,
    path: `/${string}`,
    o: Omit<AuthRequestOptions<T>, "redirect"> & { readonly decoder: (body: unknown) => T },
  ): Promise<Settled<T | undefined>>;
  function request(
    method: AuthMethod,
    path: `/${string}`,
    o?: Omit<AuthRequestOptions<unknown>, "redirect">,
  ): Promise<Settled<unknown>>;
  function request(
    method: AuthMethod,
    path: `/${string}`,
    o?: Omit<AuthRequestOptions<unknown>, "redirect">,
  ): Promise<Settled<unknown>> {
    return send(method, path, o);
  }
  function json<T>(
    method: AuthMethod,
    path: string,
    validate: Validator<T>,
    o: Omit<AuthRequestOptions<T>, "redirect"> = {},
  ): Promise<Settled<T>> {
    return send<T>(method, path, { ...o, decoder: decoder(validate) });
  }
  function signIn<T>(
    path: string,
    validate: Validator<T>,
    o: Omit<AuthRequestOptions<T>, "redirect" | "headers"> & {
      readonly headers?: Readonly<Record<string, string>>;
    } = {},
  ): Promise<Settled<T>> {
    const trust = opts.trustedDevice?.() === true ? { "X-Auth-Trusted-Device": "true" } : {};
    return shows(
      json("POST", path, validate, { ...o, headers: { ...o.headers, ...trust } }),
      signedIn,
    );
  }
  function empty(
    method: AuthMethod,
    path: string,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<Settled<void>> {
    return send<undefined>(method, path, {
      ignoreBody: true,
      ...(body === undefined ? {} : { body }),
      ...(signal === undefined ? {} : { signal }),
    });
  }
  function removal(
    proof?: SecondFactorProof,
    o?: RemovalOptions,
  ): FactorRemovalRequest | undefined {
    return o?.endOtherSessions === true ? { ...proof, end_other_sessions: true } : proof;
  }
  function finish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): { readonly body: unknown; readonly headers: Readonly<Record<string, string>> } {
    return { body: credential, headers: { "X-Auth-Ceremony": ceremony } };
  }
  const p = (path: string): string => prefix + path;
  const o = (path: string): string => oidcPrefix + path;
  const renewSession = (signal?: AbortSignal): Promise<Settled<SessionRenewedResponse>> =>
    json("POST", p("/session/renew"), parseSessionRenewedResponse, {
      ...(signal === undefined ? {} : { signal }),
    });
  const renewal = createRenewal(renewSession);
  const loginTask = (): Promise<Settled<LoginTaskResponse>> =>
    json("POST", p("/login/task"), parseLoginTaskResponse);
  const reportPresence = (signal?: AbortSignal): Promise<Settled<void>> =>
    empty("POST", p("/session/present"), undefined, signal);
  const presence = createPresence(reportPresence);
  const signedInAs = async (
    method: AuthMethod,
    path: string,
    body?: unknown,
  ): Promise<Settled<MeResponse>> => {
    const call = json(method, path, parseMeResponse, body === undefined ? {} : { body });
    // A write is made for the account the page shows already, and its answer may come late.
    const res = await (method === "GET" ? reads(call) : call);
    if (res.ok) {
      renewal.start();
      presence.start();
    }
    return res;
  };
  const passkeyList = list(parsePasskeyView);
  const sessionList = list(parseSessionView);
  const browserList = list(parseBrowserView);
  const keyList = list(parseKeyView);
  const rightList = list(parseRight);
  const userList = list(parseUserView);
  const tokenList = list(parseTokenView);

  return {
    prefix,
    oidcPrefix,
    request,
    state: () => json("GET", p("/state"), parseStateResponse),
    setupPassword: (r) => signIn(p("/setup/password"), parseSignInOutcome, { body: r }),
    loginTask,
    loginPassword: async (r, by) => {
      const attempt = (body: LoginRequest): Promise<Settled<SignInOutcome>> =>
        signIn(p("/login/password"), parseSignInOutcome, { body });
      const login = { ...r }; // the page may go on writing in r while the task is solved
      const first = await attempt(login);
      if (first.ok || by?.solve === undefined || authCode(first) !== "auth_task_required") {
        return first;
      }
      const made = await loginTask();
      if (!made.ok) {
        return made;
      }
      const proof = await by.solve(made.data.task);
      return proof === undefined ? first : attempt({ ...login, solved_task: proof });
    },
    loginCode: (ticket, code) =>
      signIn(p("/login/code"), parseSignInOutcome, {
        body: { ticket, code },
      }),
    loginSecondPasskeyBegin: (r) =>
      json("POST", p("/login/second-passkey/begin"), parseRequestCeremonyResponse, { body: r }),
    loginSecondPasskeyFinish: (c, cred) =>
      signIn(p("/login/second-passkey/finish"), parsePasskeyStepOutcome, finish(c, cred)),
    loginRecoveryCode: (ticket, code) =>
      json("POST", p("/login/recovery-code"), parseSignInOutcome, {
        body: { ticket, code },
      }),
    passwordForgot: (r) => empty("POST", p("/password/forgot"), r),
    loginLink: (r) => json("POST", p("/login/link"), parseSignInOutcome, { body: r }),
    loginSetPassword: (ticket, password, choice) =>
      json("POST", p("/login/set-password"), parseSignInOutcome, {
        body: { ticket, password, ...(choice?.keepKeys === true ? { keep_keys: true } : {}) },
      }),
    loginSetPasskeyBegin: (r) =>
      json("POST", p("/login/set-passkey/begin"), parseCreationCeremonyResponse, { body: r }),
    loginSetPasskeyFinish: (c, cred) =>
      json("POST", p("/login/set-passkey/finish"), parseSignInOutcome, finish(c, cred)),
    pendingTOTPBegin: (r) =>
      json("POST", p("/pending/totp/begin"), parsePendingTOTPBeginResponse, { body: r }),
    pendingTOTPFinish: (ticket, code) =>
      signIn(p("/pending/totp/finish"), parseEnrolmentOutcome, {
        body: { ticket, code },
      }),
    pendingPasskeyBegin: (r) =>
      json("POST", p("/pending/passkey/begin"), parseCreationCeremonyResponse, { body: r }),
    pendingPasskeyFinish: (c, cred) =>
      signIn(p("/pending/passkey/finish"), parseEnrolmentOutcome, finish(c, cred)),
    loginPasskeyBegin: () => json("POST", p("/login/passkey/begin"), parseRequestCeremonyResponse),
    loginPasskeyFinish: (c, cred) =>
      signIn(p("/login/passkey/finish"), parsePasskeySignedInResponse, finish(c, cred)),
    logout: async () => {
      const res = await shows(empty("POST", p("/logout")));
      if (res.ok) {
        renewal.stop();
        presence.stop();
      }
      return res;
    },
    oidcStartSignIn: (r) => signIn(o("/start/signin"), parseOIDCStartResponse, { body: r }),
    oidcStartLink: (r) => json("POST", o("/start/link"), parseOIDCStartResponse, { body: r }),
    oidcStartStepUp: (r) => json("POST", o("/start/stepup"), parseOIDCStartResponse, { body: r }),
    oidcStartConfirm: (r) =>
      signIn(o("/start/confirm"), parseOIDCStartResponse, {
        body: r,
      }),
    oidcStartRecover: () => signIn(o("/start/recover"), parseOIDCStartResponse),
    inviteAcceptOIDC: (r) => signIn(o("/start/invite"), parseOIDCStartResponse, { body: r }),
    oidcPending: () => json("GET", p("/oidc/pending"), parsePendingLinkResponse),
    oidcCreatePending: (r) =>
      signIn(p("/oidc/pending/create-account"), parseSignedInResponse, {
        body: r,
      }),
    oidcLinkByAdmin: (r) =>
      signIn(p("/oidc/pending/link-by-admin"), parseSignedInResponse, {
        body: r,
      }),
    oidcLinkPending: (r) => signedInAs("POST", p("/oidc/link"), r),
    oidcUnlink: () => empty("DELETE", p("/oidc/link")),
    inviteAcceptPassword: (r) =>
      signIn(p("/invite/password"), parseSignInOutcome, {
        body: r,
      }),
    inviteAcceptPasskeyBegin: (r) =>
      json("POST", p("/invite/passkey/begin"), parseCreationCeremonyResponse, { body: r }),
    inviteAcceptPasskeyFinish: (c, cred) =>
      signIn(p("/invite/passkey/finish"), parseSignedInResponse, finish(c, cred)),
    registerPassword: (r) =>
      signIn(p("/register/password"), parseRegistrationOutcome, {
        body: r,
      }),
    registerPasskeyBegin: (r) =>
      json("POST", p("/register/passkey/begin"), parseCreationCeremonyResponse, { body: r }),
    registerPasskeyFinish: (c, cred) =>
      signIn(p("/register/passkey/finish"), parseEnrolmentOutcome, finish(c, cred)),
    me: () => signedInAs("GET", p("/me")),
    updateProfile: (r) => signedInAs("POST", p("/profile/set-display-name"), r),
    addressBegin: (r) => signedInAs("POST", p("/address/begin"), r),
    addressFinish: (r) => signedInAs("POST", p("/address/finish"), r),
    stepUpPassword: (r) => empty("POST", p("/stepup/password"), r),
    stepUpCode: (code) => empty("POST", p("/stepup/code"), { code }),
    beginTOTP: () => json("POST", p("/totp/begin"), parseTOTPBeginResponse),
    finishTOTP: (r) =>
      json("POST", p("/totp/finish"), parseRecoveryCodeIssuedResponse, {
        body: r,
      }),
    removeTOTP: (proof, o) => empty("POST", p("/totp/remove"), removal(proof, o)),
    regenerateRecoveryCode: (proof) =>
      json("POST", p("/recovery-code"), parseRecoveryCodeResponse, {
        body: proof,
      }),
    stepUpPasskeyBegin: () =>
      json("POST", p("/stepup/passkey/begin"), parseRequestCeremonyResponse),
    stepUpPasskeyFinish: (c, cred) =>
      send<undefined>("POST", p("/stepup/passkey/finish"), {
        ...finish(c, cred),
        ignoreBody: true,
      }),
    setPassword: (r) =>
      json("POST", p("/password/set"), parseRecoveryCodeIssuedResponse, {
        body: r,
      }),
    removePassword: (r) => empty("POST", p("/password/remove"), r),
    passkeys: () => json("GET", p("/passkeys"), passkeyList),
    passkeyRegisterBegin: (proof) =>
      json(
        "POST",
        p("/passkeys/begin"),
        parseCreationCeremonyResponse,
        proof === undefined ? {} : { body: proof },
      ),
    passkeyRegisterFinish: (c, cred) =>
      json("POST", p("/passkeys/finish"), parsePasskeyRegisteredResponse, finish(c, cred)),
    renamePasskey: (id, r) => empty("POST", p(`/passkeys/${String(id)}/rename`), r),
    removePasskey: (id, proof, o) =>
      empty("POST", p(`/passkeys/${String(id)}/remove`), removal(proof, o)),
    webauthnSignals: () => json("GET", p("/webauthn/signals"), parseWebAuthnSignals),
    sessions: () => json("GET", p("/sessions"), sessionList),
    renameSession: (id, r) =>
      withSegment(id, (seg) => empty("POST", p(`/sessions/${seg}/rename`), r)),
    revokeSession: (id) => withSegment(id, (seg) => empty("DELETE", p(`/sessions/${seg}`))),
    renewSession: () => renewSession(),
    reportPresence: () => reportPresence(),
    revokeOtherSessions: () => empty("POST", p("/sessions/revoke-others")),
    browsers: () => json("GET", p("/browsers"), browserList),
    forgetBrowser: (id) => withSegment(id, (seg) => empty("DELETE", p(`/browsers/${seg}`))),
    forgetOtherBrowsers: () => empty("POST", p("/browsers/forget-others")),
    activity: (q) =>
      json(
        "GET",
        p(
          `/activity${query({
            seq_from: num(q?.seqFrom),
            seq_to: num(q?.seqTo),
            kind: q?.kind,
            limit: num(q?.limit),
            sort: q?.sort,
          })}`,
        ),
        parseActivityView,
      ),
    keys: () => json("GET", p("/apikeys"), keyList),
    createKey: (r) => json("POST", p("/apikeys"), parseKeyCreatedResponse, { body: r }),
    renameKey: (id, r) => empty("POST", p(`/apikeys/${String(id)}/rename`), r),
    setKeyRights: (id, r) => empty("POST", p(`/apikeys/${String(id)}/rights`), r),
    pauseKey: (id) => empty("POST", p(`/apikeys/${String(id)}/pause`)),
    resumeKey: (id) => empty("POST", p(`/apikeys/${String(id)}/resume`)),
    rotateKey: (id) => json("POST", p(`/apikeys/${String(id)}/rotate`), parseKeyCreatedResponse),
    revokeKey: (id) => empty("DELETE", p(`/apikeys/${String(id)}`)),
    rights: () => json("GET", p("/rights"), rightList),
    adminUsers: () => json("GET", p("/users"), userList),
    adminCreateUser: (r) => json("POST", p("/users"), parseUserView, { body: r }),
    adminUpdateUser: (id, r) =>
      json("POST", p(`/users/${String(id)}/update`), parseUserView, {
        body: r,
      }),
    adminTemporaryPassword: (id, r = {}) =>
      json("POST", p(`/users/${String(id)}/temporary-password`), parseTemporaryPasswordResponse, {
        body: r,
      }),
    adminUserBrowsers: (id) => json("GET", p(`/users/${String(id)}/browsers`), browserList),
    adminForgetBrowsers: (id, r) => empty("POST", p(`/users/${String(id)}/browsers/forget`), r),
    adminUserFactors: (id) => json("GET", p(`/users/${String(id)}/factors`), parseFactorsView),
    adminRemoveFactors: (id, r) =>
      json("POST", p(`/users/${String(id)}/factors/remove`), parseWayBackResponse, { body: r }),
    adminSetOwner: (id, r) =>
      json("POST", p(`/users/${String(id)}/set-owner`), parseUserView, {
        body: r,
      }),
    adminSSOReadiness: (mode) => json("GET", p(`/sso/readiness${query({ mode })}`), parseReadiness),
    adminApplySSO: (mode) => empty("POST", p("/sso/apply"), { mode }),
    adminDeleteUsers: (r) => json("POST", p("/users/delete"), parseDeletedResponse, { body: r }),
    adminUnlinkOIDC: (id) => empty("DELETE", p(`/users/${String(id)}/oidc`)),
    adminInvite: (r) => json("POST", p("/invites"), parseTokenResponse, { body: r }),
    adminTokens: () => json("GET", p("/tokens"), tokenList),
    adminRevokeInvite: (id) => withSegment(id, (seg) => empty("DELETE", p(`/invites/${seg}`))),
    adminSendInvite: (id) =>
      withSegment(id, (seg) => json("POST", p(`/invites/${seg}/send`), parseTokenResponse)),
    adminKeys: () => json("GET", p("/admin/apikeys"), keyList),
    adminRevokeKey: (id) => empty("DELETE", p(`/admin/apikeys/${String(id)}`)),
    adminSecurityLog: (q) =>
      json(
        "GET",
        p(
          `/security-log${query({
            user: num(q?.user),
            actor: num(q?.actor),
            actor_key: num(q?.actorKey),
            seq_from: num(q?.seqFrom),
            seq_to: num(q?.seqTo),
            kind: q?.kind,
            limit: num(q?.limit),
            sort: q?.sort,
          })}`,
        ),
        parseSecurityLogView,
      ),
  };
}
