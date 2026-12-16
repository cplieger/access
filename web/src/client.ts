import type {
  AuthErr,
  AuthMethod,
  AuthRequestOptions,
  AuthResult,
  AuthTransport,
} from "./transport.js";
import { PLAIN_HTTP } from "./routes.js";
import type { RouteName } from "./routes.js";
import {
  list,
  parseCreationCeremonyResponse,
  parseRequestCeremonyResponse,
  parseKeyCreatedResponse,
  parseKeyView,
  parseMeResponse,
  parseOIDCStartResponse,
  parsePasskeyView,
  parsePendingLinkResponse,
  parseReadiness,
  parseSecurityLogView,
  parseSessionView,
  parseSignInOutcome,
  parseSignedInResponse,
  parseStateResponse,
  parseTOTPBeginResponse,
  parsePendingTOTPBeginResponse,
  parseEnrolmentOutcome,
  parseRegistrationOutcome,
  parseRecoveryCodeIssuedResponse,
  parseRecoveryCodeResponse,
  parsePasskeyRegisteredResponse,
  parseTokenResponse,
  parseTokenView,
  parseUserView,
  parseWebAuthnSignals,
} from "./wire.js";
import type {
  AssertionJSON,
  AttestationJSON,
  CeremonyResponse,
  InviteAcceptRequest,
  InviteRequest,
  KeyCreatedResponse,
  KeyView,
  LoginRequest,
  MeResponse,
  NameRequest,
  NewKeyRequest,
  NewUserRequest,
  OIDCStartResponse,
  OwnerRequest,
  PasskeyView,
  PasswordChangeRequest,
  PasswordRemoveRequest,
  PasswordRequest,
  PendingAttemptRequest,
  PendingCreateRequest,
  PendingLinkByAdminRequest,
  PendingLinkResponse,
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
  SignedInResponse,
  StateResponse,
  TOTPBeginResponse,
  PendingTOTPBeginResponse,
  EnrolmentOutcome,
  TOTPFinishRequest,
  RecoveryCodeIssuedResponse,
  RecoveryCodeResponse,
  PasskeyRegisteredResponse,
  TicketRequest,
  TokenRequest,
  TokenResponse,
  TokenView,
  UserUpdateRequest,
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
   * neither, `createAuthClient` throws a `TypeError`.
   */
  readonly base?: string;
  /** accesshttp.Config.Prefix. */
  readonly prefix: string;
  /** accesshttp.Config.OIDCPrefix. */
  readonly oidcPrefix: string;
  /**
   * Reads `code` and `reason` from the app's error body, for an app whose ErrorWriter nests them.
   * Unset, they are read at the body's top level. What it answers is the failure's code and reason.
   */
  readonly refusal?: (body: unknown) => Refusal;
}

/** A factor removal's option. */
export interface RemovalOptions {
  /** Remove and end all other sessions of the user, in the removal's one write. */
  readonly endOtherSessions?: boolean;
}

/** A finish route's body as the ceremonies build it. */
export type PublicKeyCredentialJSON = AttestationJSON | AssertionJSON;

/**
 * One method per JSON route of accesshttp, each decoded through wire.ts: a 2xx body that is not
 * the route's type is the fetch instance's "decode" failure. The one redirect route, the OIDC
 * callback, is the identity provider's navigation back to the app.
 */
export interface AuthClient {
  readonly prefix: string;
  readonly oidcPrefix: string;
  /**
   * The result of an app's own call through the same transport, read as the client reads its own
   * calls: an error answer's code and reason come from `refusal`, so `authCode`, `authReason` and
   * `withStepUp` read it as they read the client's.
   */
  settle<T>(r: AuthResult<T>): AuthResult<T>;
  state(): Promise<AuthResult<StateResponse>>;
  /** pending enrol under "Require a second factor", with nothing created yet. */
  setupPassword(r: SetupPasswordRequest): Promise<AuthResult<SignInOutcome>>;
  loginPassword(r: LoginRequest): Promise<AuthResult<SignInOutcome>>;
  /** A pending sign-in's code step; continue with the answer's newest ticket. */
  loginCode(ticket: string, code: string): Promise<AuthResult<SignInOutcome>>;
  /** loginSecondPasskey's begin: a ceremony limited to the ticket's user's passkeys. */
  loginSecondPasskeyBegin(
    r: TicketRequest,
  ): Promise<AuthResult<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>>;
  loginSecondPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<SignInOutcome>>;
  /** A pending sign-in's recovery-code step: a pending enrolment marked recovered, never a session. */
  loginRecoveryCode(ticket: string, code: string): Promise<AuthResult<SignInOutcome>>;
  /** A set_credential step's password: credential_set, or pending enrol under "Require a second factor". */
  loginSetPassword(ticket: string, password: string): Promise<AuthResult<SignInOutcome>>;
  /** loginSetPasskey's begin: a registration for the ticket's user. */
  loginSetPasskeyBegin(
    r: TicketRequest,
  ): Promise<AuthResult<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  loginSetPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<SignInOutcome>>;
  /** A pending enrolment's TOTP begin; the ticket keeps the secret for pendingTOTPFinish. */
  pendingTOTPBegin(r: TicketRequest): Promise<AuthResult<PendingTOTPBeginResponse>>;
  /** Binds the authenticator pendingTOTPBegin showed: signed in, or credential_set after a temporary password. */
  pendingTOTPFinish(ticket: string, code: string): Promise<AuthResult<EnrolmentOutcome>>;
  /** pendingPasskey's begin: a registration for the ticket's user. */
  pendingPasskeyBegin(
    r: TicketRequest,
  ): Promise<AuthResult<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  pendingPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<EnrolmentOutcome>>;
  /** A modal and a conditional sign-in begin alike; signInWithPasskey sets the mediation. */
  loginPasskeyBegin(): Promise<AuthResult<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>>;
  loginPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<SignedInResponse>>;
  logout(): Promise<AuthResult<void>>;
  /** Sign in by single sign-on: go to the answer's URL. */
  oidcStartSignIn(r: RedirectRequest): Promise<AuthResult<OIDCStartResponse>>;
  oidcStartLink(r: RedirectRequest): Promise<AuthResult<OIDCStartResponse>>;
  oidcStartStepUp(r: RedirectRequest): Promise<AuthResult<OIDCStartResponse>>;
  /** Renew the pending identity's proof: go to the answer's URL, which returns with oidc=confirmed. */
  oidcStartConfirm(r: PendingAttemptRequest): Promise<AuthResult<OIDCStartResponse>>;
  /**
   * Recover an account by single sign-on: go to the answer's URL, which returns with
   * oidc=not_linked and the identity waiting for oidcLinkByAdmin. It creates and signs in no account.
   */
  oidcStartRecover(): Promise<AuthResult<OIDCStartResponse>>;
  /** Accept an invite by single sign-on: go to the answer's URL. The token travels in the body only. */
  inviteAcceptOIDC(r: TokenRequest): Promise<AuthResult<OIDCStartResponse>>;
  oidcPending(): Promise<AuthResult<PendingLinkResponse>>;
  /** The pending screen's "Create a new account"; a taken name keeps the pending state. */
  oidcCreatePending(r: PendingCreateRequest): Promise<AuthResult<SignedInResponse>>;
  /** Under sso "only": link the pending identity to an account with its admin's temporary password. */
  oidcLinkByAdmin(r: PendingLinkByAdminRequest): Promise<AuthResult<SignedInResponse>>;
  oidcLinkPending(r: PendingAttemptRequest): Promise<AuthResult<MeResponse>>;
  oidcUnlink(): Promise<AuthResult<void>>;
  /**
   * Creates the account the invite names: signed in, or a pending enrol under "Require a second
   * factor", with the invite not yet spent. An invite whose name was taken since answers as a spent
   * one, `auth_token_invalid`.
   */
  inviteAcceptPassword(r: InviteAcceptRequest): Promise<AuthResult<SignInOutcome>>;
  /** Only while state().registration is not "off": signed in, pending enrol under the rule, or waiting. */
  registerPassword(r: RegisterPasswordRequest): Promise<AuthResult<RegistrationOutcome>>;
  /** signUpWithPasskey's begin. */
  registerPasskeyBegin(
    r: RegisterPasskeyBeginRequest,
  ): Promise<AuthResult<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  registerPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<EnrolmentOutcome>>;
  me(): Promise<AuthResult<MeResponse>>;
  updateProfile(r: ProfileRequest): Promise<AuthResult<MeResponse>>;
  stepUpPassword(r: PasswordRequest): Promise<AuthResult<void>>;
  /** Offered only while methods.totp.usable. */
  stepUpCode(code: string): Promise<AuthResult<void>>;
  /** From Account under recent sign-in and HTTPS, for a user with a password. */
  beginTOTP(): Promise<AuthResult<TOTPBeginResponse>>;
  /** current_code is the replaced authenticator's code, required when one is enrolled. */
  finishTOTP(r: TOTPFinishRequest): Promise<AuthResult<RecoveryCodeIssuedResponse>>;
  /**
   * A proof while methods.totp.usable; none for an authenticator the app turned off, which
   * needs a recent sign-in instead (withStepUp). o.endOtherSessions also ends every other session.
   */
  removeTOTP(proof?: SecondFactorProof, o?: RemovalOptions): Promise<AuthResult<void>>;
  /** Under recent sign-in and HTTPS, with a current code or passkey: the new code, shown once. */
  regenerateRecoveryCode(proof: SecondFactorProof): Promise<AuthResult<RecoveryCodeResponse>>;
  stepUpPasskeyBegin(): Promise<
    AuthResult<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>
  >;
  stepUpPasskeyFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<void>>;
  /** recovery_code is set when a first password issued one: show it once. */
  setPassword(r: PasswordChangeRequest): Promise<AuthResult<RecoveryCodeIssuedResponse>>;
  removePassword(r: PasswordRemoveRequest): Promise<AuthResult<void>>;
  passkeys(): Promise<AuthResult<readonly PasskeyView[]>>;
  /** proof while methods.second_factor_held. */
  passkeyRegisterBegin(
    proof?: SecondFactorProof,
  ): Promise<AuthResult<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>;
  passkeyRegisterFinish(
    ceremony: string,
    credential: PublicKeyCredentialJSON,
  ): Promise<AuthResult<PasskeyRegisteredResponse>>;
  renamePasskey(id: number, r: NameRequest): Promise<AuthResult<void>>;
  /** proof while methods.second_factor_held; o.endOtherSessions also ends every other session. */
  removePasskey(
    id: number,
    proof?: SecondFactorProof,
    o?: RemovalOptions,
  ): Promise<AuthResult<void>>;
  webauthnSignals(): Promise<AuthResult<WebAuthnSignals>>;
  sessions(): Promise<AuthResult<readonly SessionView[]>>;
  renameSession(id: string, r: NameRequest): Promise<AuthResult<void>>;
  revokeSession(id: string): Promise<AuthResult<void>>;
  revokeOtherSessions(): Promise<AuthResult<void>>;
  /** A session, or a key with the create-keys scope; renameKey and revokeKey admit the same, and a key may revoke itself. */
  keys(): Promise<AuthResult<readonly KeyView[]>>;
  /**
   * A label another unexpired key of the user carries, compared after NFC and
   * case folding, is auth_key_label_taken; an empty one is invalid_body with
   * reason label_empty.
   */
  createKey(r: NewKeyRequest): Promise<AuthResult<KeyCreatedResponse>>;
  /** The label follows createKey's rule; the key's own label is free, so a key can be recased. */
  renameKey(id: number, r: NameRequest): Promise<AuthResult<void>>;
  /**
   * A new secret for the same key, which needs recent auth. The secret the
   * key's clients use keeps working until the new one is first used or
   * details.previous_until passes. Rotating again while it still works keeps
   * it and its previous_until, and the secret the earlier rotation answered
   * stops working at once. A leaked key is revoked, not rotated.
   */
  rotateKey(id: number): Promise<AuthResult<KeyCreatedResponse>>;
  revokeKey(id: number): Promise<AuthResult<void>>;
  /** key lists the users any key in that key's lineage acted on (GET /users?key=). */
  adminUsers(o?: { readonly key?: number }): Promise<AuthResult<readonly UserView[]>>;
  adminCreateUser(r: NewUserRequest): Promise<AuthResult<UserView>>;
  adminUpdateUser(id: number, r: UserUpdateRequest): Promise<AuthResult<UserView>>;
  /** Owners only, under recent auth; an owner needs a password or a passkey. */
  adminSetOwner(id: number, r: OwnerRequest): Promise<AuthResult<UserView>>;
  /** Admins, or a key with the admin scope, with no step-up. A refusal is the body's: an owner sees its own change's. */
  adminSSOReadiness(mode: SSOMode): Promise<AuthResult<Readiness>>;
  /** Owners only, under recent auth: answers exactly the refusal adminSSOReadiness showed. */
  adminApplySSO(mode: SSOMode): Promise<AuthResult<void>>;
  adminDeleteUser(id: number): Promise<AuthResult<void>>;
  /** Removes the user's identity-provider link and ends all their sessions; refused as auth_last_method when the link is the only way in. */
  adminUnlinkOIDC(id: number): Promise<AuthResult<void>>;
  /** Names the account the invite creates; a name an account holds is `auth_username_taken`. */
  adminInvite(r: InviteRequest): Promise<AuthResult<TokenResponse>>;
  adminTokens(): Promise<AuthResult<readonly TokenView[]>>;
  /** Withdraws one live invite by its TokenView id; a withdrawn, spent or expired one is `not_found`. */
  adminRevokeInvite(id: string): Promise<AuthResult<void>>;
  adminKeys(): Promise<AuthResult<readonly KeyView[]>>;
  adminRevokeKey(id: number): Promise<AuthResult<void>>;
  /**
   * Newest first, or oldest first when oldestFirst is true; after and before are bounds only.
   * kinds empty or absent is every kind.
   */
  adminSecurityLog(q?: {
    readonly user?: number;
    readonly actor?: number;
    readonly actorKey?: number;
    readonly after?: number;
    readonly before?: number;
    readonly kinds?: readonly string[];
    readonly limit?: number;
    readonly oldestFirst?: boolean;
  }): Promise<AuthResult<SecurityLogView>>;
}

// The fetch instance's decoder contract is to throw on a mismatch, which it turns into a
// "decode" failure; a wire.ts validator answers undefined instead.
function decoder<T>(validate: Validator<T>): (v: unknown) => T {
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

// RFC 3986 §5.2.4 removes "." and ".." segments, and "" names the collection, so none of the
// three can address one resource; the request is refused before it is sent.
function withSegment<T>(
  id: string,
  send: (seg: string) => Promise<AuthResult<T>>,
): Promise<AuthResult<T>> {
  if (id === "" || id === "." || id === "..") {
    return Promise.resolve({
      ok: false,
      status: 0,
      sent: false,
      code: "invalid",
      error: "the path segment is empty or a dot segment",
    });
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

// One destination rule for every call: to the page's own origin where a page exists, and to a
// secure origin. The one exception is a plain_http route, which takes, presents and issues no
// credential, sent from a page to that page's own plain origin, where a browser sends no access
// cookie (each is __Host- and Secure). Otherwise nothing is sent.
function localRefusal(route: RouteName, u: URL): AuthErr | undefined {
  const page = (globalThis as { readonly location?: Location }).location;
  const ownOrigin = page === undefined || u.origin === page.origin;
  if (!secureOrigin(u) && !(PLAIN_HTTP[route] && page !== undefined && ownOrigin)) {
    return {
      ok: false,
      status: 0,
      sent: false,
      code: "auth_https_required",
      error: "This needs HTTPS.",
    };
  }
  if (!ownOrigin) {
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
// the transport lifted from the body's top level never stands beside a nested one.
function settle(e: AuthErr, read: (body: unknown) => Refusal): AuthErr {
  if (e.status < 400 || e.status > 599 || e.body === undefined) {
    return e;
  }
  const { code: _code, reason: _reason, ...rest } = e;
  const r = read(e.body);
  const code = typeof r.code === "string" && r.code !== "" ? r.code : undefined;
  const reason = typeof r.reason === "string" && r.reason !== "" ? r.reason : undefined;
  return {
    ...rest,
    ...(code === undefined ? {} : { code }),
    ...(reason === undefined ? {} : { reason }),
  };
}

// plainSend sends the one plain_http route from a plain page to its own origin through the
// page's own fetch, never the app's transport: credentials "omit" and no header but Accept, so
// no cookie, Authorization header or other credential a transport adds can leave in clear. Its
// answers take the transport's shapes: a redirect is refused unfollowed as code "redirect", a
// 2xx body that is not the route's type is code "decode".
async function plainSend<T>(
  method: AuthMethod,
  url: URL,
  o: AuthRequestOptions<T>,
): Promise<AuthResult<T>> {
  let res: Response;
  try {
    res = await globalThis.fetch(url.href, {
      method,
      credentials: "omit",
      redirect: "manual",
      headers: { Accept: "application/json" },
      ...(o.signal === undefined ? {} : { signal: o.signal }),
    });
  } catch {
    return { ok: false, status: 0, sent: true, error: "The request failed." };
  }
  if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
    return { ok: false, status: 0, sent: true, code: "redirect", error: "A redirect was refused." };
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    body = undefined;
  }
  if (!res.ok) {
    return {
      ok: false,
      status: res.status,
      error: "The request was refused.",
      headers: res.headers,
      ...(body === undefined ? {} : { body }),
    };
  }
  try {
    const data = o.decoder === undefined ? (body as T) : o.decoder(body);
    return { ok: true, status: res.status, data, headers: res.headers };
  } catch {
    return {
      ok: false,
      status: res.status,
      code: "decode",
      error: "The answer was not understood.",
      headers: res.headers,
    };
  }
}

const num = (n: number | undefined): string | undefined =>
  n === undefined ? undefined : String(n);

export function createAuthClient(opts: AuthClientOptions): AuthClient {
  const { fetch: transport, prefix, oidcPrefix } = opts;
  const read = opts.refusal ?? topLevel;
  const page = (globalThis as { readonly location?: Location }).location;
  const base = opts.base ?? page?.href;
  if (base === undefined) {
    throw new TypeError("createAuthClient needs a base URL where no page exists");
  }
  const root = new URL(base);

  // Every call refuses a redirect: a followed 307 or 308 resends the body, a password included,
  // to the redirect's target (Fetch standard, HTTP-redirect fetch).
  async function send<T>(
    route: RouteName,
    method: AuthMethod,
    path: string,
    o: AuthRequestOptions<T>,
  ): Promise<AuthResult<T>> {
    const url = new URL(path, root);
    const refused = localRefusal(route, url);
    if (refused !== undefined) {
      return refused;
    }
    const r = secureOrigin(url)
      ? await transport.requestRaw<T>(method, url.href, { ...o, redirect: "error" })
      : await plainSend<T>(method, url, o);
    return r.ok ? r : settle(r, read);
  }
  function json<T>(
    route: RouteName,
    method: AuthMethod,
    path: string,
    validate: Validator<T>,
    o: AuthRequestOptions<T> = {},
  ): Promise<AuthResult<T>> {
    return send<T>(route, method, path, { ...o, decoder: decoder(validate) });
  }
  function empty(
    route: RouteName,
    method: AuthMethod,
    path: string,
    body?: unknown,
  ): Promise<AuthResult<void>> {
    return send<undefined>(route, method, path, {
      ignoreBody: true,
      ...(body === undefined ? {} : { body }),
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
  const passkeyList = list(parsePasskeyView);
  const sessionList = list(parseSessionView);
  const keyList = list(parseKeyView);
  const userList = list(parseUserView);
  const tokenList = list(parseTokenView);

  return {
    prefix,
    oidcPrefix,
    settle: (r) => (r.ok ? r : settle(r, read)),
    state: () => json("authState", "GET", p("/state"), parseStateResponse),
    setupPassword: (r) =>
      json("authSetupPassword", "POST", p("/setup/password"), parseSignInOutcome, { body: r }),
    loginPassword: (r) =>
      json("authLoginPassword", "POST", p("/login/password"), parseSignInOutcome, { body: r }),
    loginCode: (ticket, code) =>
      json("authLoginCode", "POST", p("/login/code"), parseSignInOutcome, {
        body: { ticket, code },
      }),
    loginSecondPasskeyBegin: (r) =>
      json(
        "authLoginSecondPasskeyBegin",
        "POST",
        p("/login/second-passkey/begin"),
        parseRequestCeremonyResponse,
        { body: r },
      ),
    loginSecondPasskeyFinish: (c, cred) =>
      json(
        "authLoginSecondPasskeyFinish",
        "POST",
        p("/login/second-passkey/finish"),
        parseSignInOutcome,
        finish(c, cred),
      ),
    loginRecoveryCode: (ticket, code) =>
      json("authLoginRecoveryCode", "POST", p("/login/recovery-code"), parseSignInOutcome, {
        body: { ticket, code },
      }),
    loginSetPassword: (ticket, password) =>
      json("authLoginSetPassword", "POST", p("/login/set-password"), parseSignInOutcome, {
        body: { ticket, password },
      }),
    loginSetPasskeyBegin: (r) =>
      json(
        "authLoginSetPasskeyBegin",
        "POST",
        p("/login/set-passkey/begin"),
        parseCreationCeremonyResponse,
        { body: r },
      ),
    loginSetPasskeyFinish: (c, cred) =>
      json(
        "authLoginSetPasskeyFinish",
        "POST",
        p("/login/set-passkey/finish"),
        parseSignInOutcome,
        finish(c, cred),
      ),
    pendingTOTPBegin: (r) =>
      json(
        "authPendingTOTPBegin",
        "POST",
        p("/pending/totp/begin"),
        parsePendingTOTPBeginResponse,
        { body: r },
      ),
    pendingTOTPFinish: (ticket, code) =>
      json("authPendingTOTPFinish", "POST", p("/pending/totp/finish"), parseEnrolmentOutcome, {
        body: { ticket, code },
      }),
    pendingPasskeyBegin: (r) =>
      json(
        "authPendingPasskeyBegin",
        "POST",
        p("/pending/passkey/begin"),
        parseCreationCeremonyResponse,
        { body: r },
      ),
    pendingPasskeyFinish: (c, cred) =>
      json(
        "authPendingPasskeyFinish",
        "POST",
        p("/pending/passkey/finish"),
        parseEnrolmentOutcome,
        finish(c, cred),
      ),
    loginPasskeyBegin: () =>
      json(
        "authLoginPasskeyBegin",
        "POST",
        p("/login/passkey/begin"),
        parseRequestCeremonyResponse,
      ),
    loginPasskeyFinish: (c, cred) =>
      json(
        "authLoginPasskeyFinish",
        "POST",
        p("/login/passkey/finish"),
        parseSignedInResponse,
        finish(c, cred),
      ),
    logout: () => empty("authLogout", "POST", p("/logout")),
    oidcStartSignIn: (r) =>
      json("authOIDCStartSignIn", "POST", o("/start/signin"), parseOIDCStartResponse, { body: r }),
    oidcStartLink: (r) =>
      json("authOIDCStartLink", "POST", o("/start/link"), parseOIDCStartResponse, { body: r }),
    oidcStartStepUp: (r) =>
      json("authOIDCStartStepUp", "POST", o("/start/stepup"), parseOIDCStartResponse, { body: r }),
    oidcStartConfirm: (r) =>
      json("authOIDCStartConfirm", "POST", o("/start/confirm"), parseOIDCStartResponse, {
        body: r,
      }),
    oidcStartRecover: () =>
      json("authOIDCStartRecover", "POST", o("/start/recover"), parseOIDCStartResponse),
    inviteAcceptOIDC: (r) =>
      json("authInviteAcceptOIDC", "POST", o("/start/invite"), parseOIDCStartResponse, { body: r }),
    oidcPending: () => json("authOIDCPending", "GET", p("/oidc/pending"), parsePendingLinkResponse),
    oidcCreatePending: (r) =>
      json(
        "authOIDCCreatePending",
        "POST",
        p("/oidc/pending/create-account"),
        parseSignedInResponse,
        {
          body: r,
        },
      ),
    oidcLinkByAdmin: (r) =>
      json("authOIDCLinkByAdmin", "POST", p("/oidc/pending/link"), parseSignedInResponse, {
        body: r,
      }),
    oidcLinkPending: (r) =>
      json("authOIDCLinkPending", "POST", p("/oidc/link"), parseMeResponse, { body: r }),
    oidcUnlink: () => empty("authOIDCUnlink", "DELETE", p("/oidc/link")),
    inviteAcceptPassword: (r) =>
      json("authInviteAcceptPassword", "POST", p("/invite/password"), parseSignInOutcome, {
        body: r,
      }),
    registerPassword: (r) =>
      json("authRegisterPassword", "POST", p("/register/password"), parseRegistrationOutcome, {
        body: r,
      }),
    registerPasskeyBegin: (r) =>
      json(
        "authRegisterPasskeyBegin",
        "POST",
        p("/register/passkey/begin"),
        parseCreationCeremonyResponse,
        { body: r },
      ),
    registerPasskeyFinish: (c, cred) =>
      json(
        "authRegisterPasskeyFinish",
        "POST",
        p("/register/passkey/finish"),
        parseEnrolmentOutcome,
        finish(c, cred),
      ),
    me: () => json("authMe", "GET", p("/me"), parseMeResponse),
    updateProfile: (r) =>
      json("authProfile", "POST", p("/profile/set-display-name"), parseMeResponse, { body: r }),
    stepUpPassword: (r) => empty("authStepUpPassword", "POST", p("/stepup/password"), r),
    stepUpCode: (code) => empty("authStepUpCode", "POST", p("/stepup/code"), { code }),
    beginTOTP: () => json("authTOTPBegin", "POST", p("/totp/begin"), parseTOTPBeginResponse),
    finishTOTP: (r) =>
      json("authTOTPFinish", "POST", p("/totp/finish"), parseRecoveryCodeIssuedResponse, {
        body: r,
      }),
    removeTOTP: (proof, o) => empty("authTOTPRemove", "POST", p("/totp/remove"), removal(proof, o)),
    regenerateRecoveryCode: (proof) =>
      json("authRecoveryCodeRegenerate", "POST", p("/recovery-code"), parseRecoveryCodeResponse, {
        body: proof,
      }),
    stepUpPasskeyBegin: () =>
      json(
        "authStepUpPasskeyBegin",
        "POST",
        p("/stepup/passkey/begin"),
        parseRequestCeremonyResponse,
      ),
    stepUpPasskeyFinish: (c, cred) =>
      send<undefined>("authStepUpPasskeyFinish", "POST", p("/stepup/passkey/finish"), {
        ...finish(c, cred),
        ignoreBody: true,
      }),
    setPassword: (r) =>
      json("authPasswordSet", "POST", p("/password/set"), parseRecoveryCodeIssuedResponse, {
        body: r,
      }),
    removePassword: (r) => empty("authPasswordRemove", "POST", p("/password/remove"), r),
    passkeys: () => json("authPasskeys", "GET", p("/passkeys"), passkeyList),
    passkeyRegisterBegin: (proof) =>
      json(
        "authPasskeyRegisterBegin",
        "POST",
        p("/passkeys/begin"),
        parseCreationCeremonyResponse,
        proof === undefined ? {} : { body: proof },
      ),
    passkeyRegisterFinish: (c, cred) =>
      json(
        "authPasskeyRegisterFinish",
        "POST",
        p("/passkeys/finish"),
        parsePasskeyRegisteredResponse,
        finish(c, cred),
      ),
    renamePasskey: (id, r) =>
      empty("authPasskeyRename", "POST", p(`/passkeys/${String(id)}/rename`), r),
    removePasskey: (id, proof, o) =>
      empty("authPasskeyRemove", "POST", p(`/passkeys/${String(id)}/remove`), removal(proof, o)),
    webauthnSignals: () =>
      json("authWebAuthnSignals", "GET", p("/webauthn/signals"), parseWebAuthnSignals),
    sessions: () => json("authSessions", "GET", p("/sessions"), sessionList),
    renameSession: (id, r) =>
      withSegment(id, (seg) => empty("authSessionRename", "POST", p(`/sessions/${seg}/rename`), r)),
    revokeSession: (id) =>
      withSegment(id, (seg) => empty("authSessionRevoke", "DELETE", p(`/sessions/${seg}`))),
    revokeOtherSessions: () =>
      empty("authSessionsRevokeOthers", "POST", p("/sessions/revoke-others")),
    keys: () => json("authKeys", "GET", p("/apikeys"), keyList),
    createKey: (r) =>
      json("authKeyCreate", "POST", p("/apikeys"), parseKeyCreatedResponse, { body: r }),
    renameKey: (id, r) => empty("authKeyRename", "POST", p(`/apikeys/${String(id)}/rename`), r),
    rotateKey: (id) =>
      json("authKeyRotate", "POST", p(`/apikeys/${String(id)}/rotate`), parseKeyCreatedResponse),
    revokeKey: (id) => empty("authKeyRevoke", "DELETE", p(`/apikeys/${String(id)}`)),
    adminUsers: (q) =>
      json("authAdminUsers", "GET", p(`/users${query({ key: num(q?.key) })}`), userList),
    adminCreateUser: (r) =>
      json("authAdminUserCreate", "POST", p("/users"), parseUserView, { body: r }),
    adminUpdateUser: (id, r) =>
      json("authAdminUserUpdate", "POST", p(`/users/${String(id)}/update`), parseUserView, {
        body: r,
      }),
    adminSetOwner: (id, r) =>
      json("authAdminOwner", "POST", p(`/users/${String(id)}/set-owner`), parseUserView, {
        body: r,
      }),
    adminSSOReadiness: (mode) =>
      json("authAdminSSOReadiness", "GET", p(`/sso/readiness${query({ mode })}`), parseReadiness),
    adminApplySSO: (mode) => empty("authAdminSSOApply", "POST", p("/sso/apply"), { mode }),
    adminDeleteUser: (id) => empty("authAdminUserDelete", "DELETE", p(`/users/${String(id)}`)),
    adminUnlinkOIDC: (id) => empty("authAdminOIDCUnlink", "DELETE", p(`/users/${String(id)}/oidc`)),
    adminInvite: (r) =>
      json("authAdminInvite", "POST", p("/invites"), parseTokenResponse, { body: r }),
    adminTokens: () => json("authAdminTokens", "GET", p("/tokens"), tokenList),
    adminRevokeInvite: (id) =>
      withSegment(id, (seg) => empty("authAdminInviteRevoke", "DELETE", p(`/invites/${seg}`))),
    adminKeys: () => json("authAdminKeys", "GET", p("/admin/apikeys"), keyList),
    adminRevokeKey: (id) =>
      empty("authAdminKeyRevoke", "DELETE", p(`/admin/apikeys/${String(id)}`)),
    adminSecurityLog: (q) =>
      json(
        "authAdminSecurityLog",
        "GET",
        p(
          `/security-log${query({
            user: num(q?.user),
            actor: num(q?.actor),
            actor_key: num(q?.actorKey),
            after: num(q?.after),
            before: num(q?.before),
            kinds: q?.kinds,
            limit: num(q?.limit),
            oldest_first: q?.oldestFirst === true ? "true" : undefined,
          })}`,
        ),
        parseSecurityLogView,
      ),
  };
}
