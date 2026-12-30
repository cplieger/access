import type { AuthErr, AuthResult } from "./transport.js";
import type { AuthClient } from "./client.js";
import { authCode } from "./wire.js";
import type {
  AssertionJSON,
  AttestationJSON,
  CeremonyResponse,
  EnrolmentOutcome,
  PasskeyView,
  RegisterPasskeyBeginRequest,
  SecondFactorProof,
  SignedInResponse,
  SignInOutcome,
  PasskeySignedInResponse,
  PasskeyStepOutcome,
  TokenRequest,
} from "./wire.js";

/** A DOMException's name from the authenticator call, or "" for a throw that is not a DOMException. */
export type DOMExceptionName = string;

export type RegisterOutcome =
  | {
      readonly kind: "registered";
      readonly passkey: PasskeyView;
      /** The recovery code this registration issued: show it once. */
      readonly recovery_code?: string;
    }
  | { readonly kind: "cancelled" }
  | { readonly kind: "duplicate" }
  | { readonly kind: "timeout" }
  | { readonly kind: "not-discoverable" }
  | { readonly kind: "failed"; readonly error: AuthErr | DOMExceptionName };

export type PasskeySignInOutcome =
  | { readonly kind: "signed-in"; readonly result: PasskeySignedInResponse }
  | { readonly kind: "cancelled" }
  | { readonly kind: "timeout" }
  | { readonly kind: "ceremony-expired" }
  | { readonly kind: "unknown-credential" }
  | { readonly kind: "verification-failed" }
  | { readonly kind: "failed"; readonly error: AuthErr | DOMExceptionName };

/** A step-up signs nobody in: /stepup/passkey/finish answers 204, so success carries no session. */
export type StepUpOutcome =
  { readonly kind: "stepped-up" } | Exclude<PasskeySignInOutcome, { kind: "signed-in" }>;

/** A passkey second step's answer: the sign-in step's, or why no assertion was made or taken. */
export type SecondPasskeyOutcome =
  | { readonly kind: "answered"; readonly result: PasskeyStepOutcome }
  | Exclude<PasskeySignInOutcome, { kind: "signed-in" }>;

/** A set_credential passkey's answer: the sign-in step's, or why no passkey was registered. */
export type SetPasskeyOutcome =
  | { readonly kind: "answered"; readonly result: SignInOutcome }
  | Exclude<RegisterOutcome, { kind: "registered" }>;

/**
 * A passkey enrolment's answer, pendingPasskey's and signUpWithPasskey's: the sign-in it
 * completed, the temporary password's replacement it wrote or the account it made wait for
 * approval, or why no passkey was bound.
 */
export type PasskeyEnrolmentOutcome =
  | { readonly kind: "answered"; readonly result: EnrolmentOutcome }
  | Exclude<RegisterOutcome, { kind: "registered" }>;

/** An invite accepted with a passkey: the new account's session, or why no passkey was registered. */
export type AcceptInviteOutcome =
  | { readonly kind: "signed-in"; readonly result: SignedInResponse }
  | Exclude<RegisterOutcome, { kind: "registered" }>;

/** A passkey proof for a change that needs a current second factor, or why none was made. */
export type PasskeyProofOutcome =
  | { readonly kind: "proof"; readonly proof: SecondFactorProof }
  | Extract<PasskeySignInOutcome, { kind: "cancelled" | "timeout" | "failed" }>;

interface Platform {
  readonly isConditionalMediationAvailable?: () => Promise<boolean>;
  readonly parseCreationOptionsFromJSON?: (
    o: PublicKeyCredentialCreationOptionsJSON,
  ) => PublicKeyCredentialCreationOptions;
  readonly parseRequestOptionsFromJSON?: (
    o: PublicKeyCredentialRequestOptionsJSON,
  ) => PublicKeyCredentialRequestOptions;
  readonly signalAllAcceptedCredentials?: (o: {
    rpId: string;
    userId: string;
    allAcceptedCredentialIds: string[];
  }) => Promise<void>;
  readonly signalCurrentUserDetails?: (o: {
    rpId: string;
    userId: string;
    name: string;
    displayName: string;
  }) => Promise<void>;
  readonly signalUnknownCredential?: (o: { rpId: string; credentialId: string }) => Promise<void>;
}

function platform(): Platform | undefined {
  return (globalThis as { readonly PublicKeyCredential?: Platform }).PublicKeyCredential;
}

function credentials(): CredentialsContainer | undefined {
  return (globalThis as { readonly navigator?: { readonly credentials?: CredentialsContainer } })
    .navigator?.credentials;
}

/** Whether this browser can run a ceremony, and the conditional (autofill) one. Never rejects. */
export async function passkeySupport(): Promise<{
  readonly webauthn: boolean;
  readonly conditional: boolean;
}> {
  const pk = platform();
  if (pk === undefined || credentials() === undefined) {
    return { webauthn: false, conditional: false };
  }
  const probe = pk.isConditionalMediationAvailable;
  let conditional = false;
  if (typeof probe === "function") {
    try {
      conditional = await probe.call(pk);
    } catch {
      conditional = false;
    }
  }
  return { webauthn: true, conditional };
}

function bytes(b64url: string): ArrayBuffer {
  const b64 = b64url.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out.buffer;
}

function credentialDescriptors(
  list: readonly PublicKeyCredentialDescriptorJSON[],
): PublicKeyCredentialDescriptor[] {
  return list.map((d) => ({
    id: bytes(d.id),
    type: d.type as PublicKeyCredentialType,
    ...(d.transports === undefined ? {} : { transports: d.transports as AuthenticatorTransport[] }),
  }));
}

/**
 * The options navigator.credentials.create takes, through PublicKeyCredential's own
 * parseCreationOptionsFromJSON where the browser has it, else by decoding the base64url fields.
 * @internal
 */
export function toCreationOptions(
  json: PublicKeyCredentialCreationOptionsJSON,
): PublicKeyCredentialCreationOptions {
  const pk = platform();
  const parse = pk?.parseCreationOptionsFromJSON;
  if (typeof parse === "function") {
    return parse.call(pk, json);
  }
  const { challenge, user, excludeCredentials, hints: _hints, extensions: _ext, ...rest } = json;
  return {
    ...rest,
    challenge: bytes(challenge),
    user: { ...user, id: bytes(user.id) },
    ...(excludeCredentials === undefined
      ? {}
      : { excludeCredentials: credentialDescriptors(excludeCredentials) }),
    ...(json.extensions?.credProps === undefined
      ? {}
      : { extensions: { credProps: json.extensions.credProps } }),
  } as PublicKeyCredentialCreationOptions;
}

/**
 * The options navigator.credentials.get takes, as toCreationOptions builds them.
 * @internal
 */
export function toRequestOptions(
  json: PublicKeyCredentialRequestOptionsJSON,
): PublicKeyCredentialRequestOptions {
  const pk = platform();
  const parse = pk?.parseRequestOptionsFromJSON;
  if (typeof parse === "function") {
    return parse.call(pk, json);
  }
  const { challenge, allowCredentials, hints: _hints, extensions: _ext, ...rest } = json;
  return {
    ...rest,
    challenge: bytes(challenge),
    ...(allowCredentials === undefined
      ? {}
      : { allowCredentials: credentialDescriptors(allowCredentials) }),
  } as PublicKeyCredentialRequestOptions;
}

type Verdict =
  | { readonly kind: "timeout" | "cancelled" | "duplicate" }
  | { readonly kind: "failed"; readonly name: DOMExceptionName };

// Chromium rejects every ceremony on a page with a certificate error, even one clicked through,
// with this NotAllowedError (authentication_credentials_container.cc, CERTIFICATE_ERROR).
const CERTIFICATE_REFUSAL = "WebAuthn is not supported on sites with TLS certificate errors.";

// AbortSignal.timeout() aborts with TimeoutError, not AbortError; AbortError is the caller
// cancelling its own ceremony, NotAllowedError the user dismissing the prompt, except Chromium's
// certificate refusal, which is an origin refusal and so SecurityError, as WebAuthn names it.
function classifyDOMException(e: unknown): Verdict {
  if (!(e instanceof DOMException)) {
    return { kind: "failed", name: "" };
  }
  switch (e.name) {
    case "TimeoutError":
      return { kind: "timeout" };
    case "NotAllowedError":
      return e.message === CERTIFICATE_REFUSAL
        ? { kind: "failed", name: "SecurityError" }
        : { kind: "cancelled" };
    case "AbortError":
      return { kind: "cancelled" };
    case "InvalidStateError":
      return { kind: "duplicate" };
    default:
      return { kind: "failed", name: e.name };
  }
}

function base64url(buffer: ArrayBuffer): string {
  let binary = "";
  for (const b of new Uint8Array(buffer)) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

// The finish bodies are built from the raw buffers, not toJSON(), which the browsers taking the
// options fallback above lack.
function credentialHead(cred: PublicKeyCredential): {
  readonly id: string;
  readonly rawId: string;
  readonly type: string;
  readonly authenticatorAttachment?: string;
} {
  const attachment = (cred as { readonly authenticatorAttachment?: unknown })
    .authenticatorAttachment;
  return {
    id: cred.id,
    rawId: base64url(cred.rawId),
    type: cred.type,
    ...(typeof attachment === "string" ? { authenticatorAttachment: attachment } : {}),
  };
}

// Only credProps.rk is forwarded: it is the one extension output the server reads.
function attestationBody(cred: PublicKeyCredential, credProps: boolean): AttestationJSON {
  const r = cred.response as AuthenticatorAttestationResponse;
  const rk = credProps ? rkOf(cred.getClientExtensionResults()) : undefined;
  return {
    ...credentialHead(cred),
    response: {
      attestationObject: base64url(r.attestationObject),
      clientDataJSON: base64url(r.clientDataJSON),
      ...transportsOf(r),
    },
    clientExtensionResults: rk === undefined ? {} : { credProps: { rk } },
  };
}

function assertionBody(cred: PublicKeyCredential): AssertionJSON {
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    ...credentialHead(cred),
    response: {
      authenticatorData: base64url(r.authenticatorData),
      clientDataJSON: base64url(r.clientDataJSON),
      signature: base64url(r.signature),
      ...(r.userHandle === null ? {} : { userHandle: base64url(r.userHandle) }),
    },
    clientExtensionResults: {},
  };
}

// getTransports is absent on older engines; the body then carries no transports.
function transportsOf(r: AuthenticatorAttestationResponse): { transports?: string[] } {
  const get = (r as { readonly getTransports?: unknown }).getTransports;
  const list: unknown = typeof get === "function" ? get.call(r) : undefined;
  return Array.isArray(list)
    ? { transports: list.filter((t): t is string => typeof t === "string") }
    : {};
}

function rkOf(results: AuthenticationExtensionsClientOutputs): boolean | undefined {
  const rk = (results as { readonly credProps?: { readonly rk?: unknown } }).credProps?.rk;
  return typeof rk === "boolean" ? rk : undefined;
}

/** Why create sent no finish. */
type Unmade = Exclude<RegisterOutcome, { kind: "registered" | "not-discoverable" }>;

/**
 * What every function that opens a passkey prompt takes. Until the finish is handed to the
 * client, an aborted signal ends the prompt and answers cancelled with no finish sent. Once
 * handed over, the finish's answer is awaited whatever the signal, since the server may already
 * have signed the person in or issued a recovery code.
 */
export interface PromptOptions {
  readonly signal?: AbortSignal;
}

// create and get read the signal before the begin, once the begin answers, when the prompt
// rejects, and right before the finish, after its last argument is read, since a prompt aborted
// meanwhile may not have rejected, may reject with the signal's own reason, or may abort while
// its credential or the begin's answer is read. A function, so a later read is not narrowed to an
// earlier answer.
function aborted(o?: PromptOptions): boolean {
  return o?.signal?.aborted === true;
}

async function create<R>(
  begin: () => Promise<AuthResult<CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>>>,
  send: (ceremony: string, json: AttestationJSON) => Promise<R>,
  o?: PromptOptions,
): Promise<{ readonly kind: "sent"; readonly res: R } | Unmade> {
  if (aborted(o)) {
    return { kind: "cancelled" };
  }
  const res = await begin();
  if (aborted(o)) {
    return { kind: "cancelled" };
  }
  if (!res.ok) {
    return { kind: "failed", error: res };
  }
  const json = res.data.public_key;
  let body: AttestationJSON;
  try {
    const cred = await credentials()?.create({
      publicKey: toCreationOptions(json),
      ...(o?.signal === undefined ? {} : { signal: o.signal }),
    });
    if (cred === null || cred === undefined) {
      return { kind: "cancelled" };
    }
    body = attestationBody(cred as PublicKeyCredential, json.extensions?.credProps === true);
  } catch (e: unknown) {
    if (aborted(o)) {
      return { kind: "cancelled" };
    }
    const v = classifyDOMException(e);
    return v.kind === "failed" ? { kind: "failed", error: v.name } : v;
  }
  const { ceremony } = res.data;
  if (aborted(o)) {
    return { kind: "cancelled" };
  }
  return { kind: "sent", res: await send(ceremony, body) };
}

/** Why get sent no finish. */
type Unasserted = Extract<PasskeySignInOutcome, { kind: "cancelled" | "timeout" | "failed" }>;

// The page's choice of mediation and signal goes to get() alone, never in the server's options
// (Credential Management Level 1 §2.3.1).
async function get<R>(
  begin: () => Promise<AuthResult<CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>>>,
  send: (ceremony: string, json: AssertionJSON) => Promise<R>,
  o?: PromptOptions & { readonly mediation?: "conditional" },
): Promise<
  | { readonly kind: "sent"; readonly res: R; readonly id: string; readonly rpId: string }
  | Unasserted
> {
  if (aborted(o)) {
    return { kind: "cancelled" };
  }
  const res = await begin();
  if (aborted(o)) {
    return { kind: "cancelled" };
  }
  if (!res.ok) {
    return { kind: "failed", error: res };
  }
  const json = res.data.public_key;
  let body: AssertionJSON;
  let id: string;
  try {
    const cred = await credentials()?.get({
      publicKey: toRequestOptions(json),
      ...(o?.mediation === undefined ? {} : { mediation: o.mediation }),
      ...(o?.signal === undefined ? {} : { signal: o.signal }),
    });
    if (cred === null || cred === undefined) {
      return { kind: "cancelled" };
    }
    body = assertionBody(cred as PublicKeyCredential);
    id = cred.id;
  } catch (e: unknown) {
    if (aborted(o)) {
      return { kind: "cancelled" };
    }
    const v = classifyDOMException(e);
    switch (v.kind) {
      case "failed":
        return { kind: "failed", error: v.name };
      case "duplicate":
        // Only the create leg has an exclusion list, so here the name means no duplicate.
        return { kind: "failed", error: "InvalidStateError" };
      default:
        return { kind: v.kind };
    }
  }
  const { ceremony } = res.data;
  const rpId = json.rpId ?? location.hostname;
  if (aborted(o)) {
    return { kind: "cancelled" };
  }
  return { kind: "sent", res: await send(ceremony, body), id, rpId };
}

async function assertionRefused(
  res: AuthErr,
  got: { readonly id: string; readonly rpId: string },
): Promise<Exclude<PasskeySignInOutcome, { kind: "signed-in" }>> {
  switch (authCode(res)) {
    case "auth_unknown_credential": {
      const pk = platform();
      const signal = pk?.signalUnknownCredential;
      if (typeof signal === "function") {
        await bounded(() => signal.call(pk, { rpId: got.rpId, credentialId: got.id }));
      }
      return { kind: "unknown-credential" };
    }
    case "auth_ceremony_invalid":
      return { kind: "ceremony-expired" };
    case "auth_assertion_failed":
      return { kind: "verification-failed" };
    default:
      return { kind: "failed", error: res };
  }
}

function registrationRefused(res: AuthErr): Exclude<RegisterOutcome, { kind: "registered" }> {
  switch (authCode(res)) {
    case "auth_not_discoverable":
      return { kind: "not-discoverable" };
    case "auth_duplicate_credential":
      return { kind: "duplicate" };
    default:
      return { kind: "failed", error: res };
  }
}

/** Signs in with a passkey; mediation "conditional" runs the autofill ceremony. */
export async function signInWithPasskey(
  c: AuthClient,
  o?: PromptOptions & { readonly mediation?: "conditional" },
): Promise<PasskeySignInOutcome> {
  const got = await get(
    () => c.loginPasskeyBegin(),
    (id, json) => c.loginPasskeyFinish(id, json),
    o,
  );
  if (got.kind !== "sent") {
    return got;
  }
  const { res } = got;
  return res.ok ? { kind: "signed-in", result: res.data } : assertionRefused(res, got);
}

/** Completes a pending sign-in's passkey second step for ticket. */
export async function loginSecondPasskey(
  c: AuthClient,
  ticket: string,
  o?: PromptOptions,
): Promise<SecondPasskeyOutcome> {
  const got = await get(
    () => c.loginSecondPasskeyBegin({ ticket }),
    (id, json) => c.loginSecondPasskeyFinish(id, json),
    o,
  );
  if (got.kind !== "sent") {
    return got;
  }
  const { res } = got;
  return res.ok ? { kind: "answered", result: res.data } : assertionRefused(res, got);
}

/** Registers a passkey in place of the temporary password that minted ticket: credential_set, no session. */
export async function loginSetPasskey(
  c: AuthClient,
  ticket: string,
  o?: PromptOptions,
): Promise<SetPasskeyOutcome> {
  const made = await create(
    () => c.loginSetPasskeyBegin({ ticket }),
    (id, json) => c.loginSetPasskeyFinish(id, json),
    o,
  );
  if (made.kind !== "sent") {
    return made;
  }
  const { res } = made;
  return res.ok ? { kind: "answered", result: res.data } : registrationRefused(res);
}

/** Registers a passkey as a pending sign-in's enrolment for ticket, completing it. */
export async function pendingPasskey(
  c: AuthClient,
  ticket: string,
  o?: PromptOptions,
): Promise<PasskeyEnrolmentOutcome> {
  const made = await create(
    () => c.pendingPasskeyBegin({ ticket }),
    (id, json) => c.pendingPasskeyFinish(id, json),
    o,
  );
  if (made.kind !== "sent") {
    return made;
  }
  const { res } = made;
  return res.ok ? { kind: "answered", result: res.data } : registrationRefused(res);
}

/**
 * An assertion from one of the signed-in user's passkeys, as the proof removeTOTP,
 * removePasskey, passkeyRegisterBegin and registerPasskey take; the server spends it once.
 * The caller sends it, so a signal aborted before it is handed back answers cancelled.
 */
export async function passkeyProof(c: AuthClient, o?: PromptOptions): Promise<PasskeyProofOutcome> {
  const got = await get(
    () => c.stepUpPasskeyBegin(),
    (ceremony, assertion) => Promise.resolve({ ceremony, assertion }),
    o,
  );
  if (got.kind !== "sent") {
    return got;
  }
  return aborted(o) ? { kind: "cancelled" } : { kind: "proof", proof: got.res };
}

/**
 * Registers a passkey for the signed-in user, then sends the provider the server's signals;
 * proof is needed while methods.second_factor_held.
 */
export async function registerPasskey(
  c: AuthClient,
  proof?: SecondFactorProof,
  o?: PromptOptions,
): Promise<RegisterOutcome> {
  const made = await create(
    () => c.passkeyRegisterBegin(proof),
    (id, json) => c.passkeyRegisterFinish(id, json),
    o,
  );
  if (made.kind !== "sent") {
    return made;
  }
  const { res } = made;
  if (!res.ok) {
    return registrationRefused(res);
  }
  await sendSignals(c);
  const { passkey, recovery_code } = res.data;
  return recovery_code === undefined
    ? { kind: "registered", passkey }
    : { kind: "registered", passkey, recovery_code };
}

/** Creates an account with a passkey while state().registration is not "off". */
export async function signUpWithPasskey(
  c: AuthClient,
  r: RegisterPasskeyBeginRequest,
  o?: PromptOptions,
): Promise<PasskeyEnrolmentOutcome> {
  const made = await create(
    () => c.registerPasskeyBegin(r),
    (id, json) => c.registerPasskeyFinish(id, json),
    o,
  );
  if (made.kind !== "sent") {
    return made;
  }
  const { res } = made;
  return res.ok ? { kind: "answered", result: res.data } : registrationRefused(res);
}

/**
 * Creates the account the invite names with a passkey and no password, while state().passkeys.
 * Say first that such an account has no recovery code: who loses the only passkey is helped on
 * the server, by a temporary password that also resets the second factor.
 */
export async function acceptInviteWithPasskey(
  c: AuthClient,
  r: TokenRequest,
  o?: PromptOptions,
): Promise<AcceptInviteOutcome> {
  const made = await create(
    () => c.inviteAcceptPasskeyBegin(r),
    (id, json) => c.inviteAcceptPasskeyFinish(id, json),
    o,
  );
  if (made.kind !== "sent") {
    return made;
  }
  const { res } = made;
  return res.ok ? { kind: "signed-in", result: res.data } : registrationRefused(res);
}

/** Re-authenticates the signed-in user with a passkey for a recent-sign-in check. */
export async function stepUpWithPasskey(
  c: Pick<AuthClient, "stepUpPasskeyBegin" | "stepUpPasskeyFinish">,
  o?: PromptOptions,
): Promise<StepUpOutcome> {
  const got = await get(
    () => c.stepUpPasskeyBegin(),
    (id, json) => c.stepUpPasskeyFinish(id, json),
    o,
  );
  if (got.kind !== "sent") {
    return got;
  }
  const { res } = got;
  return res.ok ? { kind: "stepped-up" } : assertionRefused(res, got);
}

// Safari can leave a Signal API promise pending forever
// (https://bugs.webkit.org/show_bug.cgi?id=278339); a signal is a hint, so it never blocks
// the caller for longer than this.
const SIGNAL_DEADLINE_MS = 2000;

async function bounded(send: () => Promise<unknown>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const quiet = Promise.resolve()
      .then(send)
      .then(
        () => undefined,
        () => undefined,
      );
    const deadline = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, SIGNAL_DEADLINE_MS);
    });
    await Promise.race([quiet, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Tells the passkey provider which credentials the server still accepts and the user's current
 * name, where the browser supports each signal. Never rejects, and waits at most 2 s per signal.
 */
export async function sendSignals(c: AuthClient): Promise<void> {
  const pk = platform();
  if (pk === undefined) {
    return;
  }
  const all = pk.signalAllAcceptedCredentials;
  const details = pk.signalCurrentUserDetails;
  if (typeof all !== "function" && typeof details !== "function") {
    return;
  }
  const res = await c.webauthnSignals();
  if (!res.ok) {
    return;
  }
  const { allAcceptedCredentials: a, currentUserDetails: d } = res.data;
  // Independent, not in series: Safari can hang or reject one, which must not suppress the other.
  const sent: Promise<void>[] = [];
  if (typeof all === "function") {
    sent.push(
      bounded(() =>
        all.call(pk, {
          rpId: a.rpId,
          userId: a.userId,
          allAcceptedCredentialIds: [...a.allAcceptedCredentialIds],
        }),
      ),
    );
  }
  if (typeof details === "function") {
    sent.push(bounded(() => details.call(pk, d)));
  }
  await Promise.all(sent);
}
