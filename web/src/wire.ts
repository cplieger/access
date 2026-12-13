import { parseInstant } from "@cplieger/httpwire";
import type { ApiErr } from "@cplieger/reactive/fetch";

/**
 * A validator: reads an untrusted JSON value and returns a fresh, narrowed copy, or undefined
 * when the value is not the type. It never throws.
 */
export type Validator<T> = (value: unknown) => T | undefined;

/** @internal Go's Role constants. */
export const ROLES = ["admin", "user"] as const;
/** @internal Go's Method constants. */
export const METHODS = [
  "password",
  "passkey",
  "oidc",
  "totp",
  "recovery_code",
  "api_key",
  "bypass",
] as const;
/** @internal Go's TokenPurpose constants. */
export const TOKEN_PURPOSES = ["setup", "invite"] as const;
/** @internal Go's AuthenticatorAttachment constants (WebAuthn L3 §5.4.5). */
export const ATTACHMENTS = ["platform", "cross-platform"] as const;

// An open set (types.go: Method, Role, TokenPurpose): the server may send an app-defined
// value beside Go's constants, so a switch over one needs a default arm.
type Open<L extends readonly string[]> = L[number] | (string & {});
type Role = Open<typeof ROLES>;
type Method = Open<typeof METHODS>;
type TokenPurpose = Open<typeof TOKEN_PURPOSES>;

// Ties each field's optionality to the interface, so a field the interface marks optional
// cannot be declared required in its validator, or the reverse.
interface Field<V, O extends boolean> {
  readonly check: Validator<V>;
  readonly optional: O;
}
type Fields<T> = {
  readonly [K in keyof T]-?: Field<
    Exclude<T[K], undefined>,
    Pick<T, K> extends Required<Pick<T, K>> ? false : true
  >;
};

const req = <V>(check: Validator<V>): Field<V, false> => ({ check, optional: false });
const opt = <V>(check: Validator<V>): Field<V, true> => ({ check, optional: true });

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// strict refuses a key the type does not declare, as accesshttp's decoder does; a loose
// object (the browser's WebAuthn options) drops it instead.
function object<T>(fields: Fields<NoInfer<T>>, strict = true): Validator<T> {
  const spec: Readonly<Record<string, Field<unknown, boolean>>> = fields;
  const keys = Object.keys(spec);
  return (v) => {
    if (!isRecord(v)) {
      return undefined;
    }
    if (strict && Object.keys(v).some((k) => !Object.hasOwn(spec, k))) {
      return undefined;
    }
    const out: Record<string, unknown> = {};
    for (const k of keys) {
      const f = spec[k];
      if (f === undefined) {
        return undefined;
      }
      if (!Object.hasOwn(v, k)) {
        if (f.optional) {
          continue;
        }
        return undefined;
      }
      const value = f.check(v[k]);
      if (value === undefined) {
        return undefined;
      }
      out[k] = value;
    }
    return out as T;
  };
}

/** @internal */
export function list<V>(check: Validator<V>): Validator<readonly V[]> {
  return (v) => {
    if (!Array.isArray(v)) {
      return undefined;
    }
    const out: V[] = [];
    for (const item of v as readonly unknown[]) {
      const value = check(item);
      if (value === undefined) {
        return undefined;
      }
      out.push(value);
    }
    return out;
  };
}

// anyOf is the first arm that accepts v; with strict arms, a union whose
// body carries two arms, or none, is refused.
function anyOf<T>(...arms: readonly Validator<T>[]): Validator<T> {
  return (v) => {
    for (const arm of arms) {
      const out = arm(v);
      if (out !== undefined) {
        return out;
      }
    }
    return undefined;
  };
}

function oneOf<const L extends readonly string[]>(...values: L): Validator<L[number]> {
  const set: ReadonlySet<string> = new Set(values);
  return (v) => (typeof v === "string" && set.has(v) ? v : undefined);
}

const str: Validator<string> = (v) => (typeof v === "string" ? v : undefined);
const bool: Validator<boolean> = (v) => (typeof v === "boolean" ? v : undefined);
const int: Validator<number> = (v) =>
  typeof v === "number" && Number.isSafeInteger(v) ? v : undefined;
const count: Validator<number> = (v) => {
  const n = int(v);
  return n !== undefined && n >= 0 ? n : undefined;
};
// User, key and passkey IDs are positive and within Number.MAX_SAFE_INTEGER (contract rule 17).
const id: Validator<number> = (v) => {
  const n = int(v);
  return n !== undefined && n > 0 ? n : undefined;
};
// The view keeps the server's text; parseInstant owns which text is an instant.
const time: Validator<string> = (v) => {
  if (typeof v !== "string") {
    return undefined;
  }
  try {
    parseInstant(v);
    return v;
  } catch {
    return undefined;
  }
};
const BASE64URL = /^[A-Za-z0-9_-]*$/;
const base64url: Validator<string> = (v) =>
  typeof v === "string" && BASE64URL.test(v) && v.length % 4 !== 1 ? v : undefined;
const nonEmpty: Validator<string> = (v) => (typeof v === "string" && v !== "" ? v : undefined);
const role: Validator<Role> = nonEmpty;
const method: Validator<Method> = nonEmpty;
const purpose: Validator<TokenPurpose> = nonEmpty;
const jsonObject: Validator<Readonly<Record<string, unknown>>> = (v) =>
  isRecord(v) ? v : undefined;
const ids = list(id);
const strings = list(str);

// Requests.

/** setup_choice is passed unchanged to the app's first-owner hook; the server refuses it without one. */
export interface SetupPasswordRequest {
  readonly token?: string;
  readonly username: string;
  readonly password: string;
  readonly setup_choice?: Readonly<Record<string, unknown>>;
}
export const parseSetupPasswordRequest: Validator<SetupPasswordRequest> = object({
  token: opt(str),
  username: req(str),
  password: req(str),
  setup_choice: opt(jsonObject),
});

export interface LoginRequest {
  readonly username: string;
  readonly password: string;
}
export const parseLoginRequest: Validator<LoginRequest> = object({
  username: req(str),
  password: req(str),
});

/** registerPassword's body: the password is checked against the username too. */
export interface RegisterPasswordRequest {
  readonly username: string;
  readonly password: string;
}
export const parseRegisterPasswordRequest: Validator<RegisterPasswordRequest> = object({
  username: req(str),
  password: req(str),
});

export interface RegisterPasskeyBeginRequest {
  readonly username: string;
}
export const parseRegisterPasskeyBeginRequest: Validator<RegisterPasskeyBeginRequest> = object({
  username: req(str),
});

export interface RedirectRequest {
  readonly redirect?: string;
}
export const parseRedirectRequest: Validator<RedirectRequest> = object({ redirect: opt(str) });

export interface InviteAcceptRequest {
  readonly token: string;
  readonly password: string;
}
export const parseInviteAcceptRequest: Validator<InviteAcceptRequest> = object({
  token: req(str),
  password: req(str),
});

export interface ProfileRequest {
  readonly display_name: string;
}
export const parseProfileRequest: Validator<ProfileRequest> = object({ display_name: req(str) });

export interface PasswordRequest {
  readonly password: string;
}
export const parsePasswordRequest: Validator<PasswordRequest> = object({ password: req(str) });

/** current_password is required when the user holds a password. */
export interface PasswordChangeRequest {
  readonly current_password?: string;
  readonly password: string;
}
export const parsePasswordChangeRequest: Validator<PasswordChangeRequest> = object({
  current_password: opt(str),
  password: req(str),
});

export interface PasswordRemoveRequest {
  readonly current_password: string;
}
export const parsePasswordRemoveRequest: Validator<PasswordRemoveRequest> = object({
  current_password: req(str),
});

export interface NameRequest {
  readonly name: string;
}
export const parseNameRequest: Validator<NameRequest> = object({ name: req(str) });

/** expires_in_days absent or 0 is a key that never expires. */
export interface NewKeyRequest {
  readonly label: string;
  readonly scopes: readonly string[];
  readonly expires_in_days?: number;
}
export const parseNewKeyRequest: Validator<NewKeyRequest> = object({
  label: req(str),
  scopes: req(strings),
  expires_in_days: opt(int),
});

/** The account is created with no sign-in method; the admin socket issues its temporary password. */
export interface NewUserRequest {
  readonly username: string;
  readonly role: Role;
}
export const parseNewUserRequest: Validator<NewUserRequest> = object({
  username: req(str),
  role: req(role),
});

export interface UserUpdateRequest {
  readonly role?: Role;
  readonly enabled?: boolean;
  readonly username?: string;
}
export const parseUserUpdateRequest: Validator<UserUpdateRequest> = object({
  role: opt(role),
  enabled: opt(bool),
  username: opt(str),
});

export interface TokenRequest {
  readonly token: string;
}
export const parseTokenRequest: Validator<TokenRequest> = object({ token: req(str) });

export interface CodeRequest {
  readonly ticket: string;
  /** Six digits; spaces are ignored. */
  readonly code: string;
}
export const parseCodeRequest: Validator<CodeRequest> = object({
  ticket: req(str),
  code: req(str),
});

export interface TicketRequest {
  readonly ticket: string;
}
export const parseTicketRequest: Validator<TicketRequest> = object({ ticket: req(str) });

/** A set_credential ticket and the password its holder chose. */
export interface SetPasswordRequest {
  readonly ticket: string;
  readonly password: string;
}
export const parseSetPasswordRequest: Validator<SetPasswordRequest> = object({
  ticket: req(str),
  password: req(str),
});

export interface StepUpCodeRequest {
  readonly code: string;
}
export const parseStepUpCodeRequest: Validator<StepUpCodeRequest> = object({ code: req(str) });

export interface TOTPFinishRequest {
  readonly ticket: string;
  /** The new authenticator's code. */
  readonly code: string;
  /** The replaced authenticator's code: required when one is enrolled. */
  readonly current_code?: string;
}
export const parseTOTPFinishRequest: Validator<TOTPFinishRequest> = object({
  ticket: req(str),
  code: req(str),
  current_code: opt(str),
});

/**
 * A passkey registration in the browser's credential JSON (WebAuthn L3 §5.1.8), as the
 * registration ceremonies build one: clientExtensionResults carries only credProps.rk, the one
 * extension output the server reads.
 */
export interface AttestationJSON {
  readonly id: string;
  readonly rawId: string;
  readonly type: string;
  readonly authenticatorAttachment?: string;
  readonly response: {
    readonly attestationObject: string;
    readonly clientDataJSON: string;
    readonly authenticatorData?: string;
    readonly publicKey?: string;
    readonly publicKeyAlgorithm?: number;
    readonly transports?: readonly string[];
  };
  readonly clientExtensionResults: { readonly credProps?: { readonly rk?: boolean } };
}
/** @internal A registration finish's body, accesshttp.RegistrationResponseJSON. */
export const parseRegistrationResponseJSON: Validator<AttestationJSON> = object<AttestationJSON>({
  id: req(str),
  rawId: req(str),
  type: req(str),
  authenticatorAttachment: opt(str),
  response: req(
    object<AttestationJSON["response"]>({
      attestationObject: req(str),
      clientDataJSON: req(str),
      authenticatorData: opt(str),
      publicKey: opt(str),
      publicKeyAlgorithm: opt(int),
      transports: opt(strings),
    }),
  ),
  clientExtensionResults: req(
    object<AttestationJSON["clientExtensionResults"]>({
      credProps: opt(object<{ readonly rk?: boolean }>({ rk: opt(bool) })),
    }),
  ),
});

/** A passkey assertion in the browser's credential JSON (WebAuthn L3 §5.1.9). */
export interface AssertionJSON {
  readonly id: string;
  readonly rawId: string;
  readonly type: string;
  readonly authenticatorAttachment?: string;
  readonly response: {
    readonly authenticatorData: string;
    readonly clientDataJSON: string;
    readonly signature: string;
    readonly userHandle?: string;
  };
  readonly clientExtensionResults: { readonly credProps?: { readonly rk?: boolean } };
}
/** @internal An assertion finish's body, accesshttp.AuthenticationResponseJSON. */
export const parseAuthenticationResponseJSON: Validator<AssertionJSON> = object<AssertionJSON>({
  id: req(str),
  rawId: req(str),
  type: req(str),
  authenticatorAttachment: opt(str),
  response: req(
    object<AssertionJSON["response"]>({
      authenticatorData: req(str),
      clientDataJSON: req(str),
      signature: req(str),
      userHandle: opt(str),
    }),
  ),
  clientExtensionResults: req(
    object<AssertionJSON["clientExtensionResults"]>({
      credProps: opt(object<{ readonly rk?: boolean }>({ rk: opt(bool) })),
    }),
  ),
});

/**
 * A current second factor, for a change that needs one while methods.second_factor_held (or,
 * for removeTOTP, methods.totp.usable): a code, or an assertion answering stepUpPasskeyBegin's
 * ceremony.
 */
export type SecondFactorProof =
  { readonly code: string } | { readonly ceremony: string; readonly assertion: AssertionJSON };
export const parseSecondFactorProof: Validator<SecondFactorProof> = anyOf<SecondFactorProof>(
  object<{ readonly code: string }>({ code: req(str) }),
  object<{ readonly ceremony: string; readonly assertion: AssertionJSON }>({
    ceremony: req(str),
    assertion: req(parseAuthenticationResponseJSON),
  }),
);

/**
 * removeTOTP's and removePasskey's body: at most one proof arm, beside end_other_sessions, which
 * ends every other session of the user in the removal's write.
 */
export type FactorRemovalRequest = (
  | SecondFactorProof
  | { readonly code?: never; readonly ceremony?: never; readonly assertion?: never }
) & { readonly end_other_sessions?: boolean };
export const parseFactorRemovalRequest: Validator<FactorRemovalRequest> =
  anyOf<FactorRemovalRequest>(
    object<{ readonly code: string; readonly end_other_sessions?: boolean }>({
      code: req(str),
      end_other_sessions: opt(bool),
    }),
    object<{
      readonly ceremony: string;
      readonly assertion: AssertionJSON;
      readonly end_other_sessions?: boolean;
    }>({
      ceremony: req(str),
      assertion: req(parseAuthenticationResponseJSON),
      end_other_sessions: opt(bool),
    }),
    object<{ readonly end_other_sessions?: boolean }>({ end_other_sessions: opt(bool) }),
  );

/** The confirm start's and the link's body: the attempt oidcPending answered. */
export interface PendingAttemptRequest {
  readonly attempt: string;
}
export const parsePendingAttemptRequest: Validator<PendingAttemptRequest> = object({
  attempt: req(str),
});

export interface PendingCreateRequest {
  /** PendingLinkResponse.attempt of the identity the page shows. */
  readonly attempt: string;
  readonly username: string;
}
export const parsePendingCreateRequest: Validator<PendingCreateRequest> = object({
  attempt: req(str),
  username: req(str),
});

export interface PendingLinkByAdminRequest {
  /** PendingLinkResponse.attempt of the identity the page shows. */
  readonly attempt: string;
  readonly username: string;
  readonly temporary_password: string;
}
export const parsePendingLinkByAdminRequest: Validator<PendingLinkByAdminRequest> = object({
  attempt: req(str),
  username: req(str),
  temporary_password: req(str),
});

export interface OwnerRequest {
  readonly owner: boolean;
}
export const parseOwnerRequest: Validator<OwnerRequest> = object({
  owner: req(bool),
});

/** @internal Go's account.SSOModeName constants, in SSOMode order. */
export const SSO_MODES = ["alongside", "for_linked", "only"] as const;
/** How single sign-on sits beside local sign-in for every account but the owners. */
export type SSOMode = (typeof SSO_MODES)[number];
const ssoMode = oneOf(...SSO_MODES);

export const REGISTRATION_MODES = ["off", "open", "approval"] as const;
/** Who may create their own account: no one, anyone, or anyone an admin then approves. */
export type RegistrationMode = (typeof REGISTRATION_MODES)[number];

export interface SSORequest {
  readonly mode: SSOMode;
}
export const parseSSORequest: Validator<SSORequest> = object({
  mode: req(ssoMode),
});

/** The account the invite names: acceptance takes no username. */
export interface InviteRequest {
  readonly username: string;
  readonly role: Role;
  readonly hours?: number;
}
export const parseInviteRequest: Validator<InviteRequest> = object({
  username: req(str),
  role: req(role),
  hours: opt(int),
});

// Responses.

/** @internal Go's account.HTTPSFeature constants, in https_required's order. */
export const HTTPS_FEATURES = ["password", "setup", "passkeys", "oidc"] as const;
/** A sign-in feature a plain request is refused. */
export type HTTPSFeature = (typeof HTTPS_FEATURES)[number];

/** A password's least and greatest length, in Unicode code points after NFC. */
export interface PasswordLengthView {
  readonly min: number;
  readonly max: number;
}

/**
 * password_login and passkeys are each offered and admitted over this request's transport: a
 * plain request is admitted neither. https_required lists what HTTPS would add, and https_origin
 * is set only on a plain request whose app set one.
 */
export interface StateResponse {
  readonly setup_required: boolean;
  readonly password_login: boolean;
  readonly passkeys: boolean;
  /**
   * The single sign-on provider's display name, present whenever the app wires single sign-on
   * and its provider is built, on any transport. Its button shows only while https_required does
   * not list "oidc"; with the name absent, copy says "single sign-on".
   */
  readonly oidc_provider?: string;
  readonly secure: boolean;
  readonly https_required: readonly HTTPSFeature[];
  readonly https_origin?: string;
  /** The bounds the server checks every password against, so a form words its limit. */
  readonly password_length: PasswordLengthView;
  /** The stored SSO mode. */
  readonly sso: SSOMode;
  /** The app offers TOTP (an authenticator app). */
  readonly totp: boolean;
  /** "Create an account" shows unless "off": always "off" in a single-user app and under sso "only". */
  readonly registration: RegistrationMode;
}
export const parseStateResponse: Validator<StateResponse> = object({
  setup_required: req(bool),
  password_login: req(bool),
  passkeys: req(bool),
  oidc_provider: opt(nonEmpty),
  secure: req(bool),
  https_required: req(list(oneOf(...HTTPS_FEATURES))),
  https_origin: opt(str),
  password_length: req(object<PasswordLengthView>({ min: req(count), max: req(count) })),
  sso: req(ssoMode),
  totp: req(bool),
  registration: req(oneOf(...REGISTRATION_MODES)),
});

/** A listed user's live temporary password. */
export interface TemporaryPasswordView {
  readonly expires_at: string;
}
export const parseTemporaryPasswordView: Validator<TemporaryPasswordView> = object({
  expires_at: req(time),
});

export interface UserMethodsView {
  readonly password: boolean;
  readonly passkey_count: number;
  /** The user holds a TOTP record. */
  readonly totp: boolean;
  /** Absent when the user holds no live temporary password. */
  readonly temporary_password?: TemporaryPasswordView;
  /** The SSO mode keeps this user's password and passkeys dormant. */
  readonly local_methods_dormant: boolean;
  /** The role syncs from the identity provider: an in-app change lasts until the next sign-in. */
  readonly role_from_provider: boolean;
  /** A registration no admin has approved: "Approve" enables the user, "Delete" deletes it. */
  readonly waiting_approval: boolean;
}
export const parseUserMethodsView: Validator<UserMethodsView> = object({
  password: req(bool),
  passkey_count: req(count),
  totp: req(bool),
  temporary_password: opt(parseTemporaryPasswordView),
  local_methods_dormant: req(bool),
  role_from_provider: req(bool),
  waiting_approval: req(bool),
});

/**
 * key_lineage and methods are set on the admin list only. email is the
 * address the identity provider verified, absent otherwise.
 */
export interface UserView {
  readonly id: number;
  readonly username: string;
  readonly display_name?: string;
  readonly email?: string;
  readonly role: Role;
  readonly enabled: boolean;
  readonly oidc_linked: boolean;
  readonly owner: boolean;
  readonly created_at: string;
  readonly updated_at: string;
  readonly key_lineage?: readonly number[];
  readonly methods?: UserMethodsView;
}
export const parseUserView: Validator<UserView> = object({
  id: req(id),
  username: req(str),
  display_name: opt(str),
  email: opt(str),
  role: req(role),
  enabled: req(bool),
  oidc_linked: req(bool),
  owner: req(bool),
  created_at: req(time),
  updated_at: req(time),
  key_lineage: opt(ids),
  methods: opt(parseUserMethodsView),
});

export interface SignedInResponse {
  readonly user: UserView;
  readonly session_id: string;
  /** The recovery code this sign-in's binding issued: show it once. */
  readonly recovery_code?: string;
  readonly clone_warning?: boolean;
}
export const parseSignedInResponse: Validator<SignedInResponse> = object({
  user: req(parseUserView),
  session_id: req(str),
  recovery_code: opt(str),
  clone_warning: opt(bool),
});

/** @internal Go's account.Next constants. */
export const NEXT_STEPS = ["second_factor", "set_credential", "enrol"] as const;
/** What a pending sign-in needs before it completes. */
export type Next = (typeof NEXT_STEPS)[number];
/** @internal accesshttp.PendingMethod's constants. */
export const PENDING_METHODS = ["totp", "passkey", "recovery_code", "password"] as const;
/** A method a pending sign-in's step accepts. */
export type PendingMethod = (typeof PENDING_METHODS)[number];

/**
 * A sign-in that needs another step. Hold the ticket in memory only; methods are what next
 * accepts, already filtered by this request's transport.
 */
export interface Pending {
  readonly ticket: string;
  readonly next: Next;
  readonly methods: readonly PendingMethod[];
  /** Set after a recovery code: the enrolment that follows completes the recovery. */
  readonly recovered?: boolean;
}
export const parsePending: Validator<Pending> = object({
  ticket: req(str),
  next: req(oneOf(...NEXT_STEPS)),
  methods: req(list(oneOf(...PENDING_METHODS))),
  recovered: opt(bool),
});

/**
 * A temporary password's replacement, written with no session: show recovery_code once when
 * set, then send the person to sign in with the new credential.
 */
export interface CredentialSetResponse {
  readonly recovery_code?: string;
}
export const parseCredentialSetResponse: Validator<CredentialSetResponse> = object({
  recovery_code: opt(str),
});

const signedInArm = object<{ readonly signed_in: SignedInResponse }>({
  signed_in: req(parseSignedInResponse),
});
const pendingArm = object<{ readonly pending: Pending }>({ pending: req(parsePending) });
const credentialSetArm = object<{ readonly credential_set: CredentialSetResponse }>({
  credential_set: req(parseCredentialSetResponse),
});

/** A sign-in step's answer. Always continue with the newest ticket. */
export type SignInOutcome =
  | { readonly signed_in: SignedInResponse }
  | { readonly pending: Pending }
  | { readonly credential_set: CredentialSetResponse };
export const parseSignInOutcome: Validator<SignInOutcome> = anyOf<SignInOutcome>(
  signedInArm,
  pendingArm,
  credentialSetArm,
);

/**
 * An account a registration created that waits for an admin's approval, with no session: show
 * recovery_code once when set, then that the account is waiting.
 */
export interface WaitingApproval {
  readonly waiting_approval: true;
  readonly recovery_code?: string;
}
const waitingApproval = (v: unknown): true | undefined => (v === true ? true : undefined);

/** A pending enrolment finish's and signUpWithPasskey's answer. */
export type EnrolmentOutcome =
  | { readonly signed_in: SignedInResponse }
  | { readonly credential_set: CredentialSetResponse }
  | WaitingApproval;
export const parseEnrolmentOutcome: Validator<EnrolmentOutcome> = anyOf<EnrolmentOutcome>(
  signedInArm,
  credentialSetArm,
  object<WaitingApproval>({ waiting_approval: req(waitingApproval), recovery_code: opt(str) }),
);

/** registerPassword's answer; its waiting answer never carries a recovery code. */
export type RegistrationOutcome =
  { readonly signed_in: SignedInResponse } | { readonly pending: Pending } | WaitingApproval;
export const parseRegistrationOutcome: Validator<RegistrationOutcome> = anyOf<RegistrationOutcome>(
  signedInArm,
  pendingArm,
  object<{ readonly waiting_approval: true }>({ waiting_approval: req(waitingApproval) }),
);

/**
 * A begin route's options: the dictionary PublicKeyCredential.parseCreationOptionsFromJSON() or
 * parseRequestOptionsFromJSON() reads (WebAuthn L3 §5.1.8, §5.1.9). The page sets the mediation.
 */
export type CeremonyOptions =
  PublicKeyCredentialCreationOptionsJSON | PublicKeyCredentialRequestOptionsJSON;

/** A begun ceremony; O is the dictionary its route answers. */
export interface CeremonyResponse<O extends CeremonyOptions = CeremonyOptions> {
  /** Sent back in the finish request's X-Auth-Ceremony header. */
  readonly ceremony: string;
  readonly public_key: O;
}

const descriptor: Validator<PublicKeyCredentialDescriptorJSON> = object(
  { id: req(base64url), type: req(str), transports: opt(list(str)) as Field<string[], true> },
  false,
);
const descriptors = list(descriptor) as Validator<PublicKeyCredentialDescriptorJSON[]>;
const hints = strings as Validator<string[]>;

// An extension input accesshttp never sends is refused rather than passed through unchecked.
const absent: Field<never, true> = { check: () => undefined, optional: true };
const extensionInputs = object<AuthenticationExtensionsClientInputsJSON>(
  { appid: opt(str), credProps: opt(bool), largeBlob: absent, prf: absent },
  false,
);

const creationFields = object<PublicKeyCredentialCreationOptionsJSON>(
  {
    challenge: req(base64url),
    rp: req(object({ name: req(str), id: opt(str) }, false)),
    user: req(object({ id: req(base64url), name: req(str), displayName: req(str) }, false)),
    pubKeyCredParams: req(
      list(object({ alg: req(int), type: req(oneOf("public-key")) }, false)) as Validator<
        PublicKeyCredentialParameters[]
      >,
    ),
    authenticatorSelection: opt(
      object<AuthenticatorSelectionCriteria>(
        {
          authenticatorAttachment: opt(oneOf("cross-platform", "platform")),
          requireResidentKey: opt(bool),
          residentKey: opt(oneOf("discouraged", "preferred", "required")),
          userVerification: opt(oneOf("discouraged", "preferred", "required")),
        },
        false,
      ),
    ),
    attestation: opt(str),
    excludeCredentials: opt(descriptors),
    extensions: opt(extensionInputs),
    hints: opt(hints),
    timeout: opt(count),
  },
  false,
);

// accesshttp omits an empty pubKeyCredParams, which the browser API requires as a member.
const creationOptions: Validator<PublicKeyCredentialCreationOptionsJSON> = (v) =>
  isRecord(v) && !Object.hasOwn(v, "pubKeyCredParams")
    ? creationFields({ ...v, pubKeyCredParams: [] })
    : creationFields(v);

const requestFields = object<PublicKeyCredentialRequestOptionsJSON>(
  {
    challenge: req(base64url),
    rpId: opt(str),
    userVerification: opt(str),
    allowCredentials: opt(descriptors),
    hints: opt(hints),
    timeout: opt(count),
    extensions: opt(extensionInputs),
  },
  false,
);

// rp and user are the creation dictionary's required members (WebAuthn L3 §5.4), which the loose
// request decoder would otherwise drop, reading creation options as request options.
const requestOptions: Validator<PublicKeyCredentialRequestOptionsJSON> = (v) =>
  isRecord(v) && (Object.hasOwn(v, "rp") || Object.hasOwn(v, "user"))
    ? undefined
    : requestFields(v);

/** A registration begin's answer. */
export const parseCreationCeremonyResponse: Validator<
  CeremonyResponse<PublicKeyCredentialCreationOptionsJSON>
> = object({ ceremony: req(str), public_key: req(creationOptions) });

/** A sign-in, step-up or second-factor begin's answer. */
export const parseRequestCeremonyResponse: Validator<
  CeremonyResponse<PublicKeyCredentialRequestOptionsJSON>
> = object({ ceremony: req(str), public_key: req(requestOptions) });

/** Either answer; each client begin reads its own route's with the two above. */
export const parseCeremonyResponse: Validator<CeremonyResponse> = anyOf<CeremonyResponse>(
  parseCreationCeremonyResponse,
  parseRequestCeremonyResponse,
);

export interface OIDCStartResponse {
  readonly url: string;
}
export const parseOIDCStartResponse: Validator<OIDCStartResponse> = object({ url: req(str) });

/** A begun TOTP enrolment, shown once: keep it in memory until finishTOTP or discard. */
export interface TOTPBeginResponse {
  /** The otpauth URI, for a QR code. */
  readonly uri: string;
  /** The secret in base32, for typing in: group it in fours. */
  readonly text: string;
  /** What finishTOTP takes, for ten minutes, from this session. */
  readonly ticket: string;
}
export const parseTOTPBeginResponse: Validator<TOTPBeginResponse> = object({
  uri: req(str),
  text: req(str),
  ticket: req(str),
});

/** A TOTP enrolment begun inside a pending sign-in, shown once; the ticket keeps the secret. */
export interface PendingTOTPBeginResponse {
  /** The otpauth URI, for a QR code. */
  readonly uri: string;
  /** The secret in base32, for typing in: group it in fours. */
  readonly text: string;
}
export const parsePendingTOTPBeginResponse: Validator<PendingTOTPBeginResponse> = object({
  uri: req(str),
  text: req(str),
});

/** finishTOTP's and setPassword's answer. */
export interface RecoveryCodeIssuedResponse {
  /** The recovery code this change issued: show it once. */
  readonly recovery_code?: string;
}
export const parseRecoveryCodeIssuedResponse: Validator<RecoveryCodeIssuedResponse> = object({
  recovery_code: opt(str),
});

/** regenerateRecoveryCode's answer. */
export interface RecoveryCodeResponse {
  /** The new recovery code: show it once. */
  readonly recovery_code: string;
}
export const parseRecoveryCodeResponse: Validator<RecoveryCodeResponse> = object({
  recovery_code: req(str),
});

export interface PendingLinkResponse {
  /**
   * Names this identity. Every write on it sends it back, and answers not_found once a newer
   * provider sign-in in the browser replaced it.
   */
  readonly attempt: string;
  readonly issuer: string;
  readonly username_hint?: string;
  readonly email?: string;
  /** "Create a new account" is offered: oidcCreatePending. */
  readonly can_create: boolean;
  /** The create form's default name, only when can_create. */
  readonly suggested_username?: string;
  /** A link may use the identity's proof now; when false, confirmPendingLink renews it first. */
  readonly fresh: boolean;
}
export const parsePendingLinkResponse: Validator<PendingLinkResponse> = object({
  attempt: req(str),
  issuer: req(str),
  username_hint: opt(str),
  email: opt(str),
  can_create: req(bool),
  suggested_username: opt(str),
  fresh: req(bool),
});

export interface MethodLockView {
  readonly method: Method;
  readonly untrusted: boolean;
  readonly trusted: boolean;
}
export const parseMethodLockView: Validator<MethodLockView> = object({
  method: req(method),
  untrusted: req(bool),
  trusted: req(bool),
});

/** The user's authenticator app. */
export interface TOTPView {
  readonly enrolled: boolean;
  readonly since?: string;
  /** Enrolled, and the app has authenticator apps on: offer its code. */
  readonly usable: boolean;
  /** removeTOTP would remove it. */
  readonly removable: boolean;
}
export const parseTOTPView: Validator<TOTPView> = object({
  enrolled: req(bool),
  since: opt(time),
  usable: req(bool),
  removable: req(bool),
});

export interface MethodsView {
  readonly password: boolean;
  readonly passkey_count: number;
  readonly oidc_linked: boolean;
  readonly oidc_available: boolean;
  readonly passkeys_available: boolean;
  readonly password_login: boolean;
  /** The user holds a recovery code: offer regenerateRecoveryCode. */
  readonly recovery_code: boolean;
  /** Adding or removing a passkey needs a current second factor. */
  readonly second_factor_held: boolean;
  /** Step-up may offer the password. */
  readonly password_step_up: boolean;
  readonly totp: TOTPView;
  readonly locks: readonly MethodLockView[];
}
export const parseMethodsView: Validator<MethodsView> = object({
  password: req(bool),
  passkey_count: req(count),
  oidc_linked: req(bool),
  oidc_available: req(bool),
  passkeys_available: req(bool),
  password_login: req(bool),
  recovery_code: req(bool),
  second_factor_held: req(bool),
  password_step_up: req(bool),
  totp: req(parseTOTPView),
  locks: req(list(parseMethodLockView)),
});

export interface CurrentSessionView {
  readonly id: string;
  readonly method: Method;
  /** Absent when the identity provider stated no sign-in time: not recent. */
  readonly auth_time?: string;
  /** The last step-up, an authenticator-app code's included; auth_time is the last full sign-in. */
  readonly step_up_time?: string;
  readonly idle_deadline: string;
  readonly absolute_deadline: string;
}
export const parseCurrentSessionView: Validator<CurrentSessionView> = object({
  id: req(str),
  method: req(method),
  auth_time: opt(time),
  step_up_time: opt(time),
  idle_deadline: req(time),
  absolute_deadline: req(time),
});

export interface MeResponse {
  readonly user: UserView;
  readonly methods: MethodsView;
  readonly can_link_oidc: boolean;
  /** The SSO mode keeps this user's local methods dormant: hide their forms. */
  readonly sso_only: boolean;
  readonly owner: boolean;
  /** The Policy admits one account: hide what cannot apply. */
  readonly single_user: boolean;
  readonly session: CurrentSessionView;
}
export const parseMeResponse: Validator<MeResponse> = object({
  user: req(parseUserView),
  methods: req(parseMethodsView),
  can_link_oidc: req(bool),
  sso_only: req(bool),
  owner: req(bool),
  single_user: req(bool),
  session: req(parseCurrentSessionView),
});

/** A passkey whose rp_id differs from the current RP's ID cannot sign in. */
export interface PasskeyView {
  readonly id: number;
  readonly name: string;
  readonly created_at: string;
  readonly last_used_at?: string;
  readonly backup_eligible: boolean;
  readonly backed_up: boolean;
  readonly clone_warning?: boolean;
  readonly rp_id: string;
  /** What the client reported at registration; absent when it reported none. */
  readonly attachment?: (typeof ATTACHMENTS)[number];
  readonly transports?: readonly string[];
  /** removePasskey would remove it. */
  readonly removable: boolean;
}
export const parsePasskeyView: Validator<PasskeyView> = object({
  id: req(id),
  name: req(str),
  created_at: req(time),
  last_used_at: opt(time),
  backup_eligible: req(bool),
  backed_up: req(bool),
  clone_warning: opt(bool),
  rp_id: req(str),
  attachment: opt(oneOf(...ATTACHMENTS)),
  transports: opt(strings),
  removable: req(bool),
});

/** passkeyRegisterFinish's answer. */
export interface PasskeyRegisteredResponse {
  readonly passkey: PasskeyView;
  /** The recovery code this registration issued: show it once. */
  readonly recovery_code?: string;
}
export const parsePasskeyRegisteredResponse: Validator<PasskeyRegisteredResponse> = object({
  passkey: req(parsePasskeyView),
  recovery_code: opt(str),
});

export interface SessionView {
  readonly id: string;
  readonly label?: string;
  readonly user_agent?: string;
  readonly last_ip?: string;
  readonly method: Method;
  readonly created_at: string;
  readonly last_activity: string;
  /** Absent when the identity provider stated no sign-in time: not recent. */
  readonly auth_time?: string;
  /** The last step-up, an authenticator-app code's included; auth_time is the last full sign-in. */
  readonly step_up_time?: string;
  readonly idle_deadline: string;
  readonly absolute_deadline: string;
  readonly current: boolean;
}
export const parseSessionView: Validator<SessionView> = object({
  id: req(str),
  label: opt(str),
  user_agent: opt(str),
  last_ip: opt(str),
  method: req(method),
  created_at: req(time),
  last_activity: req(time),
  auth_time: opt(time),
  step_up_time: opt(time),
  idle_deadline: req(time),
  absolute_deadline: req(time),
  current: req(bool),
});

/**
 * username is set on the admin list only. previous_until is set only while a
 * rotated key's old secret still verifies; a list re-read shows it gone.
 */
export interface KeyView {
  readonly id: number;
  readonly user_id: number;
  readonly username?: string;
  readonly label: string;
  readonly prefix: string;
  readonly suffix: string;
  readonly scopes: readonly string[];
  /** The key's ancestor path, root first and its own ID last. */
  readonly lineage_ids: readonly number[];
  readonly created_at: string;
  readonly expires_at?: string;
  readonly last_used_at?: string;
  readonly previous_until?: string;
  readonly parent_key_id?: number;
}
export const parseKeyView: Validator<KeyView> = object({
  id: req(id),
  user_id: req(id),
  username: opt(str),
  label: req(str),
  prefix: req(str),
  suffix: req(str),
  scopes: req(strings),
  lineage_ids: req(ids),
  created_at: req(time),
  expires_at: opt(time),
  last_used_at: opt(time),
  previous_until: opt(time),
  parent_key_id: opt(id),
});

/** key is the plaintext, shown once. */
export interface KeyCreatedResponse {
  readonly key: string;
  readonly details: KeyView;
}
export const parseKeyCreatedResponse: Validator<KeyCreatedResponse> = object({
  key: req(str),
  details: req(parseKeyView),
});

/**
 * The document at /.well-known/passkey-endpoints (W3C Passkey Endpoints §3.1), which credential
 * managers read; the client calls no route for it.
 */
export interface PasskeyEndpointsResponse {
  /** The passkey creation page, an absolute URL. */
  readonly enroll?: string;
  /** The passkey management page, an absolute URL. */
  readonly manage?: string;
  readonly capabilities?: {
    /** The algorithms a registration offers, most preferred first. */
    readonly pubKeyCredParams: readonly PublicKeyCredentialParameters[];
  };
}
export const parsePasskeyEndpointsResponse: Validator<PasskeyEndpointsResponse> = object({
  enroll: opt(str),
  manage: opt(str),
  capabilities: opt(
    object({
      pubKeyCredParams: req(
        list(object({ alg: req(int), type: req(oneOf("public-key")) })) as Validator<
          PublicKeyCredentialParameters[]
        >,
      ),
    }),
  ),
});

/** token is the plaintext, shown once. */
export interface TokenResponse {
  readonly token: string;
  readonly expires_at: string;
}
export const parseTokenResponse: Validator<TokenResponse> = object({
  token: req(str),
  expires_at: req(time),
});

/** One live invite; it carries neither the token nor its hash. */
export interface TokenView {
  /** The path value adminRevokeInvite withdraws it by. */
  readonly id: string;
  readonly purpose: TokenPurpose;
  readonly role?: Role;
  /** An invite's: the account it creates. */
  readonly username?: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly issued_by_key?: number;
  readonly issuer_lineage?: readonly number[];
}
export const parseTokenView: Validator<TokenView> = object({
  id: req(str),
  purpose: req(purpose),
  role: opt(role),
  username: opt(str),
  created_at: req(time),
  expires_at: req(time),
  issued_by_key: opt(id),
  issuer_lineage: opt(ids),
});

/** @internal Go's account.LogClasses(), in its order. */
export const LOG_CLASSES = ["change", "session"] as const;
type LogClass = (typeof LOG_CLASSES)[number];
const logClass = oneOf(...LOG_CLASSES);

/** Who reads an event kind's entries: admins only, or the entry's subject user too. */
export type EventAudience = "accounts" | "own";

/** Go's account.EventKinds(), in its order, each with account.EventAudience. */
export const EVENT_KINDS = [
  { kind: "signed_in", audience: "own" },
  { kind: "session_revoked", audience: "own" },
  { kind: "user_sessions_revoked", audience: "own" },
  { kind: "sessions_expired", audience: "own" },
  { kind: "password_set", audience: "own" },
  { kind: "password_changed", audience: "own" },
  { kind: "password_removed", audience: "own" },
  { kind: "passkey_added", audience: "own" },
  { kind: "passkey_removed", audience: "own" },
  { kind: "oidc_linked", audience: "own" },
  { kind: "oidc_unlinked", audience: "own" },
  { kind: "setup_token_issued", audience: "accounts" },
  { kind: "key_minted", audience: "own" },
  { kind: "key_revoked", audience: "own" },
  { kind: "key_rotated", audience: "own" },
  { kind: "stepped_up", audience: "own" },
  { kind: "user_disabled", audience: "accounts" },
  { kind: "user_enabled", audience: "accounts" },
  { kind: "user_deleted", audience: "accounts" },
  { kind: "role_changed", audience: "accounts" },
  { kind: "user_renamed", audience: "accounts" },
  { kind: "user_created", audience: "accounts" },
  { kind: "invite_issued", audience: "accounts" },
  { kind: "invite_revoked", audience: "accounts" },
  { kind: "method_locked", audience: "accounts" },
  { kind: "method_reenabled", audience: "accounts" },
  { kind: "owner_set", audience: "accounts" },
  { kind: "owner_removed", audience: "accounts" },
  { kind: "sso_mode_changed", audience: "accounts" },
  { kind: "temporary_password_withdrawn", audience: "accounts" },
  { kind: "temporary_password_set", audience: "accounts" },
  { kind: "temporary_password_used", audience: "own" },
  { kind: "oidc_not_admitted", audience: "accounts" },
  { kind: "role_synced", audience: "accounts" },
  { kind: "totp_added", audience: "own" },
  { kind: "totp_replaced", audience: "own" },
  { kind: "totp_removed", audience: "own" },
  { kind: "recovery_code_issued", audience: "own" },
  { kind: "recovery_code_used", audience: "own" },
  { kind: "recovery_code_replaced", audience: "own" },
  { kind: "second_factor_failed", audience: "accounts" },
  { kind: "second_factor_reset", audience: "accounts" },
  { kind: "user_approved", audience: "accounts" },
  { kind: "registration_expired", audience: "accounts" },
] as const;

/** Every library kind a security-log entry carries; an app's own kind has a dot and is outside the union. */
export type EventKind = (typeof EVENT_KINDS)[number]["kind"];

/** accesshttp.AuditKinds(), in its order: every kind Config.Audit receives from an auth route. */
export const AUDIT_KINDS = [
  "authState.failure",
  "setup.failure",
  "setup.rate_limited",
  "setup.success",
  "setup.pending",
  "login.failure",
  "login.rate_limited",
  "login.success",
  "login.pending",
  "login.credential_set",
  "authLoginSecondPasskeyBegin.failure",
  "authLoginSecondPasskeyBegin.rate_limited",
  "authLoginSetPasskeyBegin.failure",
  "authLoginSetPasskeyBegin.rate_limited",
  "authPendingTOTPBegin.failure",
  "authPendingTOTPBegin.rate_limited",
  "login.waiting",
  "authPendingPasskeyBegin.failure",
  "authPendingPasskeyBegin.rate_limited",
  "authLoginPasskeyBegin.failure",
  "authLoginPasskeyBegin.rate_limited",
  "authLogout.failure",
  "oidc.start.failure",
  "oidc.start.rate_limited",
  "authOIDCStartLink.failure",
  "authOIDCStartStepUp.failure",
  "authOIDCStartConfirm.failure",
  "authOIDCStartConfirm.rate_limited",
  "authOIDCStartRecover.failure",
  "authOIDCStartRecover.rate_limited",
  "oidc.invite.failure",
  "oidc.invite.rate_limited",
  "oidc.callback.failure",
  "oidc.callback.rate_limited",
  "oidc.callback.success",
  "authOIDCPending.failure",
  "authOIDCPending.rate_limited",
  "oidc.create.failure",
  "oidc.create.rate_limited",
  "oidc.create.success",
  "oidc.admin_link.failure",
  "oidc.admin_link.rate_limited",
  "oidc.admin_link.success",
  "authOIDCLinkPending.failure",
  "authOIDCUnlink.failure",
  "invite.accept.failure",
  "invite.accept.rate_limited",
  "invite.accept.success",
  "invite.accept.pending",
  "register.failure",
  "register.rate_limited",
  "register.success",
  "register.pending",
  "register.waiting",
  "authMe.failure",
  "authProfile.failure",
  "stepup.failure",
  "stepup.rate_limited",
  "stepup.success",
  "authStepUpPasskeyBegin.failure",
  "authStepUpPasskeyBegin.rate_limited",
  "password.set.failure",
  "password.set.rate_limited",
  "password.remove.failure",
  "password.remove.rate_limited",
  "authTOTPBegin.failure",
  "authTOTPBegin.rate_limited",
  "authTOTPFinish.failure",
  "authTOTPFinish.rate_limited",
  "authRecoveryCodeRegenerate.failure",
  "authRecoveryCodeRegenerate.rate_limited",
  "authTOTPRemove.failure",
  "authTOTPRemove.rate_limited",
  "authPasskeys.failure",
  "authPasskeyRegisterBegin.failure",
  "authPasskeyRegisterBegin.rate_limited",
  "authPasskeyRegisterFinish.failure",
  "authPasskeyRename.failure",
  "authPasskeyRemove.failure",
  "authPasskeyRemove.rate_limited",
  "authWebAuthnSignals.failure",
  "authSessions.failure",
  "authSessionRename.failure",
  "authSessionRevoke.failure",
  "authSessionsRevokeOthers.failure",
  "authKeys.failure",
  "authKeyCreate.failure",
  "authKeyRename.failure",
  "authKeyRotate.failure",
  "authKeyRevoke.failure",
  "authAdminUsers.failure",
  "authAdminUserCreate.failure",
  "authAdminUserUpdate.failure",
  "authAdminOwner.failure",
  "authAdminSSOReadiness.failure",
  "authAdminSSOApply.failure",
  "authAdminUserDelete.failure",
  "authAdminOIDCUnlink.failure",
  "authAdminInvite.failure",
  "authAdminKeys.failure",
  "authAdminKeyRevoke.failure",
  "authAdminInviteRevoke.failure",
  "authAdminTokens.failure",
  "authAdminSecurityLog.failure",
] as const;

/** Who made a logged change, with the display data its commit snapshotted. */
export interface LogActorView {
  readonly user_id?: number;
  readonly session_id?: string;
  readonly key_id?: number;
  readonly out_of_band?: string;
  readonly label?: string;
  readonly user_agent?: string;
  readonly key_suffix?: string;
}
export const parseLogActorView: Validator<LogActorView> = object({
  user_id: opt(id),
  session_id: opt(str),
  key_id: opt(id),
  out_of_band: opt(str),
  label: opt(str),
  user_agent: opt(str),
  key_suffix: opt(str),
});

/** at is when the entry was appended; occurred_at is the change's own time. */
export interface LogEntryView {
  readonly seq: number;
  readonly at: string;
  readonly occurred_at: string;
  readonly class: LogClass;
  /** A library kind, or an app entry's own "<app>.<name>". */
  readonly kind: EventKind | (string & {});
  readonly user_id?: number;
  readonly actor: LogActorView;
  readonly ip?: string;
  readonly session_ids?: readonly string[];
  readonly key_id?: number;
  readonly passkey_id?: number;
  /** An sso_mode_changed entry's new and old mode. */
  readonly sso_mode?: SSOMode;
  readonly previous_sso_mode?: SSOMode;
  readonly method?: Method;
  readonly role?: Role;
  readonly trusted?: boolean;
  readonly detail?: string;
}
export const parseLogEntryView: Validator<LogEntryView> = object({
  seq: req(id),
  at: req(time),
  occurred_at: req(time),
  class: req(logClass),
  kind: req(nonEmpty),
  user_id: opt(id),
  actor: req(parseLogActorView),
  ip: opt(str),
  session_ids: opt(strings),
  key_id: opt(id),
  passkey_id: opt(id),
  sso_mode: opt(ssoMode),
  previous_sso_mode: opt(ssoMode),
  method: opt(method),
  role: opt(role),
  trusted: opt(bool),
  detail: opt(str),
});

/** evicted counts the entries the size limit removed, ever. */
export interface LogClassView {
  readonly class: LogClass;
  readonly count: number;
  readonly evicted: number;
}
export const parseLogClassView: Validator<LogClassView> = object({
  class: req(logClass),
  count: req(count),
  evicted: req(count),
});

/** One security-log page; classes holds one row per LogClass, in LOG_CLASSES order. */
export interface SecurityLogView {
  readonly entries: readonly LogEntryView[];
  readonly classes: readonly LogClassView[];
}
export const parseSecurityLogView: Validator<SecurityLogView> = object({
  entries: req(list(parseLogEntryView)),
  classes: req(list(parseLogClassView)),
});

/** The arguments of PublicKeyCredential's two signal methods, in their own shape. */
export interface WebAuthnSignals {
  readonly currentUserDetails: {
    readonly rpId: string;
    readonly userId: string;
    readonly name: string;
    readonly displayName: string;
  };
  readonly allAcceptedCredentials: {
    readonly rpId: string;
    readonly userId: string;
    readonly allAcceptedCredentialIds: readonly string[];
  };
}
export const parseWebAuthnSignals: Validator<WebAuthnSignals> = object({
  currentUserDetails: req(
    object({ rpId: req(str), userId: req(base64url), name: req(str), displayName: req(str) }),
  ),
  allAcceptedCredentials: req(
    object({
      rpId: req(str),
      userId: req(base64url),
      allAcceptedCredentialIds: req(list(base64url)),
    }),
  ),
});

// Error codes and reasons.

/** access.Codes(), in its order. @internal */
export const CODES = [
  "auth_required",
  "auth_session_expired",
  "auth_invalid_credentials",
  "auth_key_invalid",
  "auth_recent_auth_required",
  "person_required",
  "auth_scope_required",
  "auth_key_required",
  "auth_https_required",
  "auth_forbidden",
  "rate_limited",
  "auth_busy",
  "accounts_unavailable",
  "bad_request",
  "bad_body",
  "invalid_body",
  "bad_query",
  "unsupported_media_type",
  "body_too_large",
  "auth_username_invalid",
  "auth_username_taken",
  "auth_key_label_taken",
  "auth_password_rejected",
  "auth_breach_check_unavailable",
  "auth_password_login_disabled",
  "auth_code_invalid",
  "auth_second_factor_required",
  "auth_second_factor_unavailable",
  "auth_totp_disabled",
  "auth_setup_complete",
  "auth_setup_token_required",
  "auth_registration_closed",
  "auth_token_invalid",
  "auth_last_method",
  "auth_identity_taken",
  "auth_already_linked",
  "auth_cross_origin",
  "auth_duplicate_credential",
  "auth_unknown_scope",
  "auth_passkeys_unavailable",
  "auth_origin_refused",
  "auth_ceremony_invalid",
  "auth_not_discoverable",
  "auth_unknown_credential",
  "auth_assertion_failed",
  "auth_registration_failed",
  "auth_oidc_unavailable",
  "auth_oidc_failed",
  "auth_oidc_state_lost",
  "auth_sso_only",
  "not_found",
  "method_not_allowed",
  "internal_error",
] as const;

/** Every code the server answers, as access.Codes() lists them. */
export type AuthCode = (typeof CODES)[number];

/** accesshttp.Reasons(), in its order. @internal */
export const REASONS = [
  "ttl_too_long",
  "ttl_negative",
  "no_change",
  "expiry_invalid",
  "redirect_too_long",
  "current_password_required",
  "session_gone",
  "pending_too_large",
  "stale_authentication",
  "flow_invalid",
  "exchange_failed",
  "token_invalid",
  "nonce_mismatch",
  "provisioning_disabled",
  "not_admitted",
  "confirm_required",
  "trailing_data",
  "malformed_json",
  "content_type",
  "body",
  "unknown_field",
  "token_in_query",
  "full",
  "enrol_needs_known_device",
  "no_usable_method",
  "second_factor_proof_required",
  "last_second_factor",
  "second_factor_held",
  "totp_needs_password",
  "enable_without_second_factor",
  "mixed_credentials",
  "full_sign_in",
  "oidc_assurance",
  "oidc_multi_factor_unset",
  "too_short",
  "too_long",
  "contains_username",
  "contains_forbidden_word",
  "common",
  "breached",
  "is_temporary_password",
  "out_of_band_only",
  "key_not_current",
  "key_retiring",
  "key_expired",
  "admin_target",
  "scopes_not_subset",
  "expiry_after_parent",
  "lineage_too_deep",
  "permission_not_admin",
  "other_user",
  "target_not_eligible",
  "unknown_operation",
  "not_enabled_user",
  "not_admin",
  "self_delete",
  "single_owner",
  "not_owner",
  "unknown_via",
  "via_with_actor",
  "owner_target",
  "owner_role",
  "last_owner",
  "owner_needs_break_glass",
  "registration_enabled",
  "code_invalid",
  "code_reused",
  "method_locked",
  "current_code_invalid",
  "empty",
  "disallowed_character",
  "label_empty",
  "label_disallowed_character",
  "label_too_long",
  "display_name_disallowed_character",
  "display_name_too_long",
  "log_limit",
  "log_range",
  "log_kind",
  "log_id",
  "malformed",
  "trailing_dot",
  "empty_label",
  "non_ascii",
  "no_origin",
  "insecure_scheme",
  "ip_host",
  "host_not_covered",
  "not_allowlisted",
] as const;

/**
 * Every fixed reason accesshttp answers, as accesshttp.Reasons() lists them. A reason with a
 * dynamic part (provider_error:<code>) is outside the union.
 */
export type AuthReason = (typeof REASONS)[number];

const codeSet: ReadonlySet<string> = new Set(CODES);
const reasonSet: ReadonlySet<string> = new Set(REASONS);

// A server code is lifted only from a real error response; fetch's own codes carry status 0,
// or a 2xx status for "decode", and must never read as a server's.
function fromServer(e: ApiErr): boolean {
  return e.status >= 400 && e.status <= 599;
}

/** Returns undefined for a code outside the union, so a newer server code is never mistaken for a known one. */
export function authCode(e: ApiErr): AuthCode | undefined {
  return fromServer(e) && e.code !== undefined ? knownCode(e.code) : undefined;
}

/** The code when it is in the union, else undefined. @internal */
export function knownCode(c: string): AuthCode | undefined {
  return codeSet.has(c) ? (c as AuthCode) : undefined;
}

/**
 * The error body's non-empty reason, known or not: what a caller tests for presence.
 * @internal
 */
export function errorReason(e: ApiErr): string | undefined {
  if (!fromServer(e) || !isRecord(e.body) || !Object.hasOwn(e.body, "reason")) {
    return undefined;
  }
  const r = e.body["reason"];
  return typeof r === "string" && r !== "" ? r : undefined;
}

/** Returns undefined for a reason outside the union, as authCode does for codes. */
export function authReason(e: ApiErr): AuthReason | undefined {
  const r = errorReason(e);
  return r !== undefined && reasonSet.has(r) ? (r as AuthReason) : undefined;
}

/** What a refused field's range bounds count. */
export type RangeUnit = "value" | "characters" | "bytes" | "items";

const rangeUnits: ReadonlySet<string> = new Set<RangeUnit>([
  "value",
  "characters",
  "bytes",
  "items",
]);

/** The most refused fields one error body carries. */
export const MAX_FIELDS = 100;

/** The bounds a `range` field broke; an absent bound is none. */
export interface RefusedRange {
  readonly min?: number;
  readonly max?: number;
  readonly of: RangeUnit;
}

/** One refused member of a request: its path, the field code saying why and the text to show. */
export interface RefusedField {
  readonly path: string;
  readonly code: string;
  readonly message: string;
  readonly range?: RefusedRange;
}

function hasOnly(v: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(v).every((k) => keys.includes(k));
}

function refusedRange(v: unknown): RefusedRange | null {
  if (
    !isRecord(v) ||
    !hasOnly(v, ["min", "max", "of"]) ||
    typeof v["of"] !== "string" ||
    !rangeUnits.has(v["of"])
  ) {
    return null;
  }
  const bound = (b: unknown): b is number | undefined => b === undefined || Number.isSafeInteger(b);
  const { min, max } = v;
  if (!bound(min) || !bound(max)) {
    return null;
  }
  return {
    ...(min === undefined ? {} : { min }),
    ...(max === undefined ? {} : { max }),
    of: v["of"] as RangeUnit,
  };
}

function refusedField(v: unknown): RefusedField | null {
  if (!isRecord(v) || !hasOnly(v, ["path", "code", "message", "range"])) {
    return null;
  }
  const { path, code, message } = v;
  if (
    typeof path !== "string" ||
    path === "" ||
    typeof code !== "string" ||
    code === "" ||
    typeof message !== "string"
  ) {
    return null;
  }
  if (v["range"] === undefined) {
    return { path, code, message };
  }
  const range = refusedRange(v["range"]);
  return range === null ? null : { path, code, message, range };
}

/**
 * The refused fields of an error body's `fields` member, in order. A body with none, or whose
 * list is not one of at most MAX_FIELDS well-formed items, answers an empty list.
 */
export function refusedFields(body: unknown): readonly RefusedField[] {
  if (!isRecord(body) || !Array.isArray(body["fields"]) || body["fields"].length > MAX_FIELDS) {
    return [];
  }
  const out: RefusedField[] = [];
  for (const item of body["fields"] as readonly unknown[]) {
    const f = refusedField(item);
    if (f === null) {
      return [];
    }
    out.push(f);
  }
  return out;
}

/** The refusal a change of the SSO mode would answer: adminApplySSO answers exactly this. */
export interface ReadinessRefusal {
  readonly code: AuthCode;
  readonly reason?: AuthReason;
}

/** What a change of the SSO mode would do; each count is zero in the direction that does not apply. */
export interface Readiness {
  readonly refusal?: ReadinessRefusal;
  readonly locked_out: number;
  readonly methods_made_dormant: number;
  readonly methods_restored: number;
  readonly temporary_passwords_withdrawn: number;
}
export const parseReadiness: Validator<Readiness> = object({
  refusal: opt(
    object<ReadinessRefusal>({ code: req(oneOf(...CODES)), reason: opt(oneOf(...REASONS)) }),
  ),
  locked_out: req(count),
  methods_made_dormant: req(count),
  methods_restored: req(count),
  temporary_passwords_withdrawn: req(count),
});
