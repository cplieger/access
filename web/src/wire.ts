import { parseInstant } from "@cplieger/httpwire";
import type { AuthErr } from "./transport.js";

/**
 * A validator: reads an untrusted JSON value and returns a fresh, narrowed copy, or undefined
 * when the value is not the type. It never throws.
 */
export type Validator<T> = (value: unknown) => T | undefined;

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
export const TOKEN_PURPOSES = ["setup", "invite", "password_link"] as const;
/** @internal Go's AuthenticatorAttachment constants (WebAuthn L3 §5.4.5). */
export const ATTACHMENTS = ["platform", "cross-platform"] as const;

// An open set (types.go: Method, TokenPurpose): the server may send an app-defined
// value beside Go's constants, so a switch over one needs a default arm.
type Open<L extends readonly string[]> = L[number] | (string & {});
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

/** @internal */
export const req = <V>(check: Validator<V>): Field<V, false> => ({ check, optional: false });
/** @internal */
export const opt = <V>(check: Validator<V>): Field<V, true> => ({ check, optional: true });

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// strict refuses a key the type does not declare, as accesshttp's decoder does; a loose
// object (the browser's WebAuthn options) drops it instead.
/** @internal */
export function object<T>(fields: Fields<NoInfer<T>>, strict = true): Validator<T> {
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
/** @internal */
export function anyOf<T>(...arms: readonly Validator<T>[]): Validator<T> {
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

/** @internal */
export const str: Validator<string> = (v) => (typeof v === "string" ? v : undefined);
/** @internal */
export const bool: Validator<boolean> = (v) => (typeof v === "boolean" ? v : undefined);
/** @internal */
export const int: Validator<number> = (v) =>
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
const method: Validator<Method> = nonEmpty;
const purpose: Validator<TokenPurpose> = nonEmpty;
const ids = list(id);
/** @internal */
export const strings = list(str);

// Requests.

/** setup_choice is passed unchanged to the app's first-owner hook; the server refuses it without one. */
export interface SetupPasswordRequest {
  readonly token?: string;
  readonly username: string;
  readonly password: string;
  readonly setup_choice?: Readonly<Record<string, unknown>>;
}

export interface LoginRequest {
  readonly username: string;
  readonly password: string;
  /** What solving loginTask's task gave, for this one try. */
  readonly solved_task?: string;
}

/**
 * A task that a password sign-in may have to bring the proof of. It is base64url without padding
 * of a ticket of 42 bytes and a target of 16. In the ticket, the cost stands at byte 2 and the
 * number of steps at byte 6, each of 4 bytes and big-endian. The proof is base64url of the ticket
 * and the counter of 4 bytes, below the number of steps, for which PBKDF2 with SHA-256 gives the
 * target: the ticket is the password, the counter and 12 zero bytes are the salt, and the cost is
 * the number of iterations.
 */
export interface LoginTaskResponse {
  readonly task: string;
}
export const parseLoginTaskResponse: Validator<LoginTaskResponse> = object({
  task: req(base64url),
});

/** registerPassword's body: the password is checked against the username too. */
export interface RegisterPasswordRequest {
  readonly username: string;
  readonly password: string;
}

export interface RegisterPasskeyBeginRequest {
  readonly username: string;
}

export interface RedirectRequest {
  readonly redirect?: string;
}

export interface InviteAcceptRequest {
  readonly token: string;
  readonly password: string;
}

export interface ProfileRequest {
  readonly display_name: string;
}

/** The address the user wants to have as their name, or the one they have. */
export interface AddressRequest {
  readonly username: string;
}

/** The six digits from the mail; spaces are taken out. */
export interface AddressCodeRequest {
  readonly code: string;
}

export interface PasswordRequest {
  readonly password: string;
  /** A code of the authenticator app, while methods.step_up_with_code. */
  readonly code?: string;
}

/** current_password is required when the user holds a password. */
export interface PasswordChangeRequest {
  readonly current_password?: string;
  readonly password: string;
  /** Keep the user's API keys and the invites they gave, which end otherwise. */
  readonly keep_keys?: boolean;
}

export interface PasswordRemoveRequest {
  readonly current_password: string;
}

export interface NameRequest {
  readonly name: string;
}

/**
 * rights are what the key may do, at least one and only what its user may do.
 * expires_in_days absent or 0 is a key that never expires.
 */
export interface NewKeyRequest {
  readonly label: string;
  readonly rights: readonly string[];
  readonly expires_in_days?: number;
}

/** The whole new set, at least one and only what its user and the key it was made by may do. */
export interface KeyRightsRequest {
  readonly rights: readonly string[];
}

/** The account is created with no sign-in method; the admin socket issues its temporary password. */
export interface NewUserRequest {
  readonly username: string;
  /** What the user may do, at least one: names of Right. */
  readonly rights: readonly string[];
}

export interface UserUpdateRequest {
  /** The user's rights from now on, whole. */
  readonly rights?: readonly string[];
  readonly enabled?: boolean;
  readonly username?: string;
}

export interface TokenRequest {
  readonly token: string;
}

export interface CodeRequest {
  readonly ticket: string;
  /** Six digits; spaces are ignored. */
  readonly code: string;
}

export interface TicketRequest {
  readonly ticket: string;
}

/** The address, which is the name, of whoever asks for a new password. */
export interface PasswordForgotRequest {
  readonly username: string;
}

/**
 * A set_credential ticket and the password its holder chose. keep_keys keeps the API keys and
 * the invites that otherwise end with the old password after a link by mail (Pending.by_link).
 */
export interface SetPasswordRequest {
  readonly ticket: string;
  readonly password: string;
  readonly keep_keys?: boolean;
}

/** A set_credential ticket; keep_keys is SetPasswordRequest's. */
export interface SetPasskeyBeginRequest {
  readonly ticket: string;
  readonly keep_keys?: boolean;
}

export interface StepUpCodeRequest {
  readonly code: string;
}

export interface TOTPFinishRequest {
  readonly ticket: string;
  /** The new authenticator's code. */
  readonly code: string;
  /** The replaced authenticator's code: required when one is enrolled. */
  readonly current_code?: string;
}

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

/**
 * A current second factor, for a change that needs one while methods.second_factor_held (or,
 * for removeTOTP, methods.totp.usable): a code, or an assertion answering stepUpPasskeyBegin's
 * ceremony.
 */
export type SecondFactorProof =
  { readonly code: string } | { readonly ceremony: string; readonly assertion: AssertionJSON };

/**
 * removeTOTP's and removePasskey's body: at most one proof arm, beside end_other_sessions, which
 * ends every other session of the user in the removal's write.
 */
export type FactorRemovalRequest = (
  | SecondFactorProof
  | { readonly code?: never; readonly ceremony?: never; readonly assertion?: never }
) & { readonly end_other_sessions?: boolean };

/** The confirm start's and the link's body: the attempt oidcPending answered. */
export interface PendingAttemptRequest {
  readonly attempt: string;
}

export interface PendingCreateRequest {
  /** PendingLinkResponse.attempt of the identity the page shows. */
  readonly attempt: string;
  readonly username: string;
}

export interface PendingLinkByAdminRequest {
  /** PendingLinkResponse.attempt of the identity the page shows. */
  readonly attempt: string;
  readonly username: string;
  readonly temporary_password: string;
}

export interface TemporaryPasswordRequest {
  /** Keep the user's API keys, which end otherwise. */
  readonly keep_keys?: boolean;
}

/** A temporary password, shown once: the person enters it at the sign-in and then sets their own. */
export interface TemporaryPasswordResponse {
  readonly temporary_password: string;
  readonly expires_at: string;
}
export const parseTemporaryPasswordResponse: Validator<TemporaryPasswordResponse> = object({
  temporary_password: req(str),
  expires_at: req(time),
});

/** @internal Go's account.InviteMail constants. */
export const INVITE_MAILS = ["waiting", "sent", "failed", "unknown"] as const;
/**
 * How the mail of an invite is doing: "unknown" is one from before the app was started, which may
 * never have gone out. Offer adminSendInvite for "failed" and "unknown".
 */
export type InviteMail = (typeof INVITE_MAILS)[number];

/** A passkey of somebody else, by which they can say which one is lost. */
export interface HeldPasskeyView {
  readonly id: number;
  readonly name: string;
  readonly created_at: string;
  readonly last_used_at?: string;
}

/** What somebody has beside a password, for the admin who helps them after a loss. */
export interface FactorsView {
  readonly totp: boolean;
  readonly recovery_code: boolean;
  readonly passkeys: readonly HeldPasskeyView[];
}
export const parseFactorsView: Validator<FactorsView> = object({
  totp: req(bool),
  recovery_code: req(bool),
  passkeys: req(
    list(
      object<HeldPasskeyView>({
        id: req(id),
        name: req(str),
        created_at: req(time),
        last_used_at: opt(time),
      }),
    ),
  ),
});

/** The browser an admin ends somebody's sign-ins on, by its `BrowserView.id`; without one it is every browser. */
export interface BrowserForgetRequest {
  readonly id?: string;
}

/**
 * What the person has lost. With nothing in it the way back is opened once more for somebody with
 * no_way_in, such as when a mail never came.
 */
export interface LostRequest {
  readonly totp?: boolean;
  readonly recovery_code?: boolean;
  /** IDs of FactorsView. */
  readonly passkeys?: readonly number[];
  /** Keep the person's API keys and the invites they gave, which end otherwise. */
  readonly keep_keys?: boolean;
}

/**
 * How the person gets in again. With mail a link is on its way to their address, and there is
 * nothing to hand over. Without it, show temporary_password once.
 */
export interface WayBackResponse {
  readonly mail?: InviteMail;
  readonly temporary_password?: TemporaryPasswordResponse;
}
export const parseWayBackResponse: Validator<WayBackResponse> = object({
  mail: opt(oneOf(...INVITE_MAILS)),
  temporary_password: opt(parseTemporaryPasswordResponse),
});

export interface OwnerRequest {
  readonly owner: boolean;
}

/** @internal Go's account.SSOModeName constants, in SSOMode order. */
export const SSO_MODES = ["alongside", "for_linked", "only"] as const;
/** How single sign-on sits beside local sign-in for every account but the owners. */
export type SSOMode = (typeof SSO_MODES)[number];
/** @internal */
export const ssoMode = oneOf(...SSO_MODES);

export const REGISTRATION_MODES = ["off", "open", "approval"] as const;
/** Who may create their own account: no one, anyone, or anyone an admin then approves. */
export type RegistrationMode = (typeof REGISTRATION_MODES)[number];

export interface SSORequest {
  readonly mode: SSOMode;
}

/** @internal Go's account.Delivery constants. */
export const INVITE_DELIVERIES = ["link", "mail"] as const;
/** How an invite gets to its person. */
export type InviteDelivery = (typeof INVITE_DELIVERIES)[number];

/** The account the invite names: acceptance takes no username. */
export interface InviteRequest {
  readonly username: string;
  /** What that account may do, at least one: names of Right. */
  readonly rights: readonly string[];
  readonly hours?: number;
  /**
   * "link", as without it: the answer has the token, and whoever gives the invite hands it over.
   * "mail", while me().mail: it goes to the address and the answer's token is empty.
   */
  readonly deliver?: InviteDelivery;
}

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
 * passkeys are offered and admitted over this request's transport, so never on a plain request.
 * https_required lists what HTTPS would add, "password" among it, and https_origin is set only on a
 * plain request whose app set one.
 */
export interface StateResponse {
  readonly setup_required: boolean;
  /** The setup form shows the field for the setup token: this visitor needs one. */
  readonly setup_token_required: boolean;
  /**
   * The accounts came from a backup and nobody has set the app up since: say so, and ask for the
   * address the person had, since whoever sets it up under that one gets what was theirs.
   */
  readonly restored: boolean;
  /**
   * Only an owner may use a password: put the passkey and single sign-on first, and leave the
   * password out of a sign-up and an invitation.
   */
  readonly owner_passwords_only: boolean;
  /** Offer "Forgot your password?" (passwordForgot): the app sends a link by mail now. */
  readonly password_link: boolean;
  /** An app for one person: whoever cannot sign in has no admin to ask. */
  readonly single_user: boolean;
  /** Fetch a task (loginTask) and solve it while the person types: a password needs its proof. */
  readonly login_task: boolean;
  readonly passkeys: boolean;
  /** Show the passkey button: a passkey works on this page and somebody in the app has one. */
  readonly passkey_login: boolean;
  /**
   * The single sign-on provider's display name, present whenever the app wires single sign-on
   * and its provider is built, on any transport. Its button shows only while https_required does
   * not list "oidc"; with the name absent, copy says "single sign-on".
   */
  readonly oidc_provider?: string;
  /**
   * The name of a provider that is set up and cannot be reached now: say so where its button would
   * be. The app tries again by itself.
   */
  readonly oidc_unreachable?: string;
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
  setup_token_required: req(bool),
  restored: req(bool),
  owner_passwords_only: req(bool),
  password_link: req(bool),
  single_user: req(bool),
  login_task: req(bool),
  passkeys: req(bool),
  passkey_login: req(bool),
  oidc_provider: opt(nonEmpty),
  oidc_unreachable: opt(nonEmpty),
  secure: req(bool),
  https_required: req(list(oneOf(...HTTPS_FEATURES))),
  https_origin: opt(str),
  password_length: req(object<PasswordLengthView>({ min: req(count), max: req(count) })),
  sso: req(ssoMode),
  totp: req(bool),
  registration: req(oneOf(...REGISTRATION_MODES)),
});

/** One line of the app's list of what people and API keys may do, as a form shows it. */
export interface Right {
  readonly name: string;
  readonly label: string;
  /** One sentence on what the right lets a person do. */
  readonly allows: string;
  /** Whoever has it can in effect do everything the app can: a form warns about it. */
  readonly warning?: boolean;
  /** It is ticked on an API key and never on a person: leave it out of a form for people. */
  readonly keys_only?: boolean;
}
export const parseRight: Validator<Right> = object({
  name: req(nonEmpty),
  label: req(str),
  allows: req(str),
  warning: opt(bool),
  keys_only: opt(bool),
});

/**
 * A right a user or a key was given, and whether it counts now: a key's counts only while its
 * user has it too, and one the app no longer lists counts for nobody.
 */
export interface RightView {
  readonly name: string;
  readonly counts: boolean;
}
const rightViews = list(object<RightView>({ name: req(nonEmpty), counts: req(bool) }));

/** A listed user's live temporary password. */
export interface TemporaryPasswordView {
  readonly expires_at: string;
}
export const parseTemporaryPasswordView: Validator<TemporaryPasswordView> = object({
  expires_at: req(time),
});

/** Tries with one method that failed in a row, from browsers the account does not know. */
export interface FailedTriesView {
  readonly method: Method;
  readonly count: number;
  readonly locked: boolean;
  /**
   * Until when a password is not looked at on a browser the account does not know, since too many
   * were wrong. A right one is answered there like a wrong one.
   */
  readonly wait_until?: string;
  /** When the last one was; absent for a count of 0. */
  readonly last_at?: string;
}
export const parseFailedTriesView: Validator<FailedTriesView> = object({
  method: req(method),
  count: req(count),
  locked: req(bool),
  wait_until: opt(time),
  last_at: opt(time),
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
  /**
   * Nothing to sign in with: say so, and offer adminRemoveFactors with nothing lost, which opens the
   * way back once more. link_mail is how the mail with the link of the last time is doing.
   */
  readonly no_way_in: boolean;
  readonly link_mail?: InviteMail;
  /** Wrong passwords in a row on browsers the account does not know; absent for none. */
  readonly password_tries?: FailedTriesView;
  /** The rights come from the identity provider: an in-app change lasts until the next sign-in. */
  readonly rights_from_provider: boolean;
  /** A registration no admin has approved: "Approve" enables the user, "Delete" deletes it. */
  readonly waiting_approval: boolean;
  /**
   * Why the login service lets the user in no more: it refused them, the app's rule on who may
   * come in does, or it has not answered for a week. Their API keys and invitations rest until they
   * sign in through it again. Absent while they do not rest.
   */
  readonly away?: Away;
}
/** The reasons of UserMethodsView.away. */
export const AWAY = ["refused", "not_admitted", "unreachable"] as const;
export type Away = (typeof AWAY)[number];
export const parseUserMethodsView: Validator<UserMethodsView> = object({
  password: req(bool),
  passkey_count: req(count),
  totp: req(bool),
  temporary_password: opt(parseTemporaryPasswordView),
  local_methods_dormant: req(bool),
  no_way_in: req(bool),
  link_mail: opt(oneOf(...INVITE_MAILS)),
  password_tries: opt(parseFailedTriesView),
  rights_from_provider: req(bool),
  waiting_approval: req(bool),
  away: opt(oneOf(...AWAY)),
});

/**
 * One step of made_by, by its number: a user, or a key of the user in the step before it. name is
 * the username or the key's label when the account was made, for a step that is gone since.
 */
export interface MakerView {
  readonly user?: number;
  readonly key?: number;
  readonly name?: string;
}
export const parseMakerView: Validator<MakerView> = object({
  user: opt(id),
  key: opt(id),
  name: opt(str),
});

/** What to delete, all of it or nothing: users, and keys with every key below them. */
export interface DeleteRequest {
  readonly users?: readonly number[];
  readonly keys?: readonly number[];
  /**
   * Everybody below them is listed too. While somebody is not, who joined since you looked, the
   * answer is auth_tree_changed and nothing is deleted: read the lists again and ask again.
   */
  readonly whole?: boolean;
}

/** What was deleted: the users, and the listed keys with those below them. */
export interface DeletedResponse {
  readonly users: readonly number[];
  readonly keys: readonly number[];
}
export const parseDeletedResponse: Validator<DeletedResponse> = object({
  users: req(ids),
  keys: req(ids),
});

/**
 * made_by, methods and self are set on the admin list only. address_confirmed is
 * true once the user proved that mail to their username reaches them.
 */
export interface UserView {
  readonly id: number;
  readonly username: string;
  readonly display_name?: string;
  readonly address_confirmed: boolean;
  readonly rights: readonly RightView[];
  readonly enabled: boolean;
  readonly oidc_linked: boolean;
  /**
   * What the login service called the linked account last; absent when it gave no name. Show it as
   * plain text: a person can choose the name another has there.
   */
  readonly oidc_name?: string;
  readonly owner: boolean;
  /** The caller's own row. */
  readonly self?: boolean;
  readonly created_at: string;
  readonly updated_at: string;
  /** The way the user came: from the first to the one who made or invited them (belowUser). */
  readonly made_by?: readonly MakerView[];
  readonly methods?: UserMethodsView;
}
export const parseUserView: Validator<UserView> = object({
  id: req(id),
  username: req(str),
  display_name: opt(str),
  address_confirmed: req(bool),
  rights: req(rightViews),
  enabled: req(bool),
  oidc_linked: req(bool),
  oidc_name: opt(str),
  owner: req(bool),
  self: opt(bool),
  created_at: req(time),
  updated_at: req(time),
  made_by: opt(list(parseMakerView)),
  methods: opt(parseUserMethodsView),
});

/** The signed-in user's own account; what an admin sees of a user beside it is UserView's. */
export interface AccountView {
  readonly id: number;
  readonly username: string;
  readonly display_name?: string;
  readonly address_confirmed: boolean;
  readonly rights: readonly RightView[];
  readonly oidc_linked: boolean;
  /**
   * What the login service called the linked account last; absent when it gave no name. Show it as
   * plain text: a person can choose the name another has there.
   */
  readonly oidc_name?: string;
  readonly owner: boolean;
  readonly created_at: string;
}
export const parseAccountView: Validator<AccountView> = object({
  id: req(id),
  username: req(str),
  display_name: opt(str),
  address_confirmed: req(bool),
  rights: req(rightViews),
  oidc_linked: req(bool),
  oidc_name: opt(str),
  owner: req(bool),
  created_at: req(time),
});

/** A new session and whose it is. */
export interface SignedInResponse {
  readonly user: AccountView;
  readonly session_id: string;
}
export const parseSignedInResponse: Validator<SignedInResponse> = object({
  user: req(parseAccountView),
  session_id: req(str),
});

/** A sign-in with a passkey. */
export interface PasskeySignedInResponse extends SignedInResponse {
  /** The passkey may have been copied: tell the person, and that they can remove it. */
  readonly clone_warning?: boolean;
}
export const parsePasskeySignedInResponse: Validator<PasskeySignedInResponse> = object({
  user: req(parseAccountView),
  session_id: req(str),
  clone_warning: opt(bool),
});

/** A sign-in that bound a second factor on its way. */
export interface EnrolledResponse extends SignedInResponse {
  /** The recovery code the binding issued: show it once. */
  readonly recovery_code?: string;
}
export const parseEnrolledResponse: Validator<EnrolledResponse> = object({
  user: req(parseAccountView),
  session_id: req(str),
  recovery_code: opt(str),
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
  /** Set while a link by mail is what goes on (loginLink). */
  readonly by_link?: PendingByLink;
}

/**
 * Whose new password the page asks for, which a password manager needs beside the field, and how
 * many API keys and invites end with the old one unless the person keeps them (keep_keys). Both
 * are counted at set_credential, once the second factor is passed, and 0 before it.
 */
export interface PendingByLink {
  readonly username: string;
  readonly api_keys: number;
  readonly invites: number;
}
export const parsePending: Validator<Pending> = object({
  ticket: req(str),
  next: req(oneOf(...NEXT_STEPS)),
  methods: req(list(oneOf(...PENDING_METHODS))),
  recovered: opt(bool),
  by_link: opt(
    object<PendingByLink>({ username: req(str), api_keys: req(count), invites: req(count) }),
  ),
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

/** loginSecondPasskeyFinish's answer: a passkey as the second factor. */
export type PasskeyStepOutcome =
  { readonly signed_in: PasskeySignedInResponse } | { readonly pending: Pending };
export const parsePasskeyStepOutcome: Validator<PasskeyStepOutcome> = anyOf<PasskeyStepOutcome>(
  object<{ readonly signed_in: PasskeySignedInResponse }>({
    signed_in: req(parsePasskeySignedInResponse),
  }),
  pendingArm,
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
  | { readonly signed_in: EnrolledResponse }
  | { readonly credential_set: CredentialSetResponse }
  | WaitingApproval;
export const parseEnrolmentOutcome: Validator<EnrolmentOutcome> = anyOf<EnrolmentOutcome>(
  object<{ readonly signed_in: EnrolledResponse }>({ signed_in: req(parseEnrolledResponse) }),
  credentialSetArm,
  object<WaitingApproval>({ waiting_approval: req(waitingApproval), recovery_code: opt(str) }),
);

/** registerPassword's answer; its waiting answer never carries a recovery code. */
export type RegistrationOutcome =
  | { readonly signed_in: SignedInResponse }
  | { readonly pending: Pending }
  | { readonly waiting_approval: true };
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
  /** What the provider sent as the name: its verified address, else its name for the person. For display only. */
  readonly username_hint?: string;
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
  can_create: req(bool),
  suggested_username: opt(str),
  fresh: req(bool),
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
  /** The user holds a recovery code: offer regenerateRecoveryCode. */
  readonly recovery_code: boolean;
  /** Adding or removing a passkey needs a current second factor. */
  readonly second_factor_held: boolean;
  /** stepUpPassword takes the password with a code beside it: a full step-up. */
  readonly step_up_with_code: boolean;
  /** What step-up may offer: each method the account can step up with now. */
  readonly step_up: readonly Method[];
  readonly totp: TOTPView;
  /** The methods locked for browsers the account does not know. */
  readonly locks: readonly Method[];
}
export const parseMethodsView: Validator<MethodsView> = object({
  password: req(bool),
  passkey_count: req(count),
  oidc_linked: req(bool),
  oidc_available: req(bool),
  passkeys_available: req(bool),
  recovery_code: req(bool),
  second_factor_held: req(bool),
  step_up_with_code: req(bool),
  step_up: req(list(method)),
  totp: req(parseTOTPView),
  locks: req(list(method)),
});

export interface CurrentSessionView {
  readonly id: string;
  readonly method: Method;
  /** Absent when the identity provider stated no sign-in time: not recent. */
  readonly auth_time?: string;
  /** The last step-up, an authenticator-app code's included; auth_time is the last full sign-in. */
  readonly step_up_time?: string;
  readonly idle_deadline: string;
  /** Absent for a session with no fixed end. */
  readonly absolute_deadline?: string;
  readonly trusted_device: boolean;
}
export const parseCurrentSessionView: Validator<CurrentSessionView> = object({
  id: req(str),
  method: req(method),
  auth_time: opt(time),
  step_up_time: opt(time),
  idle_deadline: req(time),
  absolute_deadline: opt(time),
  trusted_device: req(bool),
});

export interface MeResponse {
  readonly user: AccountView;
  readonly methods: MethodsView;
  readonly can_link_oidc: boolean;
  /**
   * Single sign-on is this user's only way in, by the SSO mode or because the account is managed at
   * the provider: leave out the password, the passkeys and the authenticator app.
   */
  readonly sso_only: boolean;
  readonly owner: boolean;
  /** The Policy admits one account: hide what cannot apply. */
  readonly single_user: boolean;
  /** The app sends mail with links into it now: an invite can go by mail. */
  readonly mail: boolean;
  readonly session: CurrentSessionView;
  /** Digits are on their way to an address (addressBegin): show the field for them. */
  readonly address_waiting?: AddressWaitingView;
}

/** An address that digits are on their way to, asked for in this session. */
export interface AddressWaitingView {
  readonly username: string;
  readonly ends_at: string;
  /** New digits can be asked for from then on. */
  readonly again_at: string;
  /** How many wrong tries are left before the digits end. */
  readonly tries_left: number;
  /** The mail never reached the address: say so, and offer to correct it. */
  readonly failed: boolean;
}
export const parseMeResponse: Validator<MeResponse> = object({
  user: req(parseAccountView),
  methods: req(parseMethodsView),
  can_link_oidc: req(bool),
  sso_only: req(bool),
  owner: req(bool),
  single_user: req(bool),
  mail: req(bool),
  session: req(parseCurrentSessionView),
  address_waiting: opt(
    object<AddressWaitingView>({
      username: req(str),
      ends_at: req(time),
      again_at: req(time),
      tries_left: req(count),
      failed: req(bool),
    }),
  ),
});

/** The cookie is HttpOnly, so this alone says what came. */
export interface SessionRenewedResponse {
  /** Another cookie came. The next request brings it, and the one before ends a minute later. */
  readonly renewed: boolean;
  /** How long until another question can bring one. */
  readonly next_ms: number;
}
export const parseSessionRenewedResponse: Validator<SessionRenewedResponse> = object({
  renewed: req(bool),
  next_ms: req(int),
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
  /** Absent for a session with no fixed end. */
  readonly absolute_deadline?: string;
  readonly current: boolean;
  /** The person ticked "This is a trusted device" at the sign-in. */
  readonly trusted_device: boolean;
  /**
   * The browser it was signed in on. browsers() has none with this id once the account knows that
   * browser no more.
   */
  readonly browser_id?: string;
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
  absolute_deadline: opt(time),
  current: req(bool),
  trusted_device: req(bool),
  browser_id: opt(str),
});

/** A browser the account knows, since its person has signed in on it. */
export interface BrowserView {
  readonly id: string;
  readonly user_agent?: string;
  /** Where its last sign-in came from. */
  readonly last_ip?: string;
  readonly first_used: string;
  /** The last completed sign-in or step-up on it. */
  readonly last_used: string;
  readonly signed_in: boolean;
  readonly current: boolean;
}
export const parseBrowserView: Validator<BrowserView> = object({
  id: req(str),
  user_agent: opt(str),
  last_ip: opt(str),
  first_used: req(time),
  last_used: req(time),
  signed_in: req(bool),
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
  readonly rights: readonly RightView[];
  /** The key's ancestor path, root first and its own ID last. */
  readonly lineage_ids: readonly number[];
  readonly created_at: string;
  readonly expires_at?: string;
  readonly last_used_at?: string;
  readonly previous_until?: string;
  readonly parent_key_id?: number;
  /** Switched off by itself, until resumeKey. */
  readonly paused: boolean;
  /** Off because a key above it is: resume that one. */
  readonly paused_above: boolean;
}
export const parseKeyView: Validator<KeyView> = object({
  id: req(id),
  user_id: req(id),
  username: opt(str),
  label: req(str),
  prefix: req(str),
  suffix: req(str),
  rights: req(rightViews),
  lineage_ids: req(ids),
  created_at: req(time),
  expires_at: opt(time),
  last_used_at: opt(time),
  previous_until: opt(time),
  parent_key_id: opt(id),
  paused: req(bool),
  paused_above: req(bool),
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

/** token is the plaintext, shown once, and empty for an invite that went by mail. */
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
  /** An invite's: what its account may do. */
  readonly rights?: readonly string[];
  /** An invite's: the account it creates. */
  readonly username?: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly issued_by_key?: number;
  /** The user who issued it, or whose key did. */
  readonly issued_by_user?: number;
  readonly issuer_lineage?: readonly number[];
  /** An invite's that went by mail. */
  readonly mail?: InviteMail;
}
export const parseTokenView: Validator<TokenView> = object({
  id: req(str),
  purpose: req(purpose),
  rights: opt(strings),
  username: opt(str),
  created_at: req(time),
  expires_at: req(time),
  issued_by_key: opt(id),
  issued_by_user: opt(id),
  issuer_lineage: opt(ids),
  mail: opt(oneOf(...INVITE_MAILS)),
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
  { kind: "key_rights_changed", audience: "own" },
  { kind: "key_paused", audience: "own" },
  { kind: "key_resumed", audience: "own" },
  { kind: "stepped_up", audience: "own" },
  { kind: "user_disabled", audience: "accounts" },
  { kind: "user_enabled", audience: "accounts" },
  { kind: "user_deleted", audience: "accounts" },
  { kind: "rights_changed", audience: "accounts" },
  { kind: "user_renamed", audience: "accounts" },
  { kind: "address_confirmed", audience: "own" },
  { kind: "user_created", audience: "accounts" },
  { kind: "invite_issued", audience: "accounts" },
  { kind: "invite_revoked", audience: "accounts" },
  { kind: "method_locked", audience: "accounts" },
  { kind: "password_attacked", audience: "own" },
  { kind: "method_reenabled", audience: "accounts" },
  { kind: "browser_forgotten", audience: "own" },
  { kind: "provider_withdrew", audience: "own" },
  { kind: "owner_set", audience: "accounts" },
  { kind: "owner_removed", audience: "accounts" },
  { kind: "sso_mode_changed", audience: "accounts" },
  { kind: "temporary_password_withdrawn", audience: "accounts" },
  { kind: "temporary_password_set", audience: "accounts" },
  { kind: "temporary_password_used", audience: "own" },
  { kind: "password_link_sent", audience: "own" },
  { kind: "password_link_used", audience: "own" },
  { kind: "oidc_not_admitted", audience: "accounts" },
  { kind: "rights_synced", audience: "accounts" },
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
  { kind: "accounts_restored", audience: "accounts" },
  { kind: "accounts_reset", audience: "accounts" },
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
  "authLoginTask.failure",
  "authLoginTask.rate_limited",
  "login.failure",
  "login.rate_limited",
  "login.success",
  "login.pending",
  "login.credential_set",
  "authLoginSecondPasskeyBegin.failure",
  "authLoginSecondPasskeyBegin.rate_limited",
  "authPasswordForgot.failure",
  "authPasswordForgot.rate_limited",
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
  "authAddressBegin.failure",
  "authAddressBegin.rate_limited",
  "authAddressFinish.failure",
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
  "authSessionRenew.failure",
  "authSessionPresent.failure",
  "authSessionsRevokeOthers.failure",
  "authBrowsers.failure",
  "authBrowserForget.failure",
  "authBrowsersForgetOthers.failure",
  "authActivity.failure",
  "authKeys.failure",
  "authKeyCreate.failure",
  "authKeySelf.failure",
  "authKeyRename.failure",
  "authKeyRights.failure",
  "authKeyPause.failure",
  "authKeyResume.failure",
  "authKeyRotate.failure",
  "authKeyRevoke.failure",
  "authRights.failure",
  "authAdminUsers.failure",
  "authAdminUserCreate.failure",
  "authAdminUserUpdate.failure",
  "authAdminOwner.failure",
  "authAdminTemporaryPassword.failure",
  "authAdminUserFactors.failure",
  "authAdminFactorsRemove.failure",
  "authAdminUserBrowsers.failure",
  "authAdminUserBrowsersForget.failure",
  "authAdminSSOReadiness.failure",
  "authAdminSSOApply.failure",
  "authAdminUsersDelete.failure",
  "authAdminOIDCUnlink.failure",
  "authAdminInvite.failure",
  "authAdminInvite.rate_limited",
  "authAdminKeys.failure",
  "authAdminKeyRevoke.failure",
  "authAdminInviteRevoke.failure",
  "authAdminInviteSend.failure",
  "authAdminInviteSend.rate_limited",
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
  /** What this user was called when the entry was written. */
  readonly username?: string;
}
export const parseLogActorView: Validator<LogActorView> = object({
  user_id: opt(id),
  session_id: opt(str),
  key_id: opt(id),
  out_of_band: opt(str),
  label: opt(str),
  user_agent: opt(str),
  key_suffix: opt(str),
  username: opt(str),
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
  /** What the user was called at `at`; absent for an entry about nobody. */
  readonly username?: string;
  /** At `user_renamed`, the name until then. */
  readonly former_name?: string;
  readonly actor: LogActorView;
  readonly ip?: string;
  readonly session_ids?: readonly string[];
  /**
   * The browser of a signed_in, stepped_up or browser_forgotten entry, as in BrowserView. new_browser
   * is true where the account did not know it before.
   */
  readonly browser_id?: string;
  readonly new_browser?: boolean;
  readonly key_id?: number;
  readonly passkey_id?: number;
  /** An sso_mode_changed entry's new and old mode. */
  readonly sso_mode?: SSOMode;
  readonly previous_sso_mode?: SSOMode;
  readonly method?: Method;
  /** The rights the change gave and took. */
  readonly added?: readonly string[];
  readonly removed?: readonly string[];
  readonly detail?: string;
}
export const parseLogEntryView: Validator<LogEntryView> = object({
  seq: req(id),
  at: req(time),
  occurred_at: req(time),
  class: req(logClass),
  kind: req(nonEmpty),
  user_id: opt(id),
  username: opt(str),
  former_name: opt(str),
  actor: req(parseLogActorView),
  ip: opt(str),
  session_ids: opt(strings),
  browser_id: opt(str),
  new_browser: opt(bool),
  key_id: opt(id),
  passkey_id: opt(id),
  sso_mode: opt(ssoMode),
  previous_sso_mode: opt(ssoMode),
  method: opt(method),
  added: opt(strings),
  removed: opt(strings),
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

export const ACTIVITY_BYS = ["self", "key", "admin", "server"] as const;
/**
 * Who made an entry of the person's own log: "self", "key" (an API key of theirs), "admin"
 * (somebody else) or "server" (a command on the server). Absent where nobody was signed in yet, and
 * for what the app did by itself.
 */
export type ActivityBy = (typeof ACTIVITY_BYS)[number];
const activityBy = oneOf(...ACTIVITY_BYS);

/**
 * One entry about the caller's own account. ip, label, user_agent, key_suffix and detail are of
 * whoever acted, and absent for "admin" and "server".
 */
export interface ActivityEntryView {
  readonly seq: number;
  readonly at: string;
  readonly occurred_at: string;
  readonly kind: string;
  readonly by?: ActivityBy;
  readonly ip?: string;
  readonly label?: string;
  readonly user_agent?: string;
  readonly key_suffix?: string;
  readonly detail?: string;
  /** At `user_renamed`, the name until then. */
  readonly former_name?: string;
  readonly method?: Method;
  /** The rights the change gave and took. */
  readonly added?: readonly string[];
  readonly removed?: readonly string[];
  readonly session_ids?: readonly string[];
  /** As in LogEntryView. */
  readonly browser_id?: string;
  readonly new_browser?: boolean;
  readonly key_id?: number;
  readonly passkey_id?: number;
}
export const parseActivityEntryView: Validator<ActivityEntryView> = object({
  seq: req(id),
  at: req(time),
  occurred_at: req(time),
  kind: req(nonEmpty),
  by: opt(activityBy),
  ip: opt(str),
  label: opt(str),
  user_agent: opt(str),
  key_suffix: opt(str),
  detail: opt(str),
  former_name: opt(str),
  method: opt(method),
  added: opt(strings),
  removed: opt(strings),
  session_ids: opt(strings),
  browser_id: opt(str),
  new_browser: opt(bool),
  key_id: opt(id),
  passkey_id: opt(id),
});

/** A page of what happened on the account. No entry holds a wrong password: failed_tries counts. */
export interface ActivityView {
  readonly entries: readonly ActivityEntryView[];
  readonly failed_tries: readonly FailedTriesView[];
}
export const parseActivityView: Validator<ActivityView> = object({
  entries: req(list(parseActivityEntryView)),
  failed_tries: req(list(parseFailedTriesView)),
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
  "auth_right_required",
  "auth_key_required",
  "auth_https_required",
  "auth_forbidden",
  "rate_limited",
  "auth_task_required",
  "held_limit",
  "auth_busy",
  "mail_busy",
  "mail_off",
  "accounts_unavailable",
  "auth_mixed_credentials",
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
  "auth_password_owner_only",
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
  "auth_tree_changed",
  "auth_already_linked",
  "auth_cross_origin",
  "auth_duplicate_credential",
  "auth_unknown_right",
  "auth_passkeys_unavailable",
  "auth_origin_refused",
  "auth_ceremony_invalid",
  "auth_not_discoverable",
  "auth_unknown_credential",
  "auth_assertion_failed",
  "auth_registration_failed",
  "auth_oidc_unavailable",
  "auth_oidc_provider_unavailable",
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
  "no_rights",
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
  "full_sign_in",
  "old_cookie",
  "key_manages",
  "secret_in_clear",
  "too_short",
  "too_long",
  "contains_username",
  "contains_forbidden_word",
  "common",
  "breached",
  "is_temporary_password",
  "unchanged",
  "out_of_band_only",
  "key_not_current",
  "key_retiring",
  "key_expired",
  "admin_target",
  "right_required",
  "right_not_held",
  "expiry_after_parent",
  "lineage_too_deep",
  "other_user",
  "target_not_eligible",
  "unknown_operation",
  "not_enabled_user",
  "link_only",
  "self_delete",
  "single_owner",
  "not_owner",
  "unknown_via",
  "via_with_actor",
  "owner_target",
  "owner_rights",
  "last_owner",
  "owner_alone",
  "owner_needs_break_glass",
  "registration_enabled",
  "code_invalid",
  "code_reused",
  "method_locked",
  "current_code_invalid",
  "code_expired",
  "empty",
  "disallowed_character",
  "not_an_address",
  "label_empty",
  "label_disallowed_character",
  "label_too_long",
  "display_name_disallowed_character",
  "display_name_too_long",
  "log_limit",
  "log_range",
  "log_kind",
  "log_id",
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

/** The codes that mean the caller is no longer signed in: reactive's `authLostCodes` takes this list. */
export const AUTH_LOST_CODES = [
  "auth_required",
  "auth_session_expired",
  "auth_key_invalid",
] as const satisfies readonly AuthCode[];

const codeSet: ReadonlySet<string> = new Set(CODES);
const reasonSet: ReadonlySet<string> = new Set(REASONS);

// A server code is lifted only from a real error response; fetch's own codes carry status 0,
// or a 2xx status for "decode", and must never read as a server's.
function fromServer(e: AuthErr): boolean {
  return e.status >= 400 && e.status <= 599;
}

/** Returns undefined for a code outside the union, so a newer server code is never mistaken for a known one. */
export function authCode(e: AuthErr): AuthCode | undefined {
  return fromServer(e) && e.code !== undefined ? knownCode(e.code) : undefined;
}

/** The code when it is in the union, else undefined. @internal */
export function knownCode(c: string): AuthCode | undefined {
  return codeSet.has(c) ? (c as AuthCode) : undefined;
}

/**
 * The refusal's non-empty reason, known or not: what a caller tests for presence.
 * @internal
 */
export function errorReason(e: AuthErr): string | undefined {
  return fromServer(e) && e.reason !== undefined && e.reason !== "" ? e.reason : undefined;
}

/** Returns undefined for a reason outside the union, as authCode does for codes. */
export function authReason(e: AuthErr): AuthReason | undefined {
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
  if (!bound(min) || !bound(max) || (min !== undefined && max !== undefined && min > max)) {
    return null;
  }
  return {
    ...(min === undefined ? {} : { min }),
    ...(max === undefined ? {} : { max }),
    of: v["of"] as RangeUnit,
  };
}

// errcode's Field.Valid grammar: a code of a-z, 0-9 and "_"; a path of member segments joined
// by ".", each an ASCII letter then letters, digits and "_", each followed by any elements
// "[...]" of 1 to 128 bytes of well-formed UTF-8 holding no "[", "]", "/" or control character.
const FIELD_CODE = /^[a-z0-9_]+$/;
const MEMBER = /^[A-Za-z][A-Za-z0-9_]*/;
const MAX_ELEMENT_BYTES = 128;
// eslint-disable-next-line no-control-regex -- the control characters are what it refuses
const ELEMENT_REFUSED = /[[\]/\u0000-\u001f\u007f-\u009f]/;

function validElement(el: string): boolean {
  if (ELEMENT_REFUSED.test(el) || !el.isWellFormed()) {
    return false;
  }
  const n = new TextEncoder().encode(el).length;
  return n >= 1 && n <= MAX_ELEMENT_BYTES;
}

function validPath(p: string): boolean {
  let i = 0;
  for (;;) {
    const m = MEMBER.exec(p.slice(i));
    if (m === null) {
      return false;
    }
    i += m[0].length;
    while (p[i] === "[") {
      const end = p.indexOf("]", i + 1);
      if (end < 0 || !validElement(p.slice(i + 1, end))) {
        return false;
      }
      i = end + 1;
    }
    if (i === p.length) {
      return true;
    }
    if (p[i] !== ".") {
      return false;
    }
    i++;
  }
}

function refusedField(v: unknown): RefusedField | null {
  if (!isRecord(v) || !hasOnly(v, ["path", "code", "message", "range"])) {
    return null;
  }
  const { path, code, message } = v;
  if (
    typeof path !== "string" ||
    !validPath(path) ||
    typeof code !== "string" ||
    !FIELD_CODE.test(code) ||
    typeof message !== "string"
  ) {
    return null;
  }
  if (v["range"] === undefined) {
    return { path, code, message };
  }
  if (code !== "range") {
    return null;
  }
  const range = refusedRange(v["range"]);
  return range === null ? null : { path, code, message, range };
}

/**
 * The refused fields of an error body's `fields` member, in order. A body with none, or whose
 * list is not one of at most MAX_FIELDS items errcode's `Field.Valid` accepts (a range only on a
 * `range` code, its bounds in order), answers an empty list.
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
