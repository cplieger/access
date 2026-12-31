/// <reference types="vite/client" />
import {
  parseCeremonyResponse,
  parseKeyCreatedResponse,
  parseKeyView,
  parseRegistrationOutcome,
  parseMeResponse,
  parseSessionRenewedResponse,
  parseOIDCStartResponse,
  parseReadiness,
  parsePasskeyView,
  parsePendingLinkResponse,
  parseSecurityLogView,
  parseActivityView,
  parseBrowserView,
  parseSessionView,
  parseSignInOutcome,
  parsePasskeySignedInResponse,
  parsePasskeyStepOutcome,
  parseSignedInResponse,
  parseStateResponse,
  parseTOTPBeginResponse,
  parsePendingTOTPBeginResponse,
  parseEnrolmentOutcome,
  parseRecoveryCodeIssuedResponse,
  parseRecoveryCodeResponse,
  parsePasskeyRegisteredResponse,
  parseLoginTaskResponse,
  parseTokenResponse,
  parsePasskeyEndpointsResponse,
  parseTokenView,
  parseRight,
  parseTemporaryPasswordResponse,
  parseFactorsView,
  parseWayBackResponse,
  parseDeletedResponse,
  parseUserView,
  parseWebAuthnSignals,
} from "../wire.js";
import type { Validator } from "../wire.js";
import {
  INVITE_DELIVERIES,
  object,
  req,
  opt,
  str,
  bool,
  int,
  strings as stringList,
  anyOf,
  ssoMode,
} from "../wire.js";
import type {
  AssertionJSON,
  AttestationJSON,
  CodeRequest,
  FactorRemovalRequest,
  InviteAcceptRequest,
  InviteRequest,
  LoginRequest,
  NameRequest,
  KeyRightsRequest,
  NewKeyRequest,
  NewUserRequest,
  DeleteRequest,
  OwnerRequest,
  TemporaryPasswordRequest,
  PasswordChangeRequest,
  PasswordRemoveRequest,
  PasswordRequest,
  PendingAttemptRequest,
  PendingCreateRequest,
  PendingLinkByAdminRequest,
  AddressCodeRequest,
  AddressRequest,
  BrowserForgetRequest,
  LostRequest,
  ProfileRequest,
  RedirectRequest,
  RegisterPasskeyBeginRequest,
  RegisterPasswordRequest,
  SSORequest,
  SecondFactorProof,
  PasswordForgotRequest,
  SetPasskeyBeginRequest,
  SetPasswordRequest,
  SetupPasswordRequest,
  StepUpCodeRequest,
  TOTPFinishRequest,
  TicketRequest,
  TokenRequest,
  UserUpdateRequest,
} from "../wire.js";

// The request validators: the client sends typed requests, so only the tests read one.
const jsonObject: Validator<Readonly<Record<string, unknown>>> = (v) =>
  typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
const parseSetupPasswordRequest: Validator<SetupPasswordRequest> = object({
  token: opt(str),
  username: req(str),
  password: req(str),
  setup_choice: opt(jsonObject),
});

const parseLoginRequest: Validator<LoginRequest> = object({
  username: req(str),
  password: req(str),
  solved_task: opt(str),
});

const parseRegisterPasswordRequest: Validator<RegisterPasswordRequest> = object({
  username: req(str),
  password: req(str),
});

const parseRegisterPasskeyBeginRequest: Validator<RegisterPasskeyBeginRequest> = object({
  username: req(str),
});

const parseRedirectRequest: Validator<RedirectRequest> = object({ redirect: opt(str) });

const parseInviteAcceptRequest: Validator<InviteAcceptRequest> = object({
  token: req(str),
  password: req(str),
});

const numberList: Validator<readonly number[]> = (v) =>
  Array.isArray(v) && v.every((n) => Number.isSafeInteger(n) && (n as number) > 0)
    ? [...(v as number[])]
    : undefined;
const parseBrowserForgetRequest: Validator<BrowserForgetRequest> = object({ id: opt(str) });
const parseLostRequest: Validator<LostRequest> = object({
  totp: opt(bool),
  recovery_code: opt(bool),
  passkeys: opt(numberList),
  keep_keys: opt(bool),
});

const parseAddressRequest: Validator<AddressRequest> = object({ username: req(str) });

const parseAddressCodeRequest: Validator<AddressCodeRequest> = object({ code: req(str) });

const parseProfileRequest: Validator<ProfileRequest> = object({ display_name: req(str) });

const parsePasswordRequest: Validator<PasswordRequest> = object({
  password: req(str),
  code: opt(str),
});

const parsePasswordChangeRequest: Validator<PasswordChangeRequest> = object({
  current_password: opt(str),
  password: req(str),
  keep_keys: opt(bool),
});

const parsePasswordRemoveRequest: Validator<PasswordRemoveRequest> = object({
  current_password: req(str),
});

const parseNameRequest: Validator<NameRequest> = object({ name: req(str) });

const parseKeyRightsRequest: Validator<KeyRightsRequest> = object({ rights: req(stringList) });

const parseNewKeyRequest: Validator<NewKeyRequest> = object({
  label: req(str),
  rights: req(stringList),
  expires_in_days: opt(int),
});

const parseNewUserRequest: Validator<NewUserRequest> = object({
  username: req(str),
  rights: req(stringList),
});

const parseUserUpdateRequest: Validator<UserUpdateRequest> = object({
  rights: opt(stringList),
  enabled: opt(bool),
  username: opt(str),
});

const parseDeleteRequest: Validator<DeleteRequest> = object({
  users: opt(numberList),
  keys: opt(numberList),
  whole: opt(bool),
});

const parseTokenRequest: Validator<TokenRequest> = object({ token: req(str) });

const parseCodeRequest: Validator<CodeRequest> = object({
  ticket: req(str),
  code: req(str),
});

const parseTicketRequest: Validator<TicketRequest> = object({ ticket: req(str) });

const parsePasswordForgotRequest: Validator<PasswordForgotRequest> = object({
  username: req(str),
});

const parseSetPasswordRequest: Validator<SetPasswordRequest> = object({
  ticket: req(str),
  password: req(str),
  keep_keys: opt(bool),
});

const parseSetPasskeyBeginRequest: Validator<SetPasskeyBeginRequest> = object({
  ticket: req(str),
  keep_keys: opt(bool),
});

const parseStepUpCodeRequest: Validator<StepUpCodeRequest> = object({ code: req(str) });

const parseTOTPFinishRequest: Validator<TOTPFinishRequest> = object({
  ticket: req(str),
  code: req(str),
  current_code: opt(str),
});

// A registration finish's body, accesshttp.RegistrationResponseJSON.
const parseRegistrationResponseJSON: Validator<AttestationJSON> = object<AttestationJSON>({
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
      transports: opt(stringList),
    }),
  ),
  clientExtensionResults: req(
    object<AttestationJSON["clientExtensionResults"]>({
      credProps: opt(object<{ readonly rk?: boolean }>({ rk: opt(bool) })),
    }),
  ),
});

// An assertion finish's body, accesshttp.AuthenticationResponseJSON.
const parseAuthenticationResponseJSON: Validator<AssertionJSON> = object<AssertionJSON>({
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

const parseSecondFactorProof: Validator<SecondFactorProof> = anyOf<SecondFactorProof>(
  object<{ readonly code: string }>({ code: req(str) }),
  object<{ readonly ceremony: string; readonly assertion: AssertionJSON }>({
    ceremony: req(str),
    assertion: req(parseAuthenticationResponseJSON),
  }),
);

const parseFactorRemovalRequest: Validator<FactorRemovalRequest> = anyOf<FactorRemovalRequest>(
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

const parsePendingAttemptRequest: Validator<PendingAttemptRequest> = object({
  attempt: req(str),
});

const parsePendingCreateRequest: Validator<PendingCreateRequest> = object({
  attempt: req(str),
  username: req(str),
});

const parsePendingLinkByAdminRequest: Validator<PendingLinkByAdminRequest> = object({
  attempt: req(str),
  username: req(str),
  temporary_password: req(str),
});

const parseTemporaryPasswordRequest: Validator<TemporaryPasswordRequest> = object({
  keep_keys: opt(bool),
});
const parseOwnerRequest: Validator<OwnerRequest> = object({
  owner: req(bool),
});

const parseSSORequest: Validator<SSORequest> = object({
  mode: req(ssoMode),
});

const parseInviteRequest: Validator<InviteRequest> = object({
  username: req(str),
  rights: req(stringList),
  hours: opt(int),
  deliver: opt((v) => INVITE_DELIVERIES.find((d) => d === v)),
});

// Keyed by the Go type name the fixtures use; wire.node.test.ts pins the keys against index.json
// in both directions.
export const validators: Readonly<Record<string, Validator<unknown>>> = {
  AuthenticationResponseJSON: parseAuthenticationResponseJSON,
  CeremonyResponse: parseCeremonyResponse,
  RegistrationResponseJSON: parseRegistrationResponseJSON,
  CodeRequest: parseCodeRequest,
  InviteAcceptRequest: parseInviteAcceptRequest,
  InviteRequest: parseInviteRequest,
  KeyCreatedResponse: parseKeyCreatedResponse,
  KeyView: parseKeyView,
  LoginRequest: parseLoginRequest,
  MeResponse: parseMeResponse,
  SessionRenewedResponse: parseSessionRenewedResponse,
  NameRequest: parseNameRequest,
  KeyRightsRequest: parseKeyRightsRequest,
  NewKeyRequest: parseNewKeyRequest,
  NewUserRequest: parseNewUserRequest,
  OIDCStartResponse: parseOIDCStartResponse,
  DeleteRequest: parseDeleteRequest,
  DeletedResponse: parseDeletedResponse,
  OwnerRequest: parseOwnerRequest,
  TemporaryPasswordRequest: parseTemporaryPasswordRequest,
  PendingAttemptRequest: parsePendingAttemptRequest,
  PendingCreateRequest: parsePendingCreateRequest,
  PendingLinkByAdminRequest: parsePendingLinkByAdminRequest,
  Readiness: parseReadiness,
  SSORequest: parseSSORequest,
  PasskeyView: parsePasskeyView,
  PasswordChangeRequest: parsePasswordChangeRequest,
  PasswordRemoveRequest: parsePasswordRemoveRequest,
  PasswordRequest: parsePasswordRequest,
  PendingLinkResponse: parsePendingLinkResponse,
  AddressRequest: parseAddressRequest,
  LostRequest: parseLostRequest,
  BrowserForgetRequest: parseBrowserForgetRequest,
  FactorsView: parseFactorsView,
  WayBackResponse: parseWayBackResponse,
  AddressCodeRequest: parseAddressCodeRequest,
  ProfileRequest: parseProfileRequest,
  RedirectRequest: parseRedirectRequest,
  SecondFactorProof: parseSecondFactorProof,
  FactorRemovalRequest: parseFactorRemovalRequest,
  SecurityLogView: parseSecurityLogView,
  ActivityView: parseActivityView,
  BrowserView: parseBrowserView,
  SessionView: parseSessionView,
  PasswordForgotRequest: parsePasswordForgotRequest,
  SetPasskeyBeginRequest: parseSetPasskeyBeginRequest,
  SetPasswordRequest: parseSetPasswordRequest,
  SetupPasswordRequest: parseSetupPasswordRequest,
  Signals: parseWebAuthnSignals,
  SignInOutcome: parseSignInOutcome,
  PasskeySignedInResponse: parsePasskeySignedInResponse,
  PasskeyStepOutcome: parsePasskeyStepOutcome,
  SignedInResponse: parseSignedInResponse,
  StateResponse: parseStateResponse,
  StepUpCodeRequest: parseStepUpCodeRequest,
  TOTPBeginResponse: parseTOTPBeginResponse,
  PendingTOTPBeginResponse: parsePendingTOTPBeginResponse,
  EnrolmentOutcome: parseEnrolmentOutcome,
  RegistrationOutcome: parseRegistrationOutcome,
  RegisterPasswordRequest: parseRegisterPasswordRequest,
  RegisterPasskeyBeginRequest: parseRegisterPasskeyBeginRequest,
  TOTPFinishRequest: parseTOTPFinishRequest,
  RecoveryCodeIssuedResponse: parseRecoveryCodeIssuedResponse,
  RecoveryCodeResponse: parseRecoveryCodeResponse,
  PasskeyRegisteredResponse: parsePasskeyRegisteredResponse,
  TicketRequest: parseTicketRequest,
  TokenRequest: parseTokenRequest,
  LoginTaskResponse: parseLoginTaskResponse,
  TokenResponse: parseTokenResponse,
  PasskeyEndpointsResponse: parsePasskeyEndpointsResponse,
  TokenView: parseTokenView,
  UserUpdateRequest: parseUserUpdateRequest,
  Right: parseRight,
  TemporaryPasswordResponse: parseTemporaryPasswordResponse,
  UserView: parseUserView,
};

export function validatorFor(type: string): Validator<unknown> {
  if (!Object.hasOwn(validators, type)) {
    throw new Error(`no validator for wire type ${type}`);
  }
  const v = validators[type];
  if (v === undefined) {
    throw new Error(`no validator for wire type ${type}`);
  }
  return v;
}

const files = import.meta.glob<unknown>("../../testdata/wire/*.json", {
  eager: true,
  import: "default",
});

/** Every fixture, keyed by its file name without ".json" ("UserView", "SignedInResponse.noCode"). */
export const fixtures: ReadonlyMap<string, unknown> = new Map(
  Object.entries(files).map(([path, value]) => [
    path.slice(path.lastIndexOf("/") + 1, -".json".length),
    value,
  ]),
);

export function fixture(name: string): unknown {
  if (!fixtures.has(name)) {
    throw new Error(`no fixture ${name}.json`);
  }
  return structuredClone(fixtures.get(name));
}

export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function strings(name: string): readonly string[] {
  const v = fixture(name);
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
    throw new Error(`${name}.json is not a list of strings`);
  }
  return v;
}

export const index = strings("index");
export const codes = strings("codes");
export const reasons = strings("reasons");
export const auditKinds = strings("auditkinds");

/** eventkinds.json: every account.EventKind with its audience, in EventKinds() order. */
export const eventKinds: readonly { readonly kind: string; readonly audience: string }[] = (() => {
  const v = fixture("eventkinds");
  if (
    !Array.isArray(v) ||
    !v.every(
      (r) => isObject(r) && typeof r["kind"] === "string" && typeof r["audience"] === "string",
    )
  ) {
    throw new Error("eventkinds.json is not a list of {kind, audience}");
  }
  return v as { kind: string; audience: string }[];
})();

/** queries.json: route name to the sorted query keys its Query struct declares. */
export const queries: ReadonlyMap<string, readonly string[]> = (() => {
  const v = fixture("queries");
  if (!isObject(v)) {
    throw new Error("queries.json is not an object");
  }
  return new Map(
    Object.entries(v).map(([k, keys]) => {
      if (!Array.isArray(keys) || !keys.every((x) => typeof x === "string")) {
        throw new Error(`queries.json ${k} is not a list of strings`);
      }
      return [k, keys];
    }),
  );
})();

export interface WireField {
  readonly name: string;
  readonly optional: boolean;
  /** The Go constants of the field's named string type. */
  readonly values?: readonly string[];
  /** The type also takes values outside its constants (app-defined). */
  readonly open: boolean;
  /** The fields of a struct-typed field, or of each element of a struct-list field. */
  readonly fields?: readonly WireField[];
  /** The arm of a union type the field belongs to: exactly one arm's fields are present. */
  readonly arm?: string;
}

function wireFields(at: string, fields: unknown): WireField[] {
  if (!Array.isArray(fields)) {
    throw new Error(`types.json ${at} is not a list`);
  }
  return fields.map((f: unknown) => {
    if (!isObject(f) || typeof f["name"] !== "string") {
      throw new Error(`types.json ${at} has a field without a name`);
    }
    const values = f["values"];
    if (
      values !== undefined &&
      (!Array.isArray(values) || !values.every((x: unknown) => typeof x === "string"))
    ) {
      throw new Error(`types.json ${at}.${f["name"]} has values that are not strings`);
    }
    if (f["open"] !== undefined && f["open"] !== true) {
      throw new Error(`types.json ${at}.${f["name"]} has an open marker that is not true`);
    }
    if (f["open"] === true && values === undefined) {
      throw new Error(`types.json ${at}.${f["name"]} has an open marker without values`);
    }
    const arm = f["arm"];
    if (arm !== undefined && (typeof arm !== "string" || arm === "" || f["optional"] !== true)) {
      throw new Error(
        `types.json ${at}.${f["name"]} has an arm that is not a name on an optional field`,
      );
    }
    return {
      name: f["name"],
      optional: f["optional"] === true,
      open: f["open"] === true,
      ...(typeof arm === "string" ? { arm } : {}),
      ...(values === undefined ? {} : { values }),
      ...(f["fields"] === undefined
        ? {}
        : { fields: wireFields(`${at}.${f["name"]}`, f["fields"]) }),
    };
  });
}

/** types.json: each index.json type's JSON fields, optional where Go may omit it. */
export const types: ReadonlyMap<string, readonly WireField[]> = (() => {
  const v = fixture("types");
  if (!isObject(v)) {
    throw new Error("types.json is not an object");
  }
  return new Map(Object.entries(v).map(([type, fields]) => [type, wireFields(type, fields)]));
})();

interface WireAnswer {
  readonly code: string;
  /** The reasons the route fixes for code, "" being the answer with none. */
  readonly reasons: readonly string[];
  readonly open: boolean;
}

export interface WireRoute {
  readonly name: string;
  readonly method: string;
  readonly path: string;
  readonly kind: "json" | "redirect";
  readonly request: string | null;
  readonly response: string | null;
  readonly query: string | null;
  readonly array: boolean;
  readonly doc: string;
  readonly class: string;
  readonly right: string;
  /** Empty on a GET route. */
  readonly resend: string;
  readonly person_only: boolean;
  readonly plain_http: boolean;
  readonly full_sign_in: boolean;
  /** The route reads X-Auth-Trusted-Device. */
  readonly trusts_device: boolean;
  readonly passive: boolean;
  /** A fixed /.well-known/ path at the app's root, which the client calls none of. */
  readonly well_known: boolean;
  readonly params: readonly {
    readonly name: string;
    readonly type: "integer" | "session_id" | "browser_id" | "invite_id";
  }[];
  readonly markers: readonly { readonly key: string; readonly values: readonly string[] }[];
  readonly codes: readonly WireAnswer[];
  /** The status a success answers. */
  readonly status: number;
  /** The headers the route requires beyond its credential: X-Auth-Ceremony on a passkey finish. */
  readonly request_headers: readonly string[];
  /** The headers a success carries for the client to read: Location on a 201 or a 302. */
  readonly response_headers: readonly string[];
}

const RESEND = new Set([
  "replaces_secret",
  "creates_revocable",
  "single_use",
  "rotates_session",
  "converging",
]);
const CLASSES = new Set([
  "public",
  "session",
  "recent_auth",
  "key",
  "key_right",
  "recent_or_key_right",
]);

function isStrings(x: unknown): x is readonly string[] {
  return Array.isArray(x) && x.every((v) => typeof v === "string");
}

/** routes.json: accesshttp's route table, paths under {prefix} or {oidcPrefix} but the well-known ones. */
export const routes: readonly WireRoute[] = (() => {
  const v = fixture("routes");
  if (!Array.isArray(v)) {
    throw new Error("routes.json is not a list");
  }
  return v.map((r: unknown): WireRoute => {
    const nullableString = (x: unknown): x is string | null => x === null || typeof x === "string";
    const malformed = (): Error =>
      new Error(`routes.json has a malformed row: ${JSON.stringify(r)}`);
    if (
      !isObject(r) ||
      typeof r["name"] !== "string" ||
      typeof r["method"] !== "string" ||
      typeof r["path"] !== "string" ||
      (r["kind"] !== "json" && r["kind"] !== "redirect") ||
      !nullableString(r["request"]) ||
      !nullableString(r["response"]) ||
      !nullableString(r["query"]) ||
      typeof r["array"] !== "boolean" ||
      typeof r["doc"] !== "string" ||
      r["doc"] === "" ||
      typeof r["class"] !== "string" ||
      !CLASSES.has(r["class"]) ||
      typeof r["right"] !== "string" ||
      typeof r["resend"] !== "string" ||
      (r["resend"] !== "" && !RESEND.has(r["resend"])) ||
      typeof r["person_only"] !== "boolean" ||
      typeof r["plain_http"] !== "boolean" ||
      typeof r["full_sign_in"] !== "boolean" ||
      typeof r["trusts_device"] !== "boolean" ||
      typeof r["passive"] !== "boolean" ||
      typeof r["well_known"] !== "boolean" ||
      typeof r["status"] !== "number" ||
      !isStrings(r["request_headers"]) ||
      !isStrings(r["response_headers"])
    ) {
      throw malformed();
    }
    const params = r["params"];
    const markers = r["markers"];
    const codes = r["codes"];
    if (
      !Array.isArray(params) ||
      !params.every(
        (p: unknown) =>
          isObject(p) &&
          typeof p["name"] === "string" &&
          ["integer", "session_id", "browser_id", "invite_id"].includes(p["type"] as string),
      ) ||
      !Array.isArray(markers) ||
      !markers.every(
        (m: unknown) => isObject(m) && typeof m["key"] === "string" && isStrings(m["values"]),
      ) ||
      !Array.isArray(codes) ||
      codes.length === 0 ||
      !codes.every(
        (c: unknown) =>
          isObject(c) &&
          typeof c["code"] === "string" &&
          isStrings(c["reasons"]) &&
          typeof c["open"] === "boolean",
      )
    ) {
      throw malformed();
    }
    return {
      name: r["name"],
      method: r["method"],
      path: r["path"],
      kind: r["kind"],
      request: r["request"],
      response: r["response"],
      query: r["query"],
      array: r["array"],
      doc: r["doc"],
      class: r["class"],
      right: r["right"],
      resend: r["resend"],
      person_only: r["person_only"],
      plain_http: r["plain_http"],
      full_sign_in: r["full_sign_in"],
      trusts_device: r["trusts_device"],
      passive: r["passive"],
      well_known: r["well_known"],
      params: params as WireRoute["params"],
      markers: markers as WireRoute["markers"],
      codes: codes as WireRoute["codes"],
      status: r["status"],
      request_headers: r["request_headers"],
      response_headers: r["response_headers"],
    };
  });
})();
