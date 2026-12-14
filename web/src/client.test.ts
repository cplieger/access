import { createFetch } from "@cplieger/reactive/fetch";
import { describe, expect, expectTypeOf, it } from "vitest";
import { createAuthClient } from "./client.js";
import type {
  AuthReason,
  CodeRequest,
  FactorRemovalRequest,
  SecondFactorProof,
  SetPasswordRequest,
  StepUpCodeRequest,
} from "./wire.js";
import { authReason, parseTokenView } from "./wire.js";
import type { AuthClient, PublicKeyCredentialJSON, Refusal, RemovalOptions } from "./client.js";
import type { AuthErr, AuthRequestOptions, AuthResult, AuthTransport } from "./transport.js";
import { fakeServer } from "./test-helpers/server.js";
import { fixture, queries, routes } from "./test-helpers/wire.js";
import type { WireRoute } from "./test-helpers/wire.js";

const PREFIX = "/api/auth";
const OIDC_PREFIX = "/api/auth/oidc";
const CEREMONY = "cer-1";
const credential = {
  id: "Y3JlZA",
  rawId: "Y3JlZA",
  type: "public-key",
  response: { clientDataJSON: "e30", authenticatorData: "AA", signature: "AA" },
  clientExtensionResults: {},
} as unknown as PublicKeyCredentialJSON;

// removalArgs is a removal body as the proof and the option the client's methods take.
function removalArgs(b: FactorRemovalRequest): [SecondFactorProof | undefined, RemovalOptions] {
  const { end_other_sessions, ...proof } = b;
  const arm = Object.keys(proof).length === 0 ? undefined : (proof as SecondFactorProof);
  return [arm, { endOtherSessions: end_other_sessions === true }];
}

interface Sent {
  readonly method: string;
  readonly url: URL;
  readonly headers: Headers;
  readonly body: unknown;
}

interface Stub {
  readonly client: AuthClient;
  readonly sent: Sent[];
}

// The client runs on a real FetchInstance; only the network seam is replaced, answering every
// request with the status and JSON body given.
function stub(status: number, body?: unknown): Stub {
  const sent: Sent[] = [];
  const fetchFn = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const raw = init?.body;
    sent.push({
      method: init?.method ?? "GET",
      url: new URL(String(input), "https://app.example"),
      headers: new Headers(init?.headers),
      body: typeof raw === "string" ? (JSON.parse(raw) as unknown) : raw,
    });
    return Promise.resolve(
      body === undefined
        ? new Response(null, { status })
        : new Response(JSON.stringify(body), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
    );
  };
  const client = createAuthClient({
    fetch: createFetch({ fetchFn: fetchFn as typeof fetch }),
    prefix: PREFIX,
    oidcPrefix: OIDC_PREFIX,
  });
  return { client, sent };
}

interface Handed {
  readonly path: string;
  readonly redirect: AuthRequestOptions<unknown>["redirect"];
}

interface Recording {
  readonly client: AuthClient;
  readonly handed: Handed[];
}

// A transport that answers every request with answer and records what the client handed it.
function recording(answer: AuthResult<unknown>, base?: string): Recording {
  const handed: Handed[] = [];
  const fetch: AuthTransport = {
    requestRaw<T>(_m: string, path: string, o?: AuthRequestOptions<T>): Promise<AuthResult<T>> {
      handed.push({ path, redirect: o?.redirect });
      return Promise.resolve(answer as AuthResult<T>);
    },
  };
  const client = createAuthClient({
    fetch,
    ...(base === undefined ? {} : { base }),
    prefix: PREFIX,
    oidcPrefix: OIDC_PREFIX,
  });
  return { client, handed };
}

const NO_CONTENT: AuthResult<unknown> = {
  ok: true,
  status: 204,
  data: undefined,
  headers: new Headers(),
};

type Call = (c: AuthClient, body: never) => Promise<AuthResult<unknown>>;

interface Binding {
  readonly method: keyof AuthClient;
  readonly call: Call;
  // A WebAuthn finish route: the body is the browser's credential JSON, not a wire type.
  readonly credential?: true;
  // The query a route requires, which the call sends.
  readonly search?: string;
  // The fixture the route answers when it is not its response type's own: a registration
  // begin answers creation options (WebAuthn L3 §5.1.8).
  readonly answer?: string;
}

const CREATION = "CeremonyResponse.creation";

// The one hand-written part: which client method serves which accesshttp route. Path
// parameters are 7 and "password"; a body argument is the route's request fixture.
const bindings: Readonly<Record<string, Binding>> = {
  authState: { method: "state", call: (c) => c.state() },
  authSetupPassword: { method: "setupPassword", call: (c, b) => c.setupPassword(b) },
  authLoginPassword: { method: "loginPassword", call: (c, b) => c.loginPassword(b) },
  authLoginCode: {
    method: "loginCode",
    call: (c, b: CodeRequest) => c.loginCode(b.ticket, b.code),
  },
  authLoginSecondPasskeyBegin: {
    method: "loginSecondPasskeyBegin",
    call: (c, b) => c.loginSecondPasskeyBegin(b),
  },
  authLoginSecondPasskeyFinish: {
    method: "loginSecondPasskeyFinish",
    call: (c) => c.loginSecondPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authLoginRecoveryCode: {
    method: "loginRecoveryCode",
    call: (c, b: CodeRequest) => c.loginRecoveryCode(b.ticket, b.code),
  },
  authLoginSetPassword: {
    method: "loginSetPassword",
    call: (c, b: SetPasswordRequest) => c.loginSetPassword(b.ticket, b.password),
  },
  authLoginSetPasskeyBegin: {
    method: "loginSetPasskeyBegin",
    call: (c, b) => c.loginSetPasskeyBegin(b),
    answer: CREATION,
  },
  authLoginSetPasskeyFinish: {
    method: "loginSetPasskeyFinish",
    call: (c) => c.loginSetPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authPendingTOTPBegin: { method: "pendingTOTPBegin", call: (c, b) => c.pendingTOTPBegin(b) },
  authPendingTOTPFinish: {
    method: "pendingTOTPFinish",
    call: (c, b: CodeRequest) => c.pendingTOTPFinish(b.ticket, b.code),
  },
  authPendingPasskeyBegin: {
    method: "pendingPasskeyBegin",
    call: (c, b) => c.pendingPasskeyBegin(b),
    answer: CREATION,
  },
  authPendingPasskeyFinish: {
    method: "pendingPasskeyFinish",
    call: (c) => c.pendingPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authLoginPasskeyBegin: { method: "loginPasskeyBegin", call: (c) => c.loginPasskeyBegin() },
  authLoginPasskeyFinish: {
    method: "loginPasskeyFinish",
    call: (c) => c.loginPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authLogout: { method: "logout", call: (c) => c.logout() },
  authOIDCStartSignIn: { method: "oidcStartSignIn", call: (c, b) => c.oidcStartSignIn(b) },
  authOIDCStartLink: { method: "oidcStartLink", call: (c, b) => c.oidcStartLink(b) },
  authOIDCStartStepUp: { method: "oidcStartStepUp", call: (c, b) => c.oidcStartStepUp(b) },
  authOIDCStartConfirm: { method: "oidcStartConfirm", call: (c, b) => c.oidcStartConfirm(b) },
  authOIDCStartRecover: { method: "oidcStartRecover", call: (c) => c.oidcStartRecover() },
  authInviteAcceptOIDC: { method: "inviteAcceptOIDC", call: (c, b) => c.inviteAcceptOIDC(b) },
  authOIDCPending: { method: "oidcPending", call: (c) => c.oidcPending() },
  authOIDCCreatePending: {
    method: "oidcCreatePending",
    call: (c, b) => c.oidcCreatePending(b),
  },
  authOIDCLinkByAdmin: { method: "oidcLinkByAdmin", call: (c, b) => c.oidcLinkByAdmin(b) },
  authOIDCLinkPending: { method: "oidcLinkPending", call: (c, b) => c.oidcLinkPending(b) },
  authOIDCUnlink: { method: "oidcUnlink", call: (c) => c.oidcUnlink() },
  authInviteAcceptPassword: {
    method: "inviteAcceptPassword",
    call: (c, b) => c.inviteAcceptPassword(b),
  },
  authRegisterPassword: { method: "registerPassword", call: (c, b) => c.registerPassword(b) },
  authRegisterPasskeyBegin: {
    method: "registerPasskeyBegin",
    call: (c, b) => c.registerPasskeyBegin(b),
    answer: CREATION,
  },
  authRegisterPasskeyFinish: {
    method: "registerPasskeyFinish",
    call: (c) => c.registerPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authMe: { method: "me", call: (c) => c.me() },
  authProfile: { method: "updateProfile", call: (c, b) => c.updateProfile(b) },
  authStepUpPassword: { method: "stepUpPassword", call: (c, b) => c.stepUpPassword(b) },
  authStepUpCode: {
    method: "stepUpCode",
    call: (c, b: StepUpCodeRequest) => c.stepUpCode(b.code),
  },
  authTOTPBegin: { method: "beginTOTP", call: (c) => c.beginTOTP() },
  authTOTPFinish: { method: "finishTOTP", call: (c, b) => c.finishTOTP(b) },
  authTOTPRemove: {
    method: "removeTOTP",
    call: (c, b: FactorRemovalRequest) => c.removeTOTP(...removalArgs(b)),
  },
  authRecoveryCodeRegenerate: {
    method: "regenerateRecoveryCode",
    call: (c, b) => c.regenerateRecoveryCode(b),
  },
  authStepUpPasskeyBegin: { method: "stepUpPasskeyBegin", call: (c) => c.stepUpPasskeyBegin() },
  authStepUpPasskeyFinish: {
    method: "stepUpPasskeyFinish",
    call: (c) => c.stepUpPasskeyFinish(CEREMONY, credential),
    credential: true,
  },
  authPasswordSet: { method: "setPassword", call: (c, b) => c.setPassword(b) },
  authPasswordRemove: { method: "removePassword", call: (c, b) => c.removePassword(b) },
  authPasskeys: { method: "passkeys", call: (c) => c.passkeys() },
  authPasskeyRegisterBegin: {
    method: "passkeyRegisterBegin",
    call: (c, b) => c.passkeyRegisterBegin(b),
    answer: CREATION,
  },
  authPasskeyRegisterFinish: {
    method: "passkeyRegisterFinish",
    call: (c) => c.passkeyRegisterFinish(CEREMONY, credential),
    credential: true,
  },
  authPasskeyRename: { method: "renamePasskey", call: (c, b) => c.renamePasskey(7, b) },
  authPasskeyRemove: {
    method: "removePasskey",
    call: (c, b: FactorRemovalRequest) => c.removePasskey(7, ...removalArgs(b)),
  },
  authWebAuthnSignals: { method: "webauthnSignals", call: (c) => c.webauthnSignals() },
  authSessions: { method: "sessions", call: (c) => c.sessions() },
  authSessionRename: { method: "renameSession", call: (c, b) => c.renameSession("7", b) },
  authSessionRevoke: { method: "revokeSession", call: (c) => c.revokeSession("7") },
  authSessionsRevokeOthers: {
    method: "revokeOtherSessions",
    call: (c) => c.revokeOtherSessions(),
  },
  authKeys: { method: "keys", call: (c) => c.keys() },
  authKeyCreate: { method: "createKey", call: (c, b) => c.createKey(b) },
  authKeyRename: { method: "renameKey", call: (c, b) => c.renameKey(7, b) },
  authKeyRotate: { method: "rotateKey", call: (c) => c.rotateKey(7) },
  authKeyRevoke: { method: "revokeKey", call: (c) => c.revokeKey(7) },
  authAdminUsers: { method: "adminUsers", call: (c) => c.adminUsers() },
  authAdminUserCreate: { method: "adminCreateUser", call: (c, b) => c.adminCreateUser(b) },
  authAdminUserUpdate: { method: "adminUpdateUser", call: (c, b) => c.adminUpdateUser(7, b) },
  authAdminOwner: { method: "adminSetOwner", call: (c, b) => c.adminSetOwner(7, b) },
  authAdminOIDCUnlink: { method: "adminUnlinkOIDC", call: (c) => c.adminUnlinkOIDC(7) },
  authAdminSSOReadiness: {
    method: "adminSSOReadiness",
    call: (c) => c.adminSSOReadiness("for_linked"),
    search: "?mode=for_linked",
  },
  authAdminSSOApply: { method: "adminApplySSO", call: (c) => c.adminApplySSO("for_linked") },
  authAdminUserDelete: { method: "adminDeleteUser", call: (c) => c.adminDeleteUser(7) },
  authAdminInvite: { method: "adminInvite", call: (c, b) => c.adminInvite(b) },
  authAdminKeys: { method: "adminKeys", call: (c) => c.adminKeys() },
  authAdminKeyRevoke: { method: "adminRevokeKey", call: (c) => c.adminRevokeKey(7) },
  authAdminTokens: { method: "adminTokens", call: (c) => c.adminTokens() },
  authAdminInviteRevoke: {
    method: "adminRevokeInvite",
    call: (c) => c.adminRevokeInvite("7"),
  },
  authAdminSecurityLog: { method: "adminSecurityLog", call: (c) => c.adminSecurityLog() },
};

// A well-known route is read by password and credential managers, never by the client.
const jsonRoutes = routes.filter((r) => r.kind === "json" && !r.well_known);

function binding(name: string): Binding {
  if (!Object.hasOwn(bindings, name)) {
    throw new Error(`no client method for route ${name}`);
  }
  const b = bindings[name];
  if (b === undefined) {
    throw new Error(`no client method for route ${name}`);
  }
  return b;
}

function expectedPath(r: WireRoute): string {
  return r.path
    .replace("{prefix}", PREFIX)
    .replace("{oidcPrefix}", OIDC_PREFIX)
    .replace("{id}", "7");
}

function responseBody(r: WireRoute, b: Binding): unknown {
  if (r.response === null) {
    return undefined;
  }
  const one = fixture(b.answer ?? r.response);
  return r.array ? [one, one] : one;
}

describe("PublicKeyCredentialJSON", () => {
  it("fits the DOM library's JSON types on both legs, and the client sends the body unchanged", async () => {
    expectTypeOf<RegistrationResponseJSON>().toExtend<PublicKeyCredentialJSON>();
    expectTypeOf<AuthenticationResponseJSON>().toExtend<PublicKeyCredentialJSON>();
    const json: AuthenticationResponseJSON = {
      id: "Y3JlZA",
      rawId: "Y3JlZA",
      type: "public-key",
      response: { authenticatorData: "AA", clientDataJSON: "e30", signature: "AQI" },
      clientExtensionResults: {},
    };
    const s = fakeServer({ "POST /api/auth/stepup/passkey/finish": { status: 204 } });
    expect((await s.client.stepUpPasskeyFinish("c", json)).ok).toBe(true);
    expect(s.sent[0]?.body).toEqual(json);
  });
});

// Method, Role and TokenPurpose take app-defined values (types.go), and the server returns
// them as stored.
describe("app-defined methods, roles and purposes", () => {
  const me = fixture("MeResponse") as {
    user: object;
    session: object;
    methods: { locks: object[] };
  };
  const user = { ...(fixture("UserView") as object), role: "moderator" };
  const session = { ...(fixture("SessionView") as object), method: "agent" };
  const token = { ...(fixture("TokenView") as object), role: "moderator", purpose: "app_purpose" };
  const signedIn = { ...(fixture("SignedInResponse") as object), user };
  const appMe = {
    ...me,
    user,
    session: { ...me.session, method: "agent" },
    methods: { ...me.methods, locks: me.methods.locks.map((l) => ({ ...l, method: "agent" })) },
  };

  it.each<[string, unknown, (c: AuthClient) => Promise<AuthResult<unknown>>]>([
    ["me()", appMe, (c) => c.me()],
    ["adminUsers()", [user], (c) => c.adminUsers()],
    ["sessions()", [session], (c) => c.sessions()],
    ["adminTokens()", [token], (c) => c.adminTokens()],
    [
      "loginPassword()",
      { signed_in: signedIn },
      (c) => c.loginPassword({ username: "u", password: "p" }),
    ],
  ])("%s decodes them", async (_, body, call) => {
    const result = await call(stub(200, body).client);
    expect(result).toMatchObject({ ok: true, data: body });
  });

  it.each([
    ["an empty role", { ...user, role: "" }],
    ["a role that is not a string", { ...user, role: 1 }],
  ])("adminUsers() refuses %s", async (_, u) => {
    expect((await stub(200, [u]).client.adminUsers()).ok).toBe(false);
  });
});

describe("the route table", () => {
  it("binds every JSON route to exactly one client method, and every method to one route", () => {
    const { client } = stub(204);
    const methods = Object.keys(client).filter(
      (k) => typeof client[k as keyof AuthClient] === "function",
    );
    expect(methods).toHaveLength(73);
    expect(jsonRoutes).toHaveLength(73);
    expect(Object.keys(bindings).sort()).toEqual(jsonRoutes.map((r) => r.name).sort());
    expect(
      Object.values(bindings)
        .map((b) => b.method)
        .sort(),
    ).toEqual(methods.sort());
    expect(new Set(routes.map((r) => r.name)).size).toBe(routes.length);
  });

  it("leaves only the OIDC callback, the identity provider's navigation, as a redirect the client meets", () => {
    expect(routes.filter((r) => r.kind === "redirect" && !r.well_known).map((r) => r.name)).toEqual(
      ["authOIDCCallback"],
    );
  });

  it("has no two routes on one method and path", () => {
    const keys = routes.map((r) => `${r.method} ${r.path}`);
    expect(new Set(keys).size).toBe(keys.length);
  });

  // The security standard's rule 6.4 and ASVS 5.0 V6.4.6: no HTTP call issues, chooses or
  // receives another user's credential or erases their second factor.
  // NIST SP 800-63B-4 sec. 3.2.2: a locked authenticator is usable again only once bound again.
  it("offers no call that unlocks a method", () => {
    const { client } = stub(204);
    expect("reenableMethod" in client).toBe(false);
  });

  it("offers no admin call that issues a credential or resets a second factor", () => {
    const { client } = stub(204);
    for (const name of ["adminTemporaryPassword", "adminResetSecondFactor", "adminRelinkOIDC"]) {
      expect(name in client, name).toBe(false);
    }
  });
});

describe.each(jsonRoutes)("$name", (route) => {
  const b = binding(route.name);
  const request =
    route.request === null || b.credential === true ? undefined : fixture(route.request);

  it(`${b.method} sends the route's method, path and body once, and decodes its answer`, async () => {
    const answer = responseBody(route, b);
    const { client, sent } = stub(route.response === null ? 204 : 200, answer);
    const result = await b.call(client, request as never);

    expect(sent).toHaveLength(1);
    const req = sent[0];
    expect(req?.method).toBe(route.method);
    expect(req?.url.pathname).toBe(expectedPath(route));
    expect(req?.url.search).toBe(b.search ?? "");
    if (b.credential === true) {
      expect(["AuthenticationResponseJSON", "RegistrationResponseJSON"]).toContain(route.request);
      expect(req?.body).toEqual(credential);
      expect(req?.headers.get("X-Auth-Ceremony")).toBe(CEREMONY);
    } else {
      expect(req?.body).toEqual(request);
      expect(req?.headers.has("X-Auth-Ceremony")).toBe(false);
    }
    expect(req?.headers.get("Content-Type")).toBe(
      req?.body === undefined ? null : "application/json",
    );
    expect(result).toMatchObject({ ok: true, data: answer });
  });

  if (route.response === "CeremonyResponse") {
    // WebAuthn L3 §5.1.8 and §5.1.9: each begin reads the one dictionary its route answers.
    it(`${b.method} refuses the other ceremony's options`, async () => {
      const other = b.answer === undefined ? fixture(CREATION) : fixture("CeremonyResponse");
      const { client } = stub(200, other);
      const result = await b.call(client, request as never);
      expect(result).toMatchObject({ ok: false, status: 200, code: "decode" });
    });
  }

  if (route.response !== null) {
    it(`${b.method} refuses a 2xx body that is not ${route.response}`, async () => {
      // A member no wire type declares: {} is a whole answer where every field is optional.
      const bad = { not_a_wire_field: true };
      const { client } = stub(200, route.array ? [bad] : bad);
      const result = await b.call(client, request as never);
      expect(result).toMatchObject({ ok: false, status: 200, code: "decode" });
    });
  }

  // WHATWG Fetch §4.4, HTTP-redirect fetch: a followed 307 or 308 resends the body to the
  // redirect's target, so every call refuses a redirect.
  it(`${b.method} hands the transport the route's absolute URL with redirect "error"`, async () => {
    const { client, handed } = recording(NO_CONTENT);
    await b.call(client, request as never);
    expect(handed).toHaveLength(1);
    const url = new URL(handed[0]?.path ?? "");
    expect([url.origin, url.pathname]).toEqual([location.origin, expectedPath(route)]);
    expect(handed[0]?.redirect).toBe("error");
  });

  // A network failure on a write may have reached the server, and a cross-origin 307 with no
  // CORS headers reads as one, so the client sends once and answers the failure.
  it(`${b.method} sends once on a network failure`, async () => {
    const failure: AuthErr = { ok: false, status: 0, sent: true, code: "network", error: "x" };
    const { client, handed } = recording(failure);
    expect(await b.call(client, request as never)).toEqual(failure);
    expect(handed).toHaveLength(1);
  });

  // The standard's rules 5.1 and 11.8, W3C Secure Contexts §3.1 and WHATWG URL's origin: a
  // call whose route refuses a plain request goes only to a secure origin and the page's own.
  if (route.plain_http) {
    it(`${b.method} is sent to a plain or another origin`, async () => {
      for (const base of ["http://app.test", "https://other.test"]) {
        const { client, handed } = recording(NO_CONTENT, base);
        expect((await b.call(client, request as never)).ok).toBe(true);
        expect(handed).toHaveLength(1);
      }
    });
  } else {
    it.each([
      ["http://app.test", "auth_https_required"],
      ["https://other.test", "auth_cross_origin"],
      [`https://${location.host}`, "auth_cross_origin"],
      [`http://127.0.0.1:${location.port}`, "auth_cross_origin"],
    ])(`${b.method} sends nothing to %s and answers %s`, async (base, code) => {
      const { client, handed } = recording(NO_CONTENT, base);
      expect(await b.call(client, request as never)).toMatchObject({
        ok: false,
        status: 0,
        sent: false,
        code,
      });
      expect(handed).toEqual([]);
    });
  }

  // ASVS 5.0 V12.2.1 and RFC 6750 §5.2: the server refuses a plain request before it reads
  // any credential; the client hands that refusal back as it came, sending the request once.
  if (route.name !== "authState") {
    it(`${b.method} returns a plain request's auth_https_required refusal, sent once`, async () => {
      const body = { code: "auth_https_required", error: "auth_https_required" };
      const { client, sent } = stub(403, body);
      const result = await b.call(client, request as never);
      expect(sent).toHaveLength(1);
      expect(result).toMatchObject({ ok: false, status: 403, code: "auth_https_required", body });
    });
  }

  it(`${b.method} returns a server refusal with its code and body`, async () => {
    const body = { code: "auth_recent_auth_required", error: "x", reason: "r" };
    const { client } = stub(403, body);
    const result = await b.call(client, request as never);
    expect(result).toMatchObject({ ok: false, status: 403, code: body.code, body });
  });
});

// A proof rides the body only when the screen has one.
describe("an optional proof", () => {
  it.each<[string, (c: AuthClient) => Promise<AuthResult<unknown>>]>([
    ["removeTOTP()", (c) => c.removeTOTP()],
    ["removePasskey(7)", (c) => c.removePasskey(7)],
    ["passkeyRegisterBegin()", (c) => c.passkeyRegisterBegin()],
  ])("%s sends no body", async (_, call) => {
    const { client, sent } = stub(204);
    await call(client);
    expect(sent[0]?.body).toBeUndefined();
    expect(sent[0]?.headers.get("Content-Type")).toBeNull();
  });
});

// ASVS 5.0 7.4.3: removing a factor offers to end every other session, sent in the removal's
// own body.
describe("remove and end all other sessions", () => {
  const proof = { code: "123456" };
  it.each<[string, (c: AuthClient, o?: RemovalOptions) => Promise<AuthResult<unknown>>]>([
    ["removeTOTP", (c, o) => c.removeTOTP(proof, o)],
    ["removePasskey", (c, o) => c.removePasskey(7, proof, o)],
  ])("%s sends end_other_sessions beside the proof", async (_, call) => {
    const { client, sent } = stub(204);
    await call(client, { endOtherSessions: true });
    await call(client);
    await call(client, { endOtherSessions: false });
    expect(sent.map((x) => x.body)).toEqual([
      { code: "123456", end_other_sessions: true },
      proof,
      proof,
    ]);
  });

  it.each<[string, (c: AuthClient) => Promise<AuthResult<unknown>>]>([
    ["removeTOTP", (c) => c.removeTOTP(undefined, { endOtherSessions: true })],
    ["removePasskey", (c) => c.removePasskey(7, undefined, { endOtherSessions: true })],
  ])("%s sends end_other_sessions with no proof", async (_, call) => {
    const { client, sent } = stub(204);
    await call(client);
    expect(sent[0]?.body).toEqual({ end_other_sessions: true });
  });
});

describe("queries", () => {
  function keys(s: Stub): string[] {
    return [...new Set(s.sent[0]?.url.searchParams.keys())].sort();
  }

  it("lists only routes the client sends or navigates to", () => {
    for (const name of queries.keys()) {
      expect(
        routes.map((r) => r.name),
        name,
      ).toContain(name);
    }
    const sentByClient = [...queries.keys()].filter((n) => jsonRoutes.some((r) => r.name === n));
    expect(sentByClient.sort()).toEqual([
      "authAdminSSOReadiness",
      "authAdminSecurityLog",
      "authAdminUsers",
    ]);
  });

  it("adminSSOReadiness sends its mode as the route's one query key", async () => {
    const s = stub(200, fixture("Readiness"));
    await s.client.adminSSOReadiness("only");
    expect(keys(s)).toEqual(queries.get("authAdminSSOReadiness"));
    expect(s.sent[0]?.url.searchParams.get("mode")).toBe("only");
  });

  it("adminUsers sends /users with no query, and /users?key=12 with a key", async () => {
    const all = stub(200, [fixture("UserView")]);
    await all.client.adminUsers();
    expect(all.sent.map((r) => r.url.pathname + r.url.search)).toEqual([`${PREFIX}/users`]);
    const one = stub(200, [fixture("UserView")]);
    await one.client.adminUsers({ key: 12 });
    expect(one.sent.map((r) => r.url.pathname + r.url.search)).toEqual([`${PREFIX}/users?key=12`]);
    expect(keys(one)).toEqual(queries.get("authAdminUsers"));
  });

  it("adminSecurityLog sends GET /security-log with no query, and no kinds for an empty list", async () => {
    for (const q of [undefined, {}, { kinds: [] }, { oldestFirst: false }]) {
      const s = stub(200, fixture("SecurityLogView"));
      const result = await s.client.adminSecurityLog(q);
      expect(s.sent.map((r) => `${r.method} ${r.url.pathname}${r.url.search}`)).toEqual([
        `GET ${PREFIX}/security-log`,
      ]);
      expect(result).toMatchObject({ ok: true, data: fixture("SecurityLogView") });
    }
  });

  // WHATWG URL "application/x-www-form-urlencoded": a list is one name-value pair per element.
  it("adminSecurityLog sends kinds as repeated keys", async () => {
    const s = stub(200, fixture("SecurityLogView"));
    await s.client.adminSecurityLog({ user: 3, kinds: ["a.b", "signed_in"], limit: 20 });
    expect(s.sent.map((r) => r.url.search)).toEqual(["?user=3&kinds=a.b&kinds=signed_in&limit=20"]);
    expect(s.sent[0]?.url.searchParams.getAll("kinds")).toEqual(["a.b", "signed_in"]);
  });

  it("adminSecurityLog sends oldest_first=true for oldestFirst, beside its bounds", async () => {
    const s = stub(200, fixture("SecurityLogView"));
    await s.client.adminSecurityLog({ oldestFirst: true });
    await s.client.adminSecurityLog({ after: 50, oldestFirst: true });
    expect(s.sent.map((r) => r.url.search)).toEqual([
      "?oldest_first=true",
      "?after=50&oldest_first=true",
    ]);
  });

  it("adminSecurityLog can send exactly its route's keys", async () => {
    const s = stub(200, fixture("SecurityLogView"));
    await s.client.adminSecurityLog({
      user: 1,
      actor: 2,
      actorKey: 3,
      after: 4,
      before: 5,
      kinds: ["signed_in"],
      limit: 6,
      oldestFirst: true,
    });
    expect(Object.fromEntries(s.sent[0]?.url.searchParams ?? [])).toEqual({
      user: "1",
      actor: "2",
      actor_key: "3",
      after: "4",
      before: "5",
      kinds: "signed_in",
      limit: "6",
      oldest_first: "true",
    });
    expect(keys(s)).toEqual(queries.get("authAdminSecurityLog"));
  });

  it("adminSecurityLog gives a refused filter's log_kind reason as an AuthReason", async () => {
    const body = { code: "bad_query", error: "x", reason: "log_kind" };
    const result = await stub(400, body).client.adminSecurityLog({ kinds: ["a.b", ""] });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      const reason = authReason(result);
      expectTypeOf(reason).toEqualTypeOf<AuthReason | undefined>();
      expect(reason).toBe("log_kind");
    }
  });

  // RFC 6750 §2: a request carrying the session cookie and a Bearer key is refused 400
  // bad_request; the client reads its reason as a known AuthReason.
  it("me gives a cookie-and-key refusal's mixed_credentials reason as an AuthReason", async () => {
    const body = { code: "bad_request", error: "x", reason: "mixed_credentials" };
    const result = await stub(400, body).client.me();
    expect(result).toMatchObject({ ok: false, status: 400, code: "bad_request", body });
    if (!result.ok) {
      expect(authReason(result)).toBe("mixed_credentials");
    }
  });

  // OpenID Connect Core 1.0 §2: a provider token without the configured multi-factor evidence
  // (amr or acr) is refused auth_second_factor_required, and single sign-on held off while that
  // setting is missing answers auth_oidc_unavailable; the client reads both reasons as AuthReasons.
  it("single sign-on's oidc_assurance and oidc_multi_factor_unset reasons are AuthReasons", async () => {
    const assurance = { code: "auth_second_factor_required", error: "x", reason: "oidc_assurance" };
    const created = await stub(403, assurance).client.oidcCreatePending({
      attempt: "S2l6UvVgV3m0Z-1qT3_fXA",
      username: "carol",
    });
    expect(created).toMatchObject({ ok: false, status: 403, code: "auth_second_factor_required" });
    if (!created.ok) {
      expect(authReason(created)).toBe("oidc_assurance");
    }
    const unset = { code: "auth_oidc_unavailable", error: "x", reason: "oidc_multi_factor_unset" };
    const started = await stub(400, unset).client.oidcStartLink({});
    expect(started).toMatchObject({ ok: false, status: 400, code: "auth_oidc_unavailable" });
    if (!started.ok) {
      expect(authReason(started)).toBe("oidc_multi_factor_unset");
    }
  });

  // RFC 9110 §9.3.5: the invite is the resource the DELETE names, by the id its TokenView lists.
  it("adminRevokeInvite sends DELETE /invites/{id} with the listed id", async () => {
    const listed = parseTokenView(fixture("TokenView"));
    expect(listed?.id).toMatch(/^[0-9a-f]{32}$/);
    const s = stub(204);
    expect(await s.client.adminRevokeInvite(listed?.id ?? "")).toMatchObject({ ok: true });
    expect(await s.client.adminRevokeInvite("")).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code: "invalid",
    });
    expect(s.sent.map((r) => `${r.method} ${r.url.pathname}`)).toEqual([
      `DELETE ${PREFIX}/invites/${listed?.id ?? ""}`,
    ]);
  });

  it("adminTokens sends GET /tokens", async () => {
    const s = stub(200, [fixture("TokenView")]);
    await s.client.adminTokens();
    expect(s.sent.map((r) => `${r.method} ${r.url.pathname}${r.url.search}`)).toEqual([
      `GET ${PREFIX}/tokens`,
    ]);
  });
});

describe("the error-body contract", () => {
  function nested(status: number, body: unknown, refusal?: (b: unknown) => Refusal): AuthClient {
    const fetchFn = (): Promise<Response> =>
      Promise.resolve(
        new Response(JSON.stringify(body), {
          status,
          headers: { "Content-Type": "application/json" },
        }),
      );
    return createAuthClient({
      fetch: createFetch({ fetchFn: fetchFn as typeof fetch }),
      prefix: PREFIX,
      oidcPrefix: OIDC_PREFIX,
      ...(refusal === undefined ? {} : { refusal }),
    });
  }
  const envelope = { error: { code: "invalid_body", reason: "label_empty" } };
  const fromError = (b: unknown): Refusal => {
    const e = (b as { error?: { code?: string; reason?: string } }).error;
    return {
      ...(e?.code === undefined ? {} : { code: e.code }),
      ...(e?.reason === undefined ? {} : { reason: e.reason }),
    };
  };

  it("reads code and reason at the body's top level by default", async () => {
    const r = await nested(409, { code: "auth_username_taken", reason: "taken" }).me();
    expect(r.ok ? undefined : [r.code, r.reason]).toEqual(["auth_username_taken", "taken"]);
  });

  it.each([
    ["a list", ["auth_required"]],
    ["a code that is not a string", { code: 1, reason: 2 }],
    ["an empty code and reason", { code: "", reason: "" }],
  ])("reads no code or reason from %s by default", async (_name, body) => {
    const r = await nested(401, body).me();
    expect(r.ok ? "ok" : [r.code, r.reason]).toEqual([undefined, undefined]);
  });

  it("reads nothing from a nested envelope by default", async () => {
    const r = await nested(409, envelope).me();
    expect(r.ok ? "ok" : [r.code, r.reason]).toEqual([undefined, undefined]);
  });

  it("refusal hook reads a nested envelope", async () => {
    const r = await nested(409, envelope, fromError).createKey({ label: "ci", scopes: [] });
    expect(r.ok ? undefined : [r.status, r.code, r.reason]).toEqual([
      409,
      "invalid_body",
      "label_empty",
    ]);
    expect(r.ok ? undefined : authReason(r)).toBe("label_empty");
  });

  it("refusal hook decides the code even where the top level carries one", async () => {
    const r = await nested(409, { code: "wrong", ...envelope }, fromError).me();
    expect(r.ok ? undefined : r.code).toBe("invalid_body");
  });

  it("keeps the transport's own code on a failure with no answer body", async () => {
    const r = await createAuthClient({
      fetch: createFetch({ fetchFn: () => Promise.reject(new TypeError("down")) }),
      prefix: PREFIX,
      oidcPrefix: OIDC_PREFIX,
      refusal: () => ({ code: "never" }),
    }).me();
    expect(r.ok ? undefined : [r.status, r.code]).toEqual([0, "network"]);
  });
});

describe("path parameters", () => {
  it("encodes a session ID as one path segment", async () => {
    const s = stub(204);
    await s.client.revokeSession("a/b?c#d");
    await s.client.revokeSession("../x");
    expect(s.sent.map((r) => r.url.pathname)).toEqual([
      `${PREFIX}/sessions/a%2Fb%3Fc%23d`,
      `${PREFIX}/sessions/..%2Fx`,
    ]);
    expect(s.sent.every((r) => r.url.search === "")).toBe(true);
  });

  // RFC 3986 §5.2.4: "." and ".." are removed by dot-segment removal and "" names no resource.
  it("seg refuses empty and dot segments before any request", async () => {
    for (const id of ["", ".", ".."]) {
      const s = stub(204);
      expect(await s.client.revokeSession(id)).toMatchObject({
        ok: false,
        status: 0,
        sent: false,
        code: "invalid",
      });
      expect(await s.client.renameSession(id, { name: "x" })).toMatchObject({
        ok: false,
        status: 0,
        sent: false,
        code: "invalid",
      });
      expect(s.sent).toEqual([]);
    }
  });

  it("exposes the prefixes it was built with", () => {
    const { client } = stub(204);
    expect([client.prefix, client.oidcPrefix]).toEqual([PREFIX, OIDC_PREFIX]);
  });
});

// Password setup and invite acceptance answer the sign-in union, pending under the rule.
describe.each([
  ["setupPassword", (c: AuthClient) => c.setupPassword({ username: "u", password: "p" })],
  [
    "inviteAcceptPassword",
    (c: AuthClient) => c.inviteAcceptPassword({ token: "t", password: "p" }),
  ],
] as const)("%s()", (_, call) => {
  it.each([
    ["signed_in", fixture("SignInOutcome")],
    ["pending", fixture("SignInOutcome.pending")],
  ])("decodes its %s arm", async (_arm, body) => {
    expect(await call(stub(200, body).client)).toMatchObject({ ok: true, data: body });
  });

  it("refuses a bare SignedInResponse", async () => {
    expect((await call(stub(200, fixture("SignedInResponse")).client)).ok).toBe(false);
  });
});

// The standard's rule 6.5: a temporary password allows one replacement and then a normal
// sign-in, so each step that writes the replacement answers credential_set, with its recovery
// code when it bound a second factor, and never a session.
describe.each([
  ["loginSetPassword", "SignInOutcome", (c: AuthClient) => c.loginSetPassword("t", "p")],
  [
    "loginSetPasskeyFinish",
    "SignInOutcome",
    (c: AuthClient) => c.loginSetPasskeyFinish(CEREMONY, credential),
  ],
  ["pendingTOTPFinish", "EnrolmentOutcome", (c: AuthClient) => c.pendingTOTPFinish("t", "123456")],
  [
    "pendingPasskeyFinish",
    "EnrolmentOutcome",
    (c: AuthClient) => c.pendingPasskeyFinish(CEREMONY, credential),
  ],
] as const)("%s()", (_, type, call) => {
  it("decodes the credential_set arm, with and without its recovery code", async () => {
    const withCode = fixture(`${type}.credentialSet`);
    expect(withCode).toEqual({ credential_set: { recovery_code: "ABCD-EFGH-JKMN-PQRS" } });
    expect(await call(stub(200, withCode).client)).toMatchObject({ ok: true, data: withCode });
    const bare = { credential_set: {} };
    expect(await call(stub(200, bare).client)).toMatchObject({ ok: true, data: bare });
  });

  it("refuses credential_set beside a session", async () => {
    const both = { ...(fixture(type) as object), credential_set: {} };
    expect((await call(stub(200, both).client)).ok).toBe(false);
    expect((await call(stub(200, { credential_set: true }).client)).ok).toBe(false);
  });
});

// A password sign-in answers signed_in or pending, never both.
describe("loginPassword()", () => {
  const signedIn = fixture("SignInOutcome");
  const pending = fixture("SignInOutcome.pending");

  it.each([
    ["signed_in", signedIn],
    ["pending", pending],
  ])("decodes its %s arm", async (_, body) => {
    const result = await stub(200, body).client.loginPassword({ username: "u", password: "p" });
    expect(result).toMatchObject({ ok: true, data: body });
  });

  it("refuses both arms at once, and a bare SignedInResponse", async () => {
    for (const body of [
      { ...(signedIn as object), ...(pending as object) },
      fixture("SignedInResponse"),
    ]) {
      expect(
        (await stub(200, body).client.loginPassword({ username: "u", password: "p" })).ok,
      ).toBe(false);
    }
  });
});
