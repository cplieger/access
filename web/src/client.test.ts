import { createFetch } from "@cplieger/reactive/fetch";
import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { createAuthClient } from "./client.js";
import type { AuthCode, AuthReason } from "./wire.js";
import { authCode, authReason, parseTokenView } from "./wire.js";
import type {
  AuthClient,
  AuthClientOptions,
  PublicKeyCredentialJSON,
  Refusal,
  RemovalOptions,
  Settled,
} from "./client.js";
import { completePendingLink, confirmPendingLink, pendingLink, startOIDC } from "./oidc.js";
import type { StepUpResult } from "./stepup.js";
import type { AuthErr, AuthRequestOptions, AuthResult, AuthTransport } from "./transport.js";
import { fakeServer } from "./test-helpers/server.js";
import { binding, bindings, CEREMONY, CREATION, credential } from "./test-helpers/bindings.js";
import type { Binding } from "./test-helpers/bindings.js";
import { fixture, queries, routes } from "./test-helpers/wire.js";
import type { WireRoute } from "./test-helpers/wire.js";

const PREFIX = "/api/auth";
const OIDC_PREFIX = "/api/auth/oidc";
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
function stub(
  status: number,
  body?: unknown,
  options: Pick<AuthClientOptions, "trustedDevice"> = {},
): Stub {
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
    ...options,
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

// A well-known route is read by password and credential managers, never by the client.
// A page signs in with a session, so a route for API keys alone has no client method.
const jsonRoutes = routes.filter((r) => r.kind === "json" && !r.well_known && r.class !== "key");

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

// Method and TokenPurpose take app-defined values (types.go), a right is named by its app, and
// the server returns them as stored.
describe("app-defined methods, rights and purposes", () => {
  const me = fixture("MeResponse") as {
    user: object;
    session: object;
    methods: object;
  };
  const rights = [{ name: "moderate", counts: true }];
  const user = { ...(fixture("UserView") as object), rights };
  const account = { ...me.user, rights };
  const session = { ...(fixture("SessionView") as object), method: "agent" };
  const token = {
    ...(fixture("TokenView") as object),
    rights: ["moderate"],
    purpose: "app_purpose",
  };
  const signedIn = { ...(fixture("SignedInResponse") as object), user: account };
  const appMe = {
    ...me,
    user: account,
    session: { ...me.session, method: "agent" },
    methods: { ...me.methods, locks: ["agent"] },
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
    ["a right without a name", { ...user, rights: [{ name: "", counts: true }] }],
    ["a right that does not say whether it counts", { ...user, rights: [{ name: "moderate" }] }],
  ])("adminUsers() refuses %s", async (_, u) => {
    expect((await stub(200, [u]).client.adminUsers()).ok).toBe(false);
  });
});

describe("the route table", () => {
  it("binds every JSON route to exactly one client method, and every method to one route", () => {
    const { client } = stub(204);
    // request is an app's own call, on no route of the table.
    const methods = Object.keys(client).filter(
      (k) => k !== "request" && typeof client[k as keyof AuthClient] === "function",
    );
    expect(methods).toHaveLength(96);
    expect(jsonRoutes).toHaveLength(96);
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

  it("offers no admin call that resets a second factor or replaces a link", () => {
    const { client } = stub(204);
    for (const name of ["adminResetSecondFactor", "adminRelinkOIDC"]) {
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
    const { client, sent } = stub(route.status, answer);
    const result = await b.call(client, request as never);

    expect(sent).toHaveLength(1);
    const req = sent[0];
    expect(req?.method).toBe(route.method);
    expect(req?.url.pathname).toBe(expectedPath(route));
    expect(req?.url.search).toBe(b.search ?? "");
    // The route's request_headers are what it requires beside its body: a finish's ceremony.
    expect(b.credential === true).toBe(route.request_headers.length > 0);
    expect(req?.body).toEqual(b.credential === true ? credential : request);
    expect(req?.headers.has("X-Auth-Ceremony")).toBe(
      route.request_headers.includes("X-Auth-Ceremony"),
    );
    for (const name of route.request_headers) {
      expect(req?.headers.get(name), name).toBe(CEREMONY);
    }
    expect(req?.headers.get("Content-Type")).toBe(
      req?.body === undefined ? null : "application/json",
    );
    expect(result).toMatchObject({ ok: true, data: answer });
  });

  it(`${b.method} says a trusted device only on a route that can sign in, and only when ticked`, async () => {
    for (const ticked of [true, false, undefined]) {
      const { client, sent } = stub(route.status, responseBody(route, b), {
        ...(ticked === undefined ? {} : { trustedDevice: () => ticked }),
      });
      await b.call(client, request as never);
      expect(sent[0]?.headers.get("X-Auth-Trusted-Device"), String(ticked)).toBe(
        ticked === true && route.trusts_device ? "true" : null,
      );
    }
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

  // The standard's rules 5.1 and 11.8, W3C Secure Contexts §3.1 and WHATWG URL's origin: every
  // call, the plain route's included, goes only to a secure origin and the page's own.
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
      "authActivity",
      "authAdminSSOReadiness",
      "authAdminSecurityLog",
    ]);
  });

  it("adminSSOReadiness sends its mode as the route's one query key", async () => {
    const s = stub(200, fixture("Readiness"));
    await s.client.adminSSOReadiness("only");
    expect(keys(s)).toEqual(queries.get("authAdminSSOReadiness"));
    expect(s.sent[0]?.url.searchParams.get("mode")).toBe("only");
  });

  it("activity can send exactly its route's keys", async () => {
    const s = stub(200, fixture("ActivityView"));
    await s.client.activity({ seqFrom: 4, seqTo: 5, kind: ["signed_in"], limit: 6, sort: "seq" });
    expect(Object.fromEntries(s.sent[0]?.url.searchParams ?? [])).toEqual({
      seq_from: "4",
      seq_to: "5",
      kind: "signed_in",
      limit: "6",
      sort: "seq",
    });
    expect(keys(s)).toEqual(queries.get("authActivity"));
  });

  it("adminUsers sends /users with no query", async () => {
    const all = stub(200, [fixture("UserView")]);
    await all.client.adminUsers();
    expect(all.sent.map((r) => r.url.pathname + r.url.search)).toEqual([`${PREFIX}/users`]);
  });

  it("adminSecurityLog sends GET /security-log with no query, and no kinds for an empty list", async () => {
    for (const q of [undefined, {}, { kind: [] }]) {
      const s = stub(200, fixture("SecurityLogView"));
      const result = await s.client.adminSecurityLog(q);
      expect(s.sent.map((r) => `${r.method} ${r.url.pathname}${r.url.search}`)).toEqual([
        `GET ${PREFIX}/security-log`,
      ]);
      expect(result).toMatchObject({ ok: true, data: fixture("SecurityLogView") });
    }
  });

  // WHATWG URL "application/x-www-form-urlencoded": a list is one name-value pair per element.
  it("adminSecurityLog sends kind as repeated keys", async () => {
    const s = stub(200, fixture("SecurityLogView"));
    await s.client.adminSecurityLog({ user: 3, kind: ["a.b", "signed_in"], limit: 20 });
    expect(s.sent.map((r) => r.url.search)).toEqual(["?user=3&kind=a.b&kind=signed_in&limit=20"]);
    expect(s.sent[0]?.url.searchParams.getAll("kind")).toEqual(["a.b", "signed_in"]);
  });

  it("adminSecurityLog sends its order beside its bounds", async () => {
    const s = stub(200, fixture("SecurityLogView"));
    await s.client.adminSecurityLog({ sort: "seq" });
    await s.client.adminSecurityLog({ seqFrom: 51, sort: "-seq" });
    expect(s.sent.map((r) => r.url.search)).toEqual(["?sort=seq", "?seq_from=51&sort=-seq"]);
  });

  it("adminSecurityLog can send exactly its route's keys", async () => {
    const s = stub(200, fixture("SecurityLogView"));
    await s.client.adminSecurityLog({
      user: 1,
      actor: 2,
      actorKey: 3,
      seqFrom: 4,
      seqTo: 5,
      kind: ["signed_in"],
      limit: 6,
      sort: "seq",
    });
    expect(Object.fromEntries(s.sent[0]?.url.searchParams ?? [])).toEqual({
      user: "1",
      actor: "2",
      actor_key: "3",
      seq_from: "4",
      seq_to: "5",
      kind: "signed_in",
      limit: "6",
      sort: "seq",
    });
    expect(keys(s)).toEqual(queries.get("authAdminSecurityLog"));
  });

  it("adminSecurityLog gives a refused filter's log_kind reason as an AuthReason", async () => {
    const body = { code: "bad_query", error: "x", reason: "log_kind" };
    const result = await stub(400, body).client.adminSecurityLog({ kind: ["a.b,"] });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      const reason = authReason(result);
      expectTypeOf(reason).toEqualTypeOf<AuthReason | undefined>();
      expect(reason).toBe("log_kind");
    }
  });

  // RFC 6750 §2: a request carrying the session cookie and a Bearer key is refused 400
  // auth_mixed_credentials, a known AuthCode, with no reason.
  it("me gives a cookie-and-key refusal as the auth_mixed_credentials AuthCode", async () => {
    const body = { code: "auth_mixed_credentials", error: "x" };
    const result = await stub(400, body).client.me();
    expect(result).toMatchObject({ ok: false, status: 400, code: "auth_mixed_credentials", body });
    if (!result.ok) {
      const code = authCode(result);
      expectTypeOf(code).toEqualTypeOf<AuthCode | undefined>();
      expect(code).toBe("auth_mixed_credentials");
      expect(authReason(result)).toBeUndefined();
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
    const r = await nested(409, envelope, fromError).createKey({ label: "ci", rights: ["read"] });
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

  it("keeps every field of a failure whose fields sit on its prototype", async () => {
    const failure: Required<AuthErr> = {
      ok: false,
      status: 409,
      sent: true,
      error: "x",
      code: "top",
      reason: "top",
      serverMessage: "the server's message",
      requestId: "req-1",
      redirected: true,
      body: envelope,
      headers: new Headers({ "X-Request-Id": "req-1" }),
    };
    const held = Object.create(
      Object.defineProperties(
        {},
        Object.fromEntries(Object.entries(failure).map(([k, v]) => [k, { get: () => v }])),
      ),
    ) as AuthErr;
    const r = await createAuthClient({
      fetch: { requestRaw: <T>(): Promise<AuthResult<T>> => Promise.resolve(held) },
      prefix: PREFIX,
      oidcPrefix: OIDC_PREFIX,
      refusal: fromError,
    }).me();
    expect(r).toEqual({ ...failure, code: "invalid_body", reason: "label_empty" });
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

// Every answer is read through refusal once, where it arrives, so every result a client call
// or a helper answers is Settled, withStepUp's done result included, and none is read again.
type SettledCall = (...args: never[]) => Promise<Settled<unknown>>;
type Unsettled = {
  [K in keyof AuthClient]: AuthClient[K] extends string | SettledCall ? never : K;
}[keyof AuthClient];
expectTypeOf<Unsettled>().toEqualTypeOf<never>();
expectTypeOf(startOIDC).toExtend<SettledCall>();
expectTypeOf(pendingLink).toExtend<SettledCall>();
expectTypeOf(confirmPendingLink).toExtend<SettledCall>();
expectTypeOf(completePendingLink).toExtend<SettledCall>();
expectTypeOf<Extract<StepUpResult<number>, { kind: "done" }>["result"]>().toEqualTypeOf<
  Settled<number>
>();
expectTypeOf<AuthResult<number>>().not.toExtend<Settled<number>>();

// An app's own call goes through the client's transport and destination rule, and its error
// answer is read as the client reads its own.
describe("request", () => {
  const decodeCount = (v: unknown): number => {
    if (typeof v !== "object" || v === null || typeof (v as { n?: unknown }).n !== "number") {
      throw new TypeError("not a count");
    }
    return (v as { n: number }).n;
  };

  it("sends the app's method, path and body once, with no prefix, and decodes the answer", async () => {
    const { client, sent } = stub(200, { n: 3 });
    const r = await client.request("PATCH", "/app/items/7", {
      body: { n: 2 },
      decoder: decodeCount,
    });
    expectTypeOf(r).toEqualTypeOf<Settled<number | undefined>>();
    expect(r).toMatchObject({ ok: true, status: 200, data: 3 });
    expect(sent.map((x) => [x.method, x.url.origin, x.url.pathname, x.body])).toEqual([
      ["PATCH", location.origin, "/app/items/7", { n: 2 }],
    ]);
  });

  it("answers an empty 2xx as undefined data, and a body with no decoder as unknown", async () => {
    const empty = await stub(204).client.request("PUT", "/app/items/7", { decoder: decodeCount });
    expect(empty).toMatchObject({ ok: true, status: 204, data: undefined });
    const raw = await stub(200, { any: "thing" }).client.request("GET", "/app/items/7");
    expectTypeOf(raw).toEqualTypeOf<Settled<unknown>>();
    expect(raw).toMatchObject({ ok: true, data: { any: "thing" } });
  });

  it("hands the transport every option it is given, each read by name", async () => {
    const options: Required<Omit<AuthRequestOptions<number>, "redirect">> = {
      body: { n: 2 },
      headers: { "X-Item": "7" },
      signal: new AbortController().signal,
      decoder: decodeCount,
      ignoreBody: false,
      expect: "h-own",
    };
    const held = Object.create(
      Object.defineProperties(
        {},
        Object.fromEntries(
          Object.entries(options).map(([k, v]) => {
            let reads = 0;
            const get = (): unknown => {
              reads++;
              if (reads > 1) {
                throw new Error(`${k} read twice`);
              }
              return v;
            };
            return [k, { get }];
          }),
        ),
      ),
    ) as typeof options;
    const handed: unknown[] = [];
    const client = createAuthClient({
      fetch: {
        requestRaw<T>(_m: string, _p: string, o?: AuthRequestOptions<T>): Promise<AuthResult<T>> {
          handed.push(o);
          return Promise.resolve(NO_CONTENT as AuthResult<T>);
        },
      },
      prefix: PREFIX,
      oidcPrefix: OIDC_PREFIX,
    });
    await client.request("POST", "/app/items", held);
    expect(handed).toEqual([{ ...options, redirect: "error" }]);
  });

  it("sends null options as none", async () => {
    const { client, handed } = recording(NO_CONTENT);
    expect((await client.request("GET", "/app/items", null as never)).ok).toBe(true);
    expect(handed).toEqual([
      { path: new URL("/app/items", location.href).href, redirect: "error" },
    ]);
  });

  it("sends nothing for options it cannot read", async () => {
    const { client, handed } = recording(NO_CONTENT);
    const unreadable = Object.defineProperty({}, "body", {
      get: () => {
        throw new Error("unreadable");
      },
    });
    expect(await client.request("POST", "/app/items", unreadable)).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code: "invalid",
    });
    expect(handed).toEqual([]);
  });

  it("decodes a 2xx body that is not the app's type as a decode failure", async () => {
    const r = await stub(200, { n: "3" }).client.request("GET", "/app/items/7", {
      decoder: decodeCount,
    });
    expect(r).toMatchObject({ ok: false, status: 200, code: "decode" });
  });

  // WHATWG Fetch §4.4, HTTP-redirect fetch: a followed 307 or 308 resends the body to the
  // redirect's target.
  it('hands the transport the absolute URL with redirect "error", whatever it is given', async () => {
    const { client, handed } = recording(NO_CONTENT);
    // @ts-expect-error: an app's call takes no redirect choice
    await client.request("POST", "/app/items", { redirect: "follow" });
    expect(handed).toEqual([
      { path: new URL("/app/items", location.href).href, redirect: "error" },
    ]);
  });

  it.each([
    [
      "a protocol-relative path to another loopback origin",
      undefined,
      `//127.0.0.1:${location.port}/app/items` as `/${string}`,
      "auth_cross_origin",
    ],
    ["a base on another origin", "https://other.test", "/app/items", "auth_cross_origin"],
    ["a plain base", "http://app.test", "/app/items", "auth_https_required"],
  ] as const)("sends nothing for %s", async (_, base, path, code) => {
    const { client, handed } = recording(NO_CONTENT, base);
    expect(await client.request("GET", path)).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code,
    });
    expect(handed).toEqual([]);
  });

  // A path without a leading / would resolve under base's own path.
  it("sends nothing for a path that does not start with /", async () => {
    const { client, handed } = recording(NO_CONTENT, "https://app.test/area/page");
    expect(await client.request("GET", "app/items" as `/${string}`)).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code: "invalid",
    });
    expect(await client.request("GET", undefined as never)).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code: "invalid",
    });
    const unrooted = (prefix: string, oidcPrefix: string): AuthClient =>
      createAuthClient({
        fetch: { requestRaw: () => Promise.reject(new Error("sent")) },
        base: "https://app.test/area/page",
        prefix,
        oidcPrefix,
      });
    const refused = { ok: false, status: 0, sent: false, code: "invalid" };
    expect(await unrooted("api/auth", OIDC_PREFIX).me()).toMatchObject(refused);
    expect(await unrooted(PREFIX, "api/auth/oidc").oidcStartSignIn({})).toMatchObject(refused);
    expect(handed).toEqual([]);
  });

  it("reads its error answer through refusal once", async () => {
    let reads = 0;
    const fetchFn = (): Promise<Response> =>
      Promise.resolve(
        new Response(
          JSON.stringify({ error: { code: "auth_recent_auth_required", reason: "full_sign_in" } }),
          {
            status: 403,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
    const client = createAuthClient({
      fetch: createFetch({ fetchFn: fetchFn as typeof fetch }),
      prefix: PREFIX,
      oidcPrefix: OIDC_PREFIX,
      refusal: (b) => {
        reads++;
        const e = (b as { error?: Refusal }).error;
        return { ...e };
      },
    });
    const r = await client.request("DELETE", "/app/items/7");
    expect(r.ok ? undefined : [r.status, authCode(r), authReason(r)]).toEqual([
      403,
      "auth_recent_auth_required",
      "full_sign_in",
    ]);
    expect(reads).toBe(1);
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

// Three wrong tries are free, then the server asks for the proof of a task.
describe("loginPassword() with solve", () => {
  const refusal = { code: "auth_task_required", detail: "Solve a task first." };
  const login = { username: "u", password: "p" };
  const answers = (...of: readonly (readonly [number, unknown])[]) => {
    const sent: { path: string; body: unknown }[] = [];
    const left = [...of];
    const client = createAuthClient({
      prefix: PREFIX,
      oidcPrefix: OIDC_PREFIX,
      fetch: createFetch({
        fetchFn: ((input: RequestInfo | URL, init?: RequestInit) => {
          const raw = init?.body;
          sent.push({
            path: new URL(String(input), "https://app.example").pathname.slice(PREFIX.length),
            body: typeof raw === "string" ? (JSON.parse(raw) as unknown) : raw,
          });
          const [status, body] = left.shift() ?? [500, {}];
          return Promise.resolve(
            new Response(JSON.stringify(body), {
              status,
              headers: { "Content-Type": "application/json" },
            }),
          );
        }) as typeof fetch,
      }),
    });
    return { client, sent };
  };
  const { task } = fixture("LoginTaskResponse") as { task: string };

  it("solves one task and sends the same try again with its proof", async () => {
    const { client, sent } = answers(
      [403, refusal],
      [200, { task }],
      [200, fixture("SignInOutcome")],
    );
    const solve = vi.fn((t: string) => Promise.resolve(`solved-${t}`));
    expect((await client.loginPassword(login, { solve })).ok).toBe(true);
    expect(solve.mock.calls).toEqual([[task]]);
    expect(sent).toEqual([
      { path: "/login/password", body: login },
      { path: "/login/task", body: undefined },
      { path: "/login/password", body: { ...login, solved_task: `solved-${task}` } },
    ]);
  });

  it("sends what was sent first, whatever the page writes meanwhile", async () => {
    const { client, sent } = answers(
      [403, refusal],
      [200, { task }],
      [200, fixture("SignInOutcome")],
    );
    const typed = { ...login };
    const solve = (): Promise<string> => {
      typed.username = "somebody-else";
      return Promise.resolve("proof");
    };
    await client.loginPassword(typed, { solve });
    expect(sent[2]?.body).toEqual({ ...login, solved_task: "proof" });
  });

  it("asks once, whatever the second answer is", async () => {
    const { client, sent } = answers([403, refusal], [200, { task }], [403, refusal]);
    const res = await client.loginPassword(login, { solve: () => Promise.resolve("proof") });
    expect(res.ok ? undefined : authCode(res)).toBe("auth_task_required");
    expect(sent).toHaveLength(3);
  });

  it("answers the refusal when nobody solves it, or the person has left", async () => {
    for (const options of [undefined, {}, { solve: () => Promise.resolve(undefined) }]) {
      const { client, sent } = answers([403, refusal], [200, { task }]);
      const res = await client.loginPassword(login, options);
      expect(res.ok ? undefined : authCode(res)).toBe("auth_task_required");
      expect(sent.filter((s) => s.path === "/login/password")).toHaveLength(1);
    }
  });

  it("answers why there is no task", async () => {
    const busy = { code: "auth_busy", detail: "Busy." };
    const { client, sent } = answers([403, refusal], [503, busy]);
    const solve = vi.fn(() => Promise.resolve("proof"));
    const res = await client.loginPassword(login, { solve });
    expect(res.ok ? undefined : authCode(res)).toBe("auth_busy");
    expect(solve).not.toHaveBeenCalled();
    expect(sent).toHaveLength(2);
  });

  it("solves nothing for another refusal", async () => {
    const { client, sent } = answers([401, { code: "auth_invalid_credentials", detail: "Wrong." }]);
    const solve = vi.fn(() => Promise.resolve("proof"));
    expect((await client.loginPassword(login, { solve })).ok).toBe(false);
    expect(solve).not.toHaveBeenCalled();
    expect(sent).toHaveLength(1);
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
