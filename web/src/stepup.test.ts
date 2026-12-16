import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { assign } from "./navigate.js";
import { withStepUp } from "./stepup.js";
import type { AuthResult } from "./transport.js";
import type { StepUpOptions, StepUpPrompt } from "./stepup.js";
import { fakeServer, refusal } from "./test-helpers/server.js";
import type { Answer, FakeServer } from "./test-helpers/server.js";
import { forbidStorage } from "./test-helpers/storage.js";
import { assertionCredential } from "./test-helpers/credential.js";
import { fixture, isObject } from "./test-helpers/wire.js";

vi.mock("./navigate.js", () => ({ assign: vi.fn() }));

const ACTION = "POST /api/auth/sessions/revoke-others";
const ME = "GET /api/auth/me";
const STATE = "GET /api/auth/state";
const recent = refusal(403, "auth_recent_auth_required");
const noContent: Answer = { status: 204 };
const me: Answer = { status: 200, body: fixture("MeResponse") };
// The fixture's https_required lists oidc, which would hide single sign-on.
const stateWith = (o: Record<string, unknown> = {}): Answer => {
  const body = fixture("StateResponse");
  return { status: 200, body: { ...(isObject(body) ? body : {}), https_required: [], ...o } };
};
const state = stateWith();
const request: Answer = {
  status: 200,
  body: { ceremony: "c-get", public_key: { challenge: "Y2g" } },
};

forbidStorage();

beforeEach(() => {
  vi.stubGlobal("PublicKeyCredential", {});
});

const original = location.pathname + location.search + location.hash;
afterEach(() => {
  history.replaceState(history.state, "", original);
});

function run(s: FakeServer, o: Partial<StepUpOptions>): ReturnType<typeof withStepUp<void>> {
  return withStepUp(s.client, () => s.client.revokeOtherSessions(), {
    prompt: () => Promise.resolve("cancel"),
    password: () => Promise.resolve(null),
    code: () => Promise.resolve(null),
    navigate: () => {
      throw new Error("navigated");
    },
    ...o,
  });
}
const routes = (s: FakeServer): string[] => s.sent.map((x) => x.route);
const choose = (m: Awaited<ReturnType<StepUpPrompt>>): StepUpPrompt =>
  vi.fn(() => Promise.resolve(m));

describe("withStepUp: results that need no step-up", () => {
  const cases: readonly (readonly [string, Answer])[] = [
    ["a success", noContent],
    ["another refusal", refusal(403, "auth_forbidden")],
    [
      "a recent-auth refusal with a reason it does not know",
      refusal(403, "auth_recent_auth_required", "not_a_step_up_reason"),
    ],
  ];
  for (const [what, answer] of cases) {
    it(`returns ${what} as done, without a prompt or a retry`, async () => {
      const prompt = choose("password");
      const s = fakeServer({ [ACTION]: answer });
      const out = await run(s, { prompt });
      expect(out.kind).toBe("done");
      expect(prompt).not.toHaveBeenCalled();
      expect(routes(s)).toEqual([ACTION]);
    });
  }
});

describe("withStepUp: password", () => {
  it("steps up with the password and retries the action once", async () => {
    const prompt = choose("password");
    const s = fakeServer({
      [ACTION]: [recent, noContent],
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/password": noContent,
    });
    const out = await run(s, { prompt, password: () => Promise.resolve("hunter22") });
    expect(out).toMatchObject({ kind: "done", result: { ok: true, status: 204 } });
    expect(routes(s)).toEqual([ACTION, ME, STATE, "POST /api/auth/stepup/password", ACTION]);
    expect(s.sent[3]?.body).toEqual({ password: "hunter22" });
    const view = fixture("MeResponse");
    expect(prompt).toHaveBeenCalledExactlyOnceWith(isObject(view) ? view["methods"] : undefined, [
      "password",
      "passkey",
      "oidc",
      "totp",
    ]);
  });

  it("returns the retry's refusal as done and never loops", async () => {
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/password": noContent,
    });
    const out = await run(s, {
      prompt: choose("password"),
      password: () => Promise.resolve("hunter22"),
    });
    expect(out).toMatchObject({
      kind: "done",
      result: { ok: false, code: "auth_recent_auth_required" },
    });
    expect(routes(s)).toEqual([ACTION, ME, STATE, "POST /api/auth/stepup/password", ACTION]);
  });

  it("is cancelled when the user gives no password", async () => {
    const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state });
    expect(await run(s, { prompt: choose("password") })).toEqual({ kind: "cancelled" });
    expect(routes(s)).toEqual([ACTION, ME, STATE]);
  });

  it("fails without a retry when the password is refused", async () => {
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/password": refusal(401, "auth_invalid_credentials"),
    });
    const out = await run(s, {
      prompt: choose("password"),
      password: () => Promise.resolve("wrong"),
    });
    expect(out).toMatchObject({
      kind: "step-up-failed",
      error: { ok: false, status: 401, code: "auth_invalid_credentials" },
    });
    expect(routes(s)).toEqual([ACTION, ME, STATE, "POST /api/auth/stepup/password"]);
  });
});

// meWith is the MeResponse fixture, whose step_up lists every method, with the password and
// the code in it only as given.
function meWith(password: boolean, code: boolean): Answer {
  const view = fixture("MeResponse") as { methods: { step_up: string[] } };
  view.methods.step_up = view.methods.step_up.filter(
    (m) => (m !== "password" || password) && (m !== "totp" || code),
  );
  return { status: 200, body: view };
}

describe("withStepUp: code", () => {
  const STEP = "POST /api/auth/stepup/code";

  it("steps up with the code and retries the action once", async () => {
    const s = fakeServer({
      [ACTION]: [recent, noContent],
      [ME]: me,
      [STATE]: state,
      [STEP]: noContent,
    });
    const out = await run(s, { prompt: choose("totp"), code: () => Promise.resolve("123456") });
    expect(out).toMatchObject({ kind: "done", result: { ok: true, status: 204 } });
    expect(routes(s)).toEqual([ACTION, ME, STATE, STEP, ACTION]);
    expect(s.sent[3]?.body).toEqual({ code: "123456" });
  });

  it("is cancelled when the user gives no code", async () => {
    const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state });
    expect(await run(s, { prompt: choose("totp") })).toEqual({ kind: "cancelled" });
    expect(routes(s)).toEqual([ACTION, ME, STATE]);
  });

  it("fails without a retry when the code is refused", async () => {
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      [STEP]: refusal(401, "auth_code_invalid", "code_reused"),
    });
    const out = await run(s, { prompt: choose("totp"), code: () => Promise.resolve("123456") });
    expect(out).toMatchObject({ kind: "step-up-failed", error: { code: "auth_code_invalid" } });
    expect(routes(s)).toEqual([ACTION, ME, STATE, STEP]);
  });
});

describe("withStepUp: what it offers", () => {
  const cases: readonly (readonly [boolean, boolean, readonly string[]])[] = [
    [true, true, ["password", "passkey", "oidc", "totp"]],
    [false, true, ["passkey", "oidc", "totp"]],
    [true, false, ["password", "passkey", "oidc"]],
    [false, false, ["passkey", "oidc"]],
  ];
  for (const [passwordStepUp, totpUsable, offered] of cases) {
    it(`offers ${offered.join(", ")} with the password ${String(passwordStepUp)} and the code ${String(totpUsable)} in step_up`, async () => {
      const prompt = choose("cancel");
      const s = fakeServer({
        [ACTION]: recent,
        [ME]: meWith(passwordStepUp, totpUsable),
        [STATE]: state,
      });
      await run(s, { prompt });
      expect(prompt).toHaveBeenCalledExactlyOnceWith(expect.anything(), offered);
    });
  }

  for (const [choice, passwordStepUp, totpUsable] of [
    ["password", false, true],
    ["totp", true, false],
  ] as const) {
    it(`answers a ${choice} choice it did not offer cancelled, with no request`, async () => {
      const s = fakeServer({
        [ACTION]: recent,
        [ME]: meWith(passwordStepUp, totpUsable),
        [STATE]: state,
      });
      const out = await run(s, {
        prompt: choose(choice),
        password: () => Promise.resolve("hunter22"),
        code: () => Promise.resolve("123456"),
      });
      expect(out).toEqual({ kind: "cancelled" });
      expect(routes(s)).toEqual([ACTION, ME, STATE]);
    });
  }
});

// The standard's rule 4.2: a key's minting and a sign-in or trust change need a recent full
// sign-in, which an authenticator-app code alone is not, so that refusal offers no code.
describe("withStepUp: a full sign-in", () => {
  const full = refusal(403, "auth_recent_auth_required", "full_sign_in");
  const cases: readonly (readonly [boolean, readonly string[]])[] = [
    [true, ["password", "passkey", "oidc"]],
    [false, ["passkey", "oidc"]],
  ];
  for (const [passwordStepUp, offered] of cases) {
    it(`offers ${offered.join(", ")} and no code with the password ${String(passwordStepUp)} in step_up`, async () => {
      const prompt = choose("cancel");
      const s = fakeServer({ [ACTION]: full, [ME]: meWith(passwordStepUp, true), [STATE]: state });
      await run(s, { prompt });
      expect(prompt).toHaveBeenCalledExactlyOnceWith(expect.anything(), offered);
    });
  }

  it("answers a code choice cancelled, with no request", async () => {
    const s = fakeServer({ [ACTION]: full, [ME]: meWith(true, true), [STATE]: state });
    const out = await run(s, { prompt: choose("totp"), code: () => Promise.resolve("123456") });
    expect(out).toEqual({ kind: "cancelled" });
    expect(routes(s)).toEqual([ACTION, ME, STATE]);
  });

  it("steps up with a passkey and retries the action once", async () => {
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(assertionCredential() as never);
    const s = fakeServer({
      [ACTION]: [full, noContent],
      [ME]: meWith(false, true),
      [STATE]: state,
      "POST /api/auth/stepup/passkey/begin": request,
      "POST /api/auth/stepup/passkey/finish": noContent,
    });
    const out = await run(s, { prompt: choose("passkey") });
    expect(out).toMatchObject({ kind: "done", result: { ok: true, status: 204 } });
    expect(routes(s)).toEqual([
      ACTION,
      ME,
      STATE,
      "POST /api/auth/stepup/passkey/begin",
      "POST /api/auth/stepup/passkey/finish",
      ACTION,
    ]);
  });
});

describe("withStepUp: passkey", () => {
  it("reads stepped-up from the 204 finish and retries the action once", async () => {
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(assertionCredential() as never);
    const s = fakeServer({
      [ACTION]: [recent, noContent],
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/passkey/begin": request,
      "POST /api/auth/stepup/passkey/finish": noContent,
    });
    const out = await run(s, { prompt: choose("passkey") });
    expect(out).toMatchObject({ kind: "done", result: { ok: true } });
    expect(routes(s)).toEqual([
      ACTION,
      ME,
      STATE,
      "POST /api/auth/stepup/passkey/begin",
      "POST /api/auth/stepup/passkey/finish",
      ACTION,
    ]);
  });

  it("is cancelled when the user dismisses the authenticator", async () => {
    vi.spyOn(navigator.credentials, "get").mockRejectedValue(
      new DOMException("x", "NotAllowedError"),
    );
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/passkey/begin": request,
    });
    expect(await run(s, { prompt: choose("passkey") })).toEqual({ kind: "cancelled" });
    expect(routes(s)).toEqual([ACTION, ME, STATE, "POST /api/auth/stepup/passkey/begin"]);
  });

  it("fails with the ceremony's outcome and no retry", async () => {
    vi.spyOn(navigator.credentials, "get").mockResolvedValue(assertionCredential() as never);
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/passkey/begin": request,
      "POST /api/auth/stepup/passkey/finish": refusal(401, "auth_assertion_failed"),
    });
    expect(await run(s, { prompt: choose("passkey") })).toEqual({
      kind: "step-up-failed",
      error: { kind: "verification-failed" },
    });
    expect(routes(s).filter((r) => r === ACTION)).toHaveLength(1);
  });
});

describe("withStepUp: OIDC", () => {
  const START = "POST /api/auth/oidc/start/stepup";
  const start: Answer = { status: 200, body: fixture("OIDCStartResponse") };
  const url = (() => {
    const v = fixture("OIDCStartResponse");
    return isObject(v) ? v["url"] : undefined;
  })();

  it("starts with the redirect option, navigates to the IdP and never re-runs the action", async () => {
    const navigate = vi.fn();
    const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state, [START]: start });
    const out = await run(s, {
      prompt: choose("oidc"),
      redirect: "/security?continue=n",
      navigate,
    });
    expect(out).toEqual({ kind: "redirecting" });
    expect(navigate).toHaveBeenCalledExactlyOnceWith(url);
    expect(routes(s)).toEqual([ACTION, ME, STATE, START]);
    expect(s.sent[3]?.body).toEqual({ redirect: "/security?continue=n" });
  });

  const defaults: readonly (readonly [string, string, string])[] = [
    ["the path and query", `/p?q=${"a".repeat(512 - "/p?q=".length)}`, "path+query"],
    ["the path alone when the query overflows", `/p?q=${"a".repeat(513 - "/p?q=".length)}`, "/p"],
    ["/ when the path overflows", `/${"a".repeat(512)}?q=1`, "/"],
  ];
  for (const [what, at, want] of defaults) {
    it(`defaults the redirect to ${what}, within 512 UTF-8 bytes`, async () => {
      history.replaceState(history.state, "", at);
      const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state, [START]: start });
      await run(s, { prompt: choose("oidc"), navigate: vi.fn() });
      expect(s.sent[3]?.body).toEqual({
        redirect: want === "path+query" ? location.pathname + location.search : want,
      });
      if (want === "path+query") {
        expect(new TextEncoder().encode(location.pathname + location.search).length).toBe(512);
      }
    });
  }

  it("fails and navigates nowhere when the start is refused", async () => {
    const navigate = vi.fn();
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      [START]: refusal(400, "invalid_body", "redirect_too_long"),
    });
    const out = await run(s, { prompt: choose("oidc"), navigate });
    expect(out).toMatchObject({ kind: "step-up-failed", error: { status: 400 } });
    expect(navigate).not.toHaveBeenCalled();
  });

  it("navigates with location.assign by default", async () => {
    history.replaceState(history.state, "", "/security");
    const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state, [START]: start });
    const out = await withStepUp(s.client, () => s.client.revokeOtherSessions(), {
      prompt: choose("oidc"),
      password: () => Promise.resolve(null),
      code: () => Promise.resolve(null),
    });
    expect(out).toEqual({ kind: "redirecting" });
    expect(assign).toHaveBeenCalledExactlyOnceWith(url);
    expect(s.sent[3]?.body).toEqual({ redirect: "/security" });
  });
});

describe("withStepUp: no step-up", () => {
  it("is cancelled when the prompt cancels", async () => {
    const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state });
    expect(await run(s, { prompt: choose("cancel") })).toEqual({ kind: "cancelled" });
    expect(routes(s)).toEqual([ACTION, ME, STATE]);
  });

  it("fails without a prompt when the account's methods cannot be read", async () => {
    const prompt = choose("password");
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: refusal(503, "accounts_unavailable"),
      [STATE]: state,
    });
    expect(await run(s, { prompt })).toMatchObject({
      kind: "step-up-failed",
      error: { status: 503, code: "accounts_unavailable" },
    });
    expect(prompt).not.toHaveBeenCalled();
  });
});

// WebAuthn Level 3 §5.1.4: the step-up's signal ends its get() prompt.
describe("withStepUp: the passkey signal", () => {
  it("passes its signal to the prompt and answers an abort cancelled, with no finish", async () => {
    const abort = new AbortController();
    const get = vi.spyOn(navigator.credentials, "get").mockImplementation(
      ((o: CredentialRequestOptions) =>
        new Promise((_, reject) => {
          o.signal?.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
          abort.abort();
        })) as never,
    );
    const s = fakeServer({
      [ACTION]: recent,
      [ME]: me,
      [STATE]: state,
      "POST /api/auth/stepup/passkey/begin": request,
    });
    expect(await run(s, { prompt: choose("passkey"), signal: abort.signal })).toEqual({
      kind: "cancelled",
    });
    expect((get.mock.calls[0]?.[0] as CredentialRequestOptions).signal).toBe(abort.signal);
    expect(routes(s)).toEqual([ACTION, ME, STATE, "POST /api/auth/stepup/passkey/begin"]);
  });

  it("sends no begin for a signal already aborted", async () => {
    const get = vi.spyOn(navigator.credentials, "get");
    const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: state });
    const out = await run(s, { prompt: choose("passkey"), signal: AbortSignal.abort() });
    expect(out).toEqual({ kind: "cancelled" });
    expect(get).not.toHaveBeenCalled();
    expect(routes(s)).toEqual([ACTION, ME, STATE]);
  });
});

// An app's own action reads its refusal through the client's refusal hook, as the
// client's own calls do, so a code and reason only in the body still decide the step-up.
describe("withStepUp: an app's own action", () => {
  const own =
    (reason: string): (() => Promise<AuthResult<void>>) =>
    () =>
      Promise.resolve({
        ok: false,
        status: 403,
        error: "Forbidden",
        body: { code: "auth_recent_auth_required", reason },
      });

  it("offers no code for a full_sign_in reason its body carries", async () => {
    const prompt = choose("cancel");
    const s = fakeServer({ [ME]: me, [STATE]: state });
    await withStepUp(s.client, own("full_sign_in"), {
      prompt,
      password: () => Promise.resolve(null),
      code: () => Promise.resolve(null),
    });
    expect(prompt).toHaveBeenCalledExactlyOnceWith(expect.anything(), [
      "password",
      "passkey",
      "oidc",
    ]);
  });

  it("returns a reason its body carries and withStepUp does not know as done", async () => {
    const prompt = choose("password");
    const s = fakeServer({});
    const out = await withStepUp(s.client, own("not_a_step_up_reason"), {
      prompt,
      password: () => Promise.resolve(null),
      code: () => Promise.resolve(null),
    });
    expect(out).toMatchObject({ kind: "done", result: { reason: "not_a_step_up_reason" } });
    expect(prompt).not.toHaveBeenCalled();
    expect(routes(s)).toEqual([]);
  });
});

// The server's step_up decides every method; a passkey is offered only where the server's
// host-qualified state offers one too.
describe("withStepUp: the methods the account can use here", () => {
  const view = fixture("MeResponse");
  const meMethods = (m: Record<string, unknown>): Answer => {
    const methods = isObject(view) && isObject(view["methods"]) ? view["methods"] : {};
    return {
      status: 200,
      body: { ...(isObject(view) ? view : {}), methods: { ...methods, ...m } },
    };
  };
  const cases: readonly (readonly [string, Answer, Answer, readonly string[]])[] = [
    ["passkeys off on this host", me, stateWith({ passkeys: false }), ["password", "oidc", "totp"]],
    [
      "a step_up without a passkey",
      meMethods({ step_up: ["password", "oidc", "totp"] }),
      state,
      ["password", "oidc", "totp"],
    ],
    ["a step_up of single sign-on only", meMethods({ step_up: ["oidc"] }), state, ["oidc"]],
  ];
  for (const [what, meAnswer, stateAnswer, offered] of cases) {
    it(`offers ${offered.join(", ")} with ${what}`, async () => {
      const prompt = choose("cancel");
      const s = fakeServer({ [ACTION]: recent, [ME]: meAnswer, [STATE]: stateAnswer });
      await run(s, { prompt });
      expect(prompt).toHaveBeenCalledExactlyOnceWith(expect.anything(), offered);
    });
  }

  it("reads no state when step_up lists no passkey", async () => {
    const prompt = choose("cancel");
    const s = fakeServer({ [ACTION]: recent, [ME]: meMethods({ step_up: ["password", "totp"] }) });
    await run(s, { prompt });
    expect(prompt).toHaveBeenCalledExactlyOnceWith(expect.anything(), ["password", "totp"]);
    expect(routes(s)).toEqual([ACTION, ME]);
  });

  for (const [what, answer] of [
    ["a mount without authState", refusal(404, "not_found")],
    ["accounts unavailable", refusal(503, "accounts_unavailable")],
  ] as const) {
    it(`offers every method but the passkey when the state cannot be read: ${what}`, async () => {
      const prompt = choose("cancel");
      const s = fakeServer({ [ACTION]: recent, [ME]: me, [STATE]: answer });
      await run(s, { prompt });
      expect(prompt).toHaveBeenCalledExactlyOnceWith(expect.anything(), [
        "password",
        "oidc",
        "totp",
      ]);
    });
  }
});
