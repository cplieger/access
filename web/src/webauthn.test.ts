import { afterEach, describe, expect, it, vi } from "vitest";
import { fakeServer, refusal } from "./test-helpers/server.js";
import type { Answer } from "./test-helpers/server.js";
import { fixture, isObject } from "./test-helpers/wire.js";
import type { AuthClient } from "./client.js";
import type { AuthResult } from "./transport.js";
import { authCode } from "./wire.js";
import {
  acceptInviteWithPasskey,
  passkeySupport,
  registerPasskey,
  sendSignals,
  signInWithPasskey,
  loginSecondPasskey,
  loginSetPasskey,
  pendingPasskey,
  signUpWithPasskey,
  passkeyProof,
  stepUpWithPasskey,
  toCreationOptions,
  toRequestOptions,
} from "./webauthn.js";
import { forbidStorage } from "./test-helpers/storage.js";
import {
  assertionCredential,
  assertionJSON,
  attestationCredential,
  attestationJSON,
} from "./test-helpers/credential.js";

forbidStorage();

const CRED_ID = "Y3JlZA";

const creation: Answer = {
  status: 200,
  body: {
    ceremony: "c-create",
    public_key: {
      challenge: "Y2g",
      rp: { name: "App" },
      user: { id: "aGFuZGxl", name: "alice", displayName: "Alice" },
      pubKeyCredParams: [{ alg: -7, type: "public-key" }],
      extensions: { credProps: true },
    },
  },
};
const request: Answer = {
  status: 200,
  body: { ceremony: "c-get", public_key: { challenge: "Y2g", rpId: "rp.example" } },
};
const ok = (name: string): Answer => ({ status: 200, body: fixture(name) });
const noContent: Answer = { status: 204 };

function credentialsCreate(impl: () => Promise<unknown>): ReturnType<typeof vi.fn> {
  const f = vi.fn(impl);
  vi.spyOn(navigator.credentials, "create").mockImplementation(f as never);
  return f;
}
function credentialsGet(impl: () => Promise<unknown>): ReturnType<typeof vi.fn> {
  const f = vi.fn(impl);
  vi.spyOn(navigator.credentials, "get").mockImplementation(f as never);
  return f;
}
const resolves = (): Promise<unknown> => Promise.resolve(assertionCredential());
const attests = (): Promise<unknown> => Promise.resolve(attestationCredential());
const throws = (name: string) => (): Promise<unknown> =>
  Promise.reject(name === "" ? new TypeError("not a DOMException") : new DOMException("x", name));

// A platform with no parse*FromJSON and no signals, so the ceremonies use the base64url
// fallback and no test reaches the real authenticator.
function bareplatform(extra: Record<string, unknown> = {}): void {
  vi.stubGlobal("PublicKeyCredential", { ...extra });
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the DOMException outcome mapping", () => {
  // Every name classifyDOMException handles, its default arm and a throw that is no DOMException.
  const names = [
    "TimeoutError",
    "AbortError",
    "NotAllowedError",
    "InvalidStateError",
    "SecurityError",
    "",
  ];
  const signIn: Record<string, unknown> = {
    TimeoutError: { kind: "timeout" },
    AbortError: { kind: "cancelled" },
    NotAllowedError: { kind: "cancelled" },
    InvalidStateError: { kind: "failed", error: "InvalidStateError" },
    SecurityError: { kind: "failed", error: "SecurityError" },
    "": { kind: "failed", error: "" },
  };
  const register: Record<string, unknown> = {
    ...signIn,
    InvalidStateError: { kind: "duplicate" },
  };

  for (const name of names) {
    it(`get leg: ${name || "a non-DOMException throw"}`, async () => {
      bareplatform();
      credentialsGet(throws(name));
      const s = fakeServer({ "POST /api/auth/login/passkey/begin": request });
      expect(await signInWithPasskey(s.client)).toEqual(signIn[name]);
      expect(s.sent.map((x) => x.route)).toEqual(["POST /api/auth/login/passkey/begin"]);

      const u = fakeServer({ "POST /api/auth/stepup/passkey/begin": request });
      expect(await stepUpWithPasskey(u.client)).toEqual(signIn[name]);
      expect(u.sent).toHaveLength(1);
    });

    it(`create leg: ${name || "a non-DOMException throw"}`, async () => {
      bareplatform();
      credentialsCreate(throws(name));
      const s = fakeServer({ "POST /api/auth/passkeys/begin": creation });
      expect(await registerPasskey(s.client)).toEqual(register[name]);
      expect(s.sent.map((x) => x.route)).toEqual(["POST /api/auth/passkeys/begin"]);
    });
  }

  it("a ceremony the browser resolves with no credential is cancelled", async () => {
    bareplatform();
    credentialsGet(() => Promise.resolve(null));
    credentialsCreate(() => Promise.resolve(null));
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/passkeys/begin": creation,
    });
    expect(await signInWithPasskey(s.client)).toEqual({ kind: "cancelled" });
    expect(await registerPasskey(s.client)).toEqual({ kind: "cancelled" });
    expect(s.sent).toHaveLength(2);
  });
});

describe("signInWithPasskey", () => {
  it("runs the conditional ceremony and finishes with the ceremony header", async () => {
    bareplatform();
    const get = credentialsGet(resolves);
    const abort = new AbortController();
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": ok("CeremonyResponse"),
      "POST /api/auth/login/passkey/finish": ok("SignedInResponse"),
    });
    const out = await signInWithPasskey(s.client, {
      mediation: "conditional",
      signal: abort.signal,
    });
    expect(out).toEqual({ kind: "signed-in", result: fixture("SignedInResponse") });
    expect(s.sent.map((x) => x.route)).toEqual([
      "POST /api/auth/login/passkey/begin",
      "POST /api/auth/login/passkey/finish",
    ]);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c1");
    expect(s.sent[1]?.body).toEqual(assertionJSON);
    const arg = get.mock.calls[0]?.[0] as CredentialRequestOptions;
    expect(arg.mediation).toBe("conditional");
    expect(arg.signal).toBe(abort.signal);
    expect([...new Uint8Array(arg.publicKey?.challenge as ArrayBuffer)]).toEqual([
      ...new TextEncoder().encode("challenge"),
    ]);
  });

  it("sends no mediation key and no signal when none is given", async () => {
    bareplatform();
    const get = credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/login/passkey/finish": ok("SignedInResponse"),
    });
    expect((await signInWithPasskey(s.client)).kind).toBe("signed-in");
    expect(s.sent[0]?.route).toBe("POST /api/auth/login/passkey/begin");
    const arg = get.mock.calls[0]?.[0] as CredentialRequestOptions;
    expect("mediation" in arg).toBe(false);
    expect("signal" in arg).toBe(false);
  });

  it("returns a begin refusal as failed without asking the authenticator", async () => {
    bareplatform();
    const get = credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": refusal(503, "auth_passkeys_unavailable"),
    });
    const out = await signInWithPasskey(s.client);
    expect(out).toMatchObject({
      kind: "failed",
      error: { ok: false, status: 503, code: "auth_passkeys_unavailable" },
    });
    expect(get).not.toHaveBeenCalled();
  });

  it("refuses creation options from a get route as a decode failure", async () => {
    bareplatform();
    const get = credentialsGet(resolves);
    const s = fakeServer({ "POST /api/auth/login/passkey/begin": creation });
    expect(await signInWithPasskey(s.client)).toMatchObject({
      kind: "failed",
      error: { ok: false, status: 200, code: "decode" },
    });
    expect(get).not.toHaveBeenCalled();
    expect(s.sent).toHaveLength(1);
  });

  const refused: readonly (readonly [string, number, unknown])[] = [
    ["auth_ceremony_invalid", 400, { kind: "ceremony-expired" }],
    ["auth_assertion_failed", 401, { kind: "verification-failed" }],
  ];
  for (const [code, status, want] of refused) {
    it(`maps a finish ${code} for sign-in and step-up`, async () => {
      bareplatform();
      credentialsGet(resolves);
      const s = fakeServer({
        "POST /api/auth/login/passkey/begin": request,
        "POST /api/auth/login/passkey/finish": refusal(status, code),
        "POST /api/auth/stepup/passkey/begin": request,
        "POST /api/auth/stepup/passkey/finish": refusal(status, code),
      });
      expect(await signInWithPasskey(s.client)).toEqual(want);
      expect(await stepUpWithPasskey(s.client)).toEqual(want);
    });
  }

  it("returns any other finish refusal as failed with the server's error", async () => {
    bareplatform();
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/login/passkey/finish": refusal(429, "rate_limited"),
    });
    expect(await signInWithPasskey(s.client)).toMatchObject({
      kind: "failed",
      error: { status: 429, code: "rate_limited" },
    });
  });

  it("signals an unknown credential to the provider with the ceremony's RP ID", async () => {
    const signalUnknownCredential = vi.fn(() => Promise.resolve());
    bareplatform({ signalUnknownCredential });
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/login/passkey/finish": refusal(401, "auth_unknown_credential"),
    });
    expect(await signInWithPasskey(s.client)).toEqual({ kind: "unknown-credential" });
    expect(signalUnknownCredential).toHaveBeenCalledExactlyOnceWith({
      rpId: "rp.example",
      credentialId: CRED_ID,
    });
  });

  it("falls back to this page's host when the options name no RP ID", async () => {
    const signalUnknownCredential = vi.fn(() => Promise.reject(new Error("refused")));
    bareplatform({ signalUnknownCredential });
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/stepup/passkey/begin": {
        status: 200,
        body: { ceremony: "c1", public_key: { challenge: "Y2hhbGxlbmdl" } },
      },
      "POST /api/auth/stepup/passkey/finish": refusal(401, "auth_unknown_credential"),
    });
    expect(await stepUpWithPasskey(s.client)).toEqual({ kind: "unknown-credential" });
    expect(signalUnknownCredential).toHaveBeenCalledExactlyOnceWith({
      rpId: location.hostname,
      credentialId: CRED_ID,
    });
  });

  it("answers unknown-credential where the browser has no signal", async () => {
    bareplatform();
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/login/passkey/finish": refusal(401, "auth_unknown_credential"),
    });
    expect(await signInWithPasskey(s.client)).toEqual({ kind: "unknown-credential" });
  });

  it("waits at most 2 s for a signal that never settles", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const signalUnknownCredential = vi.fn(() => new Promise<void>(() => undefined));
    bareplatform({ signalUnknownCredential });
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/login/passkey/finish": refusal(401, "auth_unknown_credential"),
    });
    let out: unknown;
    const run = signInWithPasskey(s.client).then((o) => (out = o));
    // Frames, not timers: vi.waitFor would advance the fake clock past the deadline.
    for (let i = 0; i < 100 && signalUnknownCredential.mock.calls.length === 0; i++) {
      await new Promise((r) => requestAnimationFrame(r));
    }
    expect(signalUnknownCredential).toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1999);
    expect(out).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    await run;
    expect(out).toEqual({ kind: "unknown-credential" });
  });
});

describe("stepUpWithPasskey", () => {
  it("reads stepped-up from the finish route's 204", async () => {
    bareplatform();
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/stepup/passkey/begin": request,
      "POST /api/auth/stepup/passkey/finish": noContent,
    });
    expect(await stepUpWithPasskey(s.client)).toEqual({ kind: "stepped-up" });
    expect(s.sent.map((x) => x.route)).toEqual([
      "POST /api/auth/stepup/passkey/begin",
      "POST /api/auth/stepup/passkey/finish",
    ]);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-get");
  });
});

// A passkey as a pending sign-in's second step.
describe("loginSecondPasskey", () => {
  it("sends the ticket, then the assertion, and answers the sign-in step's outcome", async () => {
    bareplatform();
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/second-passkey/begin": request,
      "POST /api/auth/login/second-passkey/finish": ok("SignInOutcome"),
    });
    expect(await loginSecondPasskey(s.client, "t-1")).toEqual({
      kind: "answered",
      result: fixture("SignInOutcome"),
    });
    expect(s.sent[0]?.body).toEqual({ ticket: "t-1" });
    expect(s.sent[1]?.body).toEqual(assertionJSON);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-get");
  });

  it("maps a refused assertion as signInWithPasskey does", async () => {
    bareplatform();
    credentialsGet(resolves);
    const s = fakeServer({
      "POST /api/auth/login/second-passkey/begin": request,
      "POST /api/auth/login/second-passkey/finish": refusal(401, "auth_assertion_failed"),
    });
    expect(await loginSecondPasskey(s.client, "t-1")).toEqual({ kind: "verification-failed" });
  });
});

// An account created with a passkey where registration is open,
// signed in, or waiting for approval with no session.
describe("signUpWithPasskey", () => {
  it.each(["EnrolmentOutcome", "EnrolmentOutcome.waiting"])(
    "sends the username, then the registration, and answers %s",
    async (answer) => {
      bareplatform();
      credentialsCreate(attests);
      const s = fakeServer({
        "POST /api/auth/register/passkey/begin": creation,
        "POST /api/auth/register/passkey/finish": ok(answer),
      });
      expect(await signUpWithPasskey(s.client, { username: "carol" })).toEqual({
        kind: "answered",
        result: fixture(answer),
      });
      expect(s.sent[0]?.body).toEqual({ username: "carol" });
      expect(s.sent[1]?.body).toEqual(attestationJSON);
      expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-create");
    },
  );

  it("maps a refused registration as registerPasskey does", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/register/passkey/begin": creation,
      "POST /api/auth/register/passkey/finish": refusal(403, "auth_registration_closed"),
    });
    const out = await signUpWithPasskey(s.client, { username: "carol" });
    expect(out.kind).toBe("failed");
    expect(out.kind === "failed" && typeof out.error !== "string" && authCode(out.error)).toBe(
      "auth_registration_closed",
    );
  });
});

// An account an invite creates with a passkey and no password.
describe("acceptInviteWithPasskey", () => {
  it("sends the invite's token, then the registration, and answers the session", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/invite/passkey/begin": creation,
      "POST /api/auth/invite/passkey/finish": ok("SignedInResponse"),
    });
    expect(await acceptInviteWithPasskey(s.client, { token: "t-1" })).toEqual({
      kind: "signed-in",
      result: fixture("SignedInResponse"),
    });
    expect(s.sent[0]?.body).toEqual({ token: "t-1" });
    expect(s.sent[1]?.body).toEqual(attestationJSON);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-create");
  });

  it("maps a refused registration as registerPasskey does", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/invite/passkey/begin": creation,
      "POST /api/auth/invite/passkey/finish": refusal(400, "auth_not_discoverable"),
    });
    expect(await acceptInviteWithPasskey(s.client, { token: "t-1" })).toEqual({
      kind: "not-discoverable",
    });
  });
});

// A passkey as a pending sign-in's enrolment.
describe("pendingPasskey", () => {
  it("sends the ticket, then the registration, and answers the completed sign-in", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/pending/passkey/begin": creation,
      "POST /api/auth/pending/passkey/finish": ok("EnrolmentOutcome"),
    });
    expect(await pendingPasskey(s.client, "t-1")).toEqual({
      kind: "answered",
      result: fixture("EnrolmentOutcome"),
    });
    expect(s.sent[0]?.body).toEqual({ ticket: "t-1" });
    expect(s.sent[1]?.body).toEqual(attestationJSON);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-create");
  });

  it("maps a refused registration as registerPasskey does", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/pending/passkey/begin": creation,
      "POST /api/auth/pending/passkey/finish": refusal(409, "auth_duplicate_credential"),
    });
    expect(await pendingPasskey(s.client, "t-1")).toEqual({ kind: "duplicate" });
  });
});

// A passkey registered in place of a temporary password answers credential_set, no session.
describe("loginSetPasskey", () => {
  it("sends the ticket, then the registration, and answers the sign-in step's outcome", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/login/set-passkey/begin": creation,
      "POST /api/auth/login/set-passkey/finish": ok("SignInOutcome.credentialSet"),
    });
    expect(await loginSetPasskey(s.client, "t-1")).toEqual({
      kind: "answered",
      result: fixture("SignInOutcome.credentialSet"),
    });
    expect(s.sent[0]?.body).toEqual({ ticket: "t-1" });
    expect(s.sent[1]?.body).toEqual(attestationJSON);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-create");
  });

  it("maps a refused registration as registerPasskey does", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/login/set-passkey/begin": creation,
      "POST /api/auth/login/set-passkey/finish": refusal(409, "auth_duplicate_credential"),
    });
    expect(await loginSetPasskey(s.client, "t-1")).toEqual({ kind: "duplicate" });
  });
});

// A passkey proof is a step-up ceremony's assertion, sent with the change.
describe("passkeyProof", () => {
  it("answers the ceremony with its assertion and finishes no step-up", async () => {
    bareplatform();
    credentialsGet(resolves);
    const s = fakeServer({ "POST /api/auth/stepup/passkey/begin": request });
    expect(await passkeyProof(s.client)).toEqual({
      kind: "proof",
      proof: { ceremony: "c-get", assertion: assertionJSON },
    });
    expect(s.sent.map((x) => x.route)).toEqual(["POST /api/auth/stepup/passkey/begin"]);
  });

  it("is cancelled when the user dismisses the authenticator", async () => {
    bareplatform();
    credentialsGet(throws("NotAllowedError"));
    const s = fakeServer({ "POST /api/auth/stepup/passkey/begin": request });
    expect(await passkeyProof(s.client)).toEqual({ kind: "cancelled" });
  });

  // The proof is the caller's to send, so a signal aborted after the prompt settled, while the
  // assertion is read, still answers cancelled and hands no proof back.
  it("is cancelled by an abort once the prompt has settled", async () => {
    bareplatform();
    const ctl = new AbortController();
    const cred = assertionCredential() as { id: string };
    const { id } = cred;
    Object.defineProperty(cred, "id", {
      get: () => {
        ctl.abort();
        return id;
      },
    });
    credentialsGet(() => Promise.resolve(cred));
    const s = fakeServer({ "POST /api/auth/stepup/passkey/begin": request });
    expect(await passkeyProof(s.client, { signal: ctl.signal })).toEqual({ kind: "cancelled" });
  });

  it("sends a proof with the registration begin when one is given", async () => {
    bareplatform();
    credentialsCreate(() => Promise.resolve(null));
    const s = fakeServer({ "POST /api/auth/passkeys/begin": creation });
    await registerPasskey(s.client, { code: "123456" });
    expect(s.sent[0]?.body).toEqual({ code: "123456" });
  });
});

describe("registerPasskey", () => {
  it("registers, then sends the provider the server's signals", async () => {
    const signalAllAcceptedCredentials = vi.fn(() => Promise.resolve());
    bareplatform({ signalAllAcceptedCredentials });
    const create = credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/passkeys/begin": creation,
      "POST /api/auth/passkeys/finish": ok("PasskeyRegisteredResponse"),
      "GET /api/auth/webauthn/signals": ok("Signals"),
    });
    const answer = fixture("PasskeyRegisteredResponse") as {
      passkey: unknown;
      recovery_code: string;
    };
    expect(await registerPasskey(s.client)).toEqual({
      kind: "registered",
      passkey: answer.passkey,
      recovery_code: answer.recovery_code,
    });
    expect(s.sent.map((x) => x.route)).toEqual([
      "POST /api/auth/passkeys/begin",
      "POST /api/auth/passkeys/finish",
      "GET /api/auth/webauthn/signals",
    ]);
    expect(s.sent[1]?.headers.get("X-Auth-Ceremony")).toBe("c-create");
    expect(s.sent[1]?.body).toEqual(attestationJSON);
    const arg = create.mock.calls[0]?.[0] as CredentialCreationOptions;
    expect(arg.publicKey?.rp).toEqual({ name: "App" });
    expect(signalAllAcceptedCredentials).toHaveBeenCalledOnce();
  });

  // The code rides only the answer whose registration issued it.
  it("answers no recovery_code when the registration issued none", async () => {
    bareplatform();
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/passkeys/begin": creation,
      "POST /api/auth/passkeys/finish": ok("PasskeyRegisteredResponse.none"),
      "GET /api/auth/webauthn/signals": ok("Signals"),
    });
    const got = await registerPasskey(s.client);
    expect(got).toEqual({
      kind: "registered",
      passkey: (fixture("PasskeyRegisteredResponse.none") as { passkey: unknown }).passkey,
    });
    expect(got).not.toHaveProperty("recovery_code");
  });

  it("refuses request options from a create route as a decode failure", async () => {
    bareplatform();
    const create = credentialsCreate(attests);
    const s = fakeServer({ "POST /api/auth/passkeys/begin": request });
    expect(await registerPasskey(s.client)).toMatchObject({
      kind: "failed",
      error: { status: 200, code: "decode" },
    });
    expect(create).not.toHaveBeenCalled();
  });

  const refused: readonly (readonly [string, unknown])[] = [
    ["auth_not_discoverable", { kind: "not-discoverable" }],
    ["auth_duplicate_credential", { kind: "duplicate" }],
  ];
  for (const [code, want] of refused) {
    it(`maps a finish ${code} for registration`, async () => {
      bareplatform();
      credentialsCreate(attests);
      const s = fakeServer({
        "POST /api/auth/passkeys/begin": creation,
        "POST /api/auth/passkeys/finish": refusal(400, code),
      });
      expect(await registerPasskey(s.client)).toEqual(want);
      expect(s.sent.some((x) => x.route.includes("signals"))).toBe(false);
    });
  }

  it("returns any other finish refusal as failed and sends no signals", async () => {
    bareplatform({ signalAllAcceptedCredentials: vi.fn() });
    credentialsCreate(attests);
    const s = fakeServer({
      "POST /api/auth/passkeys/begin": creation,
      "POST /api/auth/passkeys/finish": refusal(400, "auth_registration_failed"),
    });
    expect(await registerPasskey(s.client)).toMatchObject({
      kind: "failed",
      error: { status: 400, code: "auth_registration_failed" },
    });
    expect(s.sent).toHaveLength(2);
  });
});

describe("the finish body", () => {
  it("forwards no extension output when the options requested none", async () => {
    bareplatform();
    credentialsCreate(() => Promise.resolve(attestationCredential({ legacy: true })));
    const { extensions: _e, ...publicKey } = (
      creation.body as { public_key: Record<string, unknown> }
    ).public_key;
    const s = fakeServer({
      "POST /api/auth/passkeys/begin": {
        status: 200,
        body: { ceremony: "c-create", public_key: publicKey },
      },
      "POST /api/auth/passkeys/finish": ok("PasskeyRegisteredResponse"),
    });
    expect((await registerPasskey(s.client)).kind).toBe("registered");
    expect(s.sent[1]?.body).toEqual({
      id: CRED_ID,
      rawId: CRED_ID,
      type: "public-key",
      response: { attestationObject: "_-8", clientDataJSON: "e30" },
      clientExtensionResults: {},
    });
  });

  it("omits a null user handle from an assertion", async () => {
    bareplatform();
    credentialsGet(() => Promise.resolve(assertionCredential({ userHandle: null })));
    const s = fakeServer({
      "POST /api/auth/stepup/passkey/begin": request,
      "POST /api/auth/stepup/passkey/finish": noContent,
    });
    expect(await stepUpWithPasskey(s.client)).toEqual({ kind: "stepped-up" });
    const { userHandle: _u, ...response } = assertionJSON.response;
    expect(s.sent[1]?.body).toEqual({ ...assertionJSON, response });
  });
});

describe("sendSignals", () => {
  it("asks nothing of the server where the browser has neither signal", async () => {
    bareplatform();
    const s = fakeServer({});
    await sendSignals(s.client);
    vi.stubGlobal("PublicKeyCredential", undefined);
    await sendSignals(s.client);
    expect(s.sent).toEqual([]);
  });

  it("sends both signals from the server's answer", async () => {
    const signalAllAcceptedCredentials = vi.fn(() => Promise.resolve());
    const signalCurrentUserDetails = vi.fn(() => Promise.resolve());
    bareplatform({ signalAllAcceptedCredentials, signalCurrentUserDetails });
    const s = fakeServer({ "GET /api/auth/webauthn/signals": ok("Signals") });
    await sendSignals(s.client);
    expect(signalAllAcceptedCredentials).toHaveBeenCalledExactlyOnceWith({
      rpId: "app.example.com",
      userId: "aGFuZGxl",
      allAcceptedCredentialIds: ["Y3JlZGVudGlhbA"],
    });
    expect(signalCurrentUserDetails).toHaveBeenCalledExactlyOnceWith({
      rpId: "app.example.com",
      userId: "aGFuZGxl",
      name: "alice",
      displayName: "Alice",
    });
  });

  it("sends one signal even when the other rejects or throws", async () => {
    const signalAllAcceptedCredentials = vi.fn(() => {
      throw new Error("sync throw");
    });
    const signalCurrentUserDetails = vi.fn(() => Promise.resolve());
    bareplatform({ signalAllAcceptedCredentials, signalCurrentUserDetails });
    const s = fakeServer({ "GET /api/auth/webauthn/signals": ok("Signals") });
    await expect(sendSignals(s.client)).resolves.toBeUndefined();
    expect(signalCurrentUserDetails).toHaveBeenCalledOnce();
  });

  it("sends nothing when the server refuses the signals route", async () => {
    const signalAllAcceptedCredentials = vi.fn(() => Promise.resolve());
    bareplatform({ signalAllAcceptedCredentials });
    const s = fakeServer({ "GET /api/auth/webauthn/signals": refusal(401, "auth_required") });
    await expect(sendSignals(s.client)).resolves.toBeUndefined();
    expect(signalAllAcceptedCredentials).not.toHaveBeenCalled();
  });
});

describe("passkeySupport", () => {
  it("is all false with no PublicKeyCredential", async () => {
    vi.stubGlobal("PublicKeyCredential", undefined);
    expect(await passkeySupport()).toEqual({ webauthn: false, conditional: false });
  });

  it("reads the conditional probe, and a rejecting probe as false", async () => {
    bareplatform({ isConditionalMediationAvailable: () => Promise.resolve(true) });
    expect(await passkeySupport()).toEqual({ webauthn: true, conditional: true });
    bareplatform({ isConditionalMediationAvailable: () => Promise.reject(new Error("x")) });
    expect(await passkeySupport()).toEqual({ webauthn: true, conditional: false });
    bareplatform();
    expect(await passkeySupport()).toEqual({ webauthn: true, conditional: false });
  });
});

describe("toCreationOptions and toRequestOptions", () => {
  const bytes = (b: BufferSource): number[] => [
    ...new Uint8Array(b instanceof ArrayBuffer ? b : b.buffer),
  ];

  it("decodes base64url where the browser has no parse*FromJSON", () => {
    bareplatform();
    const o = toCreationOptions({
      challenge: "_-8",
      rp: { name: "App" },
      user: { id: "AQI", name: "a", displayName: "A" },
      pubKeyCredParams: [],
      excludeCredentials: [{ id: "AwQ", type: "public-key", transports: ["usb"] }],
      extensions: { credProps: true },
      hints: ["security-key"],
    });
    expect(bytes(o.challenge)).toEqual([0xff, 0xef]);
    expect(bytes(o.user.id)).toEqual([1, 2]);
    expect(o.excludeCredentials?.map((d) => bytes(d.id))).toEqual([[3, 4]]);
    expect(o.excludeCredentials?.[0]?.transports).toEqual(["usb"]);
    expect(o.extensions).toEqual({ credProps: true });
    expect("hints" in o).toBe(false);

    const r = toRequestOptions({
      challenge: "AA",
      rpId: "x",
      allowCredentials: [{ id: "BQ", type: "public-key" }],
    });
    expect(bytes(r.challenge)).toEqual([0]);
    expect(r.rpId).toBe("x");
    expect(r.allowCredentials?.map((d) => bytes(d.id))).toEqual([[5]]);
    expect(r.allowCredentials?.[0] && "transports" in r.allowCredentials[0]).toBe(false);
  });

  it("hands the JSON to the browser's own parsers when it has them", () => {
    const created = { challenge: new ArrayBuffer(1) };
    const requested = { challenge: new ArrayBuffer(2) };
    const parseCreationOptionsFromJSON = vi.fn(() => created);
    const parseRequestOptionsFromJSON = vi.fn(() => requested);
    bareplatform({ parseCreationOptionsFromJSON, parseRequestOptionsFromJSON });
    const cjson = {
      challenge: "AA",
      rp: { name: "a" },
      user: { id: "AA", name: "a", displayName: "a" },
      pubKeyCredParams: [],
    };
    expect(toCreationOptions(cjson)).toBe(created);
    expect(parseCreationOptionsFromJSON).toHaveBeenCalledWith(cjson);
    expect(toRequestOptions({ challenge: "AA" })).toBe(requested);
    expect(parseRequestOptionsFromJSON).toHaveBeenCalledWith({ challenge: "AA" });
  });
});

// WebAuthn Level 3 §5.1.3 and §5.1.4: an aborted signal ends create() and get() with an
// AbortError, and a signal already aborted makes them reject before any prompt.
describe("every passkey prompt takes a signal", () => {
  type Prompt = (s: ReturnType<typeof fakeServer>, o: { signal: AbortSignal }) => Promise<unknown>;
  const ticket = "t-1";
  const prompts: readonly (readonly [string, "get" | "create", string, string | null, Prompt])[] = [
    [
      "signInWithPasskey",
      "get",
      "/api/auth/login/passkey/begin",
      "/api/auth/login/passkey/finish",
      (s, o) => signInWithPasskey(s.client, o),
    ],
    [
      "loginSecondPasskey",
      "get",
      "/api/auth/login/second-passkey/begin",
      "/api/auth/login/second-passkey/finish",
      (s, o) => loginSecondPasskey(s.client, ticket, o),
    ],
    [
      "loginSetPasskey",
      "create",
      "/api/auth/login/set-passkey/begin",
      "/api/auth/login/set-passkey/finish",
      (s, o) => loginSetPasskey(s.client, ticket, o),
    ],
    [
      "pendingPasskey",
      "create",
      "/api/auth/pending/passkey/begin",
      "/api/auth/pending/passkey/finish",
      (s, o) => pendingPasskey(s.client, ticket, o),
    ],
    [
      "passkeyProof",
      "get",
      "/api/auth/stepup/passkey/begin",
      null,
      (s, o) => passkeyProof(s.client, o),
    ],
    [
      "registerPasskey",
      "create",
      "/api/auth/passkeys/begin",
      "/api/auth/passkeys/finish",
      (s, o) => registerPasskey(s.client, undefined, o),
    ],
    [
      "signUpWithPasskey",
      "create",
      "/api/auth/register/passkey/begin",
      "/api/auth/register/passkey/finish",
      (s, o) => signUpWithPasskey(s.client, { username: "carol" }, o),
    ],
    [
      "acceptInviteWithPasskey",
      "create",
      "/api/auth/invite/passkey/begin",
      "/api/auth/invite/passkey/finish",
      (s, o) => acceptInviteWithPasskey(s.client, { token: "t-1" }, o),
    ],
    [
      "stepUpWithPasskey",
      "get",
      "/api/auth/stepup/passkey/begin",
      "/api/auth/stepup/passkey/finish",
      (s, o) => stepUpWithPasskey(s.client, o),
    ],
  ];

  for (const [name, leg, begin, finish, prompt] of prompts) {
    const server = () =>
      fakeServer({
        [`POST ${begin}`]: leg === "get" ? request : creation,
        ...(finish === null ? {} : { [`POST ${finish}`]: refusal(400, "auth_ceremony_invalid") }),
      });
    const authenticator = (impl: (o: CredentialCreationOptions) => Promise<unknown>) => {
      const f = vi.fn(impl);
      vi.spyOn(navigator.credentials, leg).mockImplementation(f as never);
      return f;
    };

    it(`${name}: an aborted signal sends no begin and opens no prompt`, async () => {
      bareplatform();
      const ask = authenticator(attests);
      const s = server();
      expect(await prompt(s, { signal: AbortSignal.abort() })).toEqual({ kind: "cancelled" });
      expect(s.sent).toEqual([]);
      expect(ask).not.toHaveBeenCalled();
    });

    it(`${name}: an abort during the prompt answers cancelled and sends no finish`, async () => {
      bareplatform();
      const abort = new AbortController();
      const ask = authenticator(
        (o) =>
          new Promise((_, reject) => {
            o.signal?.addEventListener("abort", () => {
              reject(new DOMException("aborted", "AbortError"));
            });
            abort.abort();
          }),
      );
      const s = server();
      expect(await prompt(s, { signal: abort.signal })).toEqual({ kind: "cancelled" });
      expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
      const arg = ask.mock.calls[0]?.[0] as CredentialCreationOptions;
      expect(arg.signal).toBe(abort.signal);
      expect(JSON.stringify(s.sent[0]?.body ?? null)).not.toContain("signal");
    });

    it(`${name}: a signal aborted as the prompt resolves sends no finish`, async () => {
      bareplatform();
      const abort = new AbortController();
      authenticator(() => {
        abort.abort();
        return leg === "get" ? resolves() : attests();
      });
      const s = server();
      expect(await prompt(s, { signal: abort.signal })).toEqual({ kind: "cancelled" });
      expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
    });

    it(`${name}: a signal aborted while the credential is read sends no finish`, async () => {
      bareplatform();
      const abort = new AbortController();
      authenticator(async () => {
        const cred = (await (leg === "get" ? resolves() : attests())) as object;
        return new Proxy(cred, {
          get(target, key, receiver) {
            if (key === "response") {
              abort.abort();
            }
            return Reflect.get(target, key, receiver) as unknown;
          },
        });
      });
      const s = server();
      expect(await prompt(s, { signal: abort.signal })).toEqual({ kind: "cancelled" });
      expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
    });

    it(`${name}: a signal aborted as reading the credential throws sends no finish`, async () => {
      bareplatform();
      const abort = new AbortController();
      authenticator(async () => {
        const cred = (await (leg === "get" ? resolves() : attests())) as object;
        return new Proxy(cred, {
          get(target, key, receiver) {
            if (key === "response") {
              abort.abort();
              throw new DOMException("the credential is gone", "InvalidStateError");
            }
            return Reflect.get(target, key, receiver) as unknown;
          },
        });
      });
      const s = server();
      expect(await prompt(s, { signal: abort.signal })).toEqual({ kind: "cancelled" });
      expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
    });

    // An AuthClient of the app's own may answer through accessors: here the begin's ceremony is
    // a getter that aborts the signal.
    it(`${name}: a signal aborted while the begin's ceremony is read sends no finish`, async () => {
      bareplatform();
      authenticator(leg === "get" ? resolves : attests);
      const abort = new AbortController();
      const s = server();
      const client = new Proxy(s.client, {
        get(target, key, receiver) {
          const v: unknown = Reflect.get(target, key, receiver);
          if (typeof v !== "function") {
            return v;
          }
          return async (...args: unknown[]): Promise<unknown> => {
            const r = (await (v as (...a: unknown[]) => Promise<unknown>).apply(
              target,
              args,
            )) as AuthResult<unknown>;
            if (!r.ok || !isObject(r.data) || typeof r.data["ceremony"] !== "string") {
              return r;
            }
            const ceremony = r.data["ceremony"];
            const data = Object.defineProperty({ ...r.data }, "ceremony", {
              enumerable: true,
              get() {
                abort.abort();
                return ceremony;
              },
            });
            return { ...r, data };
          };
        },
      }) satisfies AuthClient;
      expect(await prompt({ ...s, client }, { signal: abort.signal })).toEqual({
        kind: "cancelled",
      });
      expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
    });

    for (const [what, answer] of [
      ["answers", leg === "get" ? request : creation],
      ["is refused", refusal(503, "accounts_unavailable")],
    ] as const) {
      it(`${name}: a signal aborted while the begin ${what} answers cancelled with no prompt`, async () => {
        bareplatform();
        const abort = new AbortController();
        const ask = authenticator(leg === "get" ? resolves : attests);
        const s = fakeServer({ [`POST ${begin}`]: answer });
        const out = prompt(s, { signal: abort.signal });
        abort.abort();
        expect(await out).toEqual({ kind: "cancelled" });
        expect(ask).not.toHaveBeenCalled();
        expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
      });
    }

    it(`${name}: a prompt rejected with the signal's own reason answers cancelled`, async () => {
      bareplatform();
      const abort = new AbortController();
      authenticator(() => {
        abort.abort(new Error("the view closed"));
        return Promise.reject(abort.signal.reason as Error);
      });
      const s = server();
      expect(await prompt(s, { signal: abort.signal })).toEqual({ kind: "cancelled" });
      expect(s.sent.map((x) => x.route)).toEqual([`POST ${begin}`]);
    });

    it(`${name}: a live signal goes to the prompt and the ceremony finishes`, async () => {
      bareplatform();
      const abort = new AbortController();
      const ask = authenticator(leg === "get" ? resolves : attests);
      const s = server();
      await prompt(s, { signal: abort.signal });
      expect((ask.mock.calls[0]?.[0] as CredentialCreationOptions).signal).toBe(abort.signal);
      expect(s.sent.map((x) => x.route)).toEqual(
        finish === null ? [`POST ${begin}`] : [`POST ${begin}`, `POST ${finish}`],
      );
    });
  }
});

// The prompt's signal governs a ceremony until its finish is handed to the client; the finish
// is then awaited whatever the signal, since the server may already have signed the person in
// or issued a recovery code (Fetch standard, aborting a fetch).
describe("a finish handed to the client", () => {
  it("answers the registration and its recovery code when the signal aborts before it is sent", async () => {
    bareplatform();
    credentialsCreate(attests);
    const abort = new AbortController();
    const s = fakeServer(
      {
        "POST /api/auth/passkeys/begin": creation,
        "POST /api/auth/passkeys/finish": ok("PasskeyRegisteredResponse"),
      },
      undefined,
      {
        prepareHeaders: (h) => {
          if (h.has("X-Auth-Ceremony")) {
            abort.abort();
          }
          return Promise.resolve(h);
        },
      },
    );
    const answer = fixture("PasskeyRegisteredResponse") as {
      passkey: unknown;
      recovery_code: string;
    };
    expect(await registerPasskey(s.client, undefined, { signal: abort.signal })).toEqual({
      kind: "registered",
      passkey: answer.passkey,
      recovery_code: answer.recovery_code,
    });
    expect(abort.signal.aborted).toBe(true);
    expect(s.sent.map((x) => x.route)).toEqual([
      "POST /api/auth/passkeys/begin",
      "POST /api/auth/passkeys/finish",
    ]);
  });

  it("answers the sign-in when the signal aborts while the finish's answer is pending", async () => {
    bareplatform();
    credentialsGet(resolves);
    const abort = new AbortController();
    let fetched!: () => void;
    let release!: () => void;
    const finishFetched = new Promise<void>((resolve) => {
      fetched = resolve;
    });
    const answer = new Promise<void>((resolve) => {
      release = resolve;
    });
    const s = fakeServer(
      {
        "POST /api/auth/login/passkey/begin": request,
        "POST /api/auth/login/passkey/finish": ok("SignedInResponse"),
      },
      undefined,
      {
        answer: (route) => {
          if (route !== "POST /api/auth/login/passkey/finish") {
            return undefined;
          }
          fetched();
          return answer;
        },
      },
    );
    const out = signInWithPasskey(s.client, { signal: abort.signal });
    await finishFetched;
    abort.abort();
    expect(s.sent.at(-1)?.signal?.aborted ?? false).toBe(false);
    release();
    expect(await out).toEqual({ kind: "signed-in", result: fixture("SignedInResponse") });
  });

  // WebAuthn Level 3's parseCreationOptionsFromJSON and parseRequestOptionsFromJSON throw an
  // EncodingError on a value they cannot decode, before any prompt opens.
  for (const [leg, parser, run] of [
    ["get", "parseRequestOptionsFromJSON", (c: AuthClient) => signInWithPasskey(c)],
    ["create", "parseCreationOptionsFromJSON", (c: AuthClient) => registerPasskey(c)],
  ] as const) {
    it(`answers ${leg} options the browser cannot read as failed, with no prompt and no finish`, async () => {
      bareplatform({
        [parser]: () => {
          throw new DOMException("the options are malformed", "EncodingError");
        },
      });
      const ask = leg === "get" ? credentialsGet(resolves) : credentialsCreate(attests);
      const begin =
        leg === "get" ? "POST /api/auth/login/passkey/begin" : "POST /api/auth/passkeys/begin";
      const s = fakeServer({ [begin]: leg === "get" ? request : creation });
      expect(await run(s.client)).toEqual({ kind: "failed", error: "EncodingError" });
      expect(ask).not.toHaveBeenCalled();
      expect(s.sent.map((x) => x.route)).toEqual([begin]);
    });
  }
});

// Chromium rejects a ceremony on a page with a certificate error with this NotAllowedError
// (authentication_credentials_container.cc, CERTIFICATE_ERROR); WebAuthn names an origin
// refusal SecurityError.
describe("Chromium's certificate refusal", () => {
  const certificate = (): Promise<unknown> =>
    Promise.reject(
      new DOMException(
        "WebAuthn is not supported on sites with TLS certificate errors.",
        "NotAllowedError",
      ),
    );

  it("answers failed SecurityError on the get and create legs", async () => {
    bareplatform();
    credentialsGet(certificate);
    credentialsCreate(certificate);
    const s = fakeServer({
      "POST /api/auth/login/passkey/begin": request,
      "POST /api/auth/passkeys/begin": creation,
    });
    const want = { kind: "failed", error: "SecurityError" };
    expect(await signInWithPasskey(s.client)).toEqual(want);
    expect(await registerPasskey(s.client)).toEqual(want);
  });

  it("leaves every other NotAllowedError cancelled", async () => {
    bareplatform();
    const other = [
      "The operation either timed out or was not allowed.",
      "WebAuthn is not supported on sites with TLS certificate errors",
      "webauthn is not supported on sites with tls certificate errors.",
    ];
    for (const message of other) {
      credentialsGet(() => Promise.reject(new DOMException(message, "NotAllowedError")));
      const s = fakeServer({ "POST /api/auth/login/passkey/begin": request });
      expect(await signInWithPasskey(s.client)).toEqual({ kind: "cancelled" });
    }
  });
});
