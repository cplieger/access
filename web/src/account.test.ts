import { describe, expect, it } from "vitest";
import type { AuthClient } from "./client.js";
import { withStepUp } from "./stepup.js";
import { fakeServer } from "./test-helpers/server.js";
import type { FakeServer } from "./test-helpers/server.js";
import { forbidStorage } from "./test-helpers/storage.js";
import { fixture } from "./test-helpers/wire.js";

forbidStorage();

const ME = "GET /api/auth/me";
const OTHERS = "POST /api/auth/sessions/revoke-others";
const LOGIN = "POST /api/auth/login/password";
const me = (hint?: string): { status: number; body: unknown; hint?: string } => ({
  status: 200,
  body: fixture("MeResponse"),
  ...(hint === undefined ? {} : { hint }),
});
const expected = (s: FakeServer): (string | null)[] =>
  s.sent.map((x) => x.headers.get("Account-Expect"));

// httpwire, "Account-Expect and Account-Hint": every write names the account the page was built
// for, as the server's last word to the page gave it, and a read names none.
describe("the account a page writes for", () => {
  it("is the one the first me() named, in every write and in no read", async () => {
    const s = fakeServer({
      [ME]: me('"h-alice"'),
      [OTHERS]: { status: 204 },
      "PUT /app/x": { status: 204 },
    });
    await s.client.me();
    await s.client.revokeOtherSessions();
    await s.client.request("PUT", "/app/x", { body: { n: 1 } });
    await s.client.me();
    expect(expected(s)).toEqual([null, '"h-alice"', '"h-alice"', null]);
  });

  it("stays while another answer, a later me() too, names who signed in in another tab", async () => {
    const s = fakeServer({
      [ME]: [me('"h-alice"'), me('"h-bob"')],
      "GET /api/auth/sessions": { status: 200, body: [], hint: '"h-bob"' },
      [OTHERS]: { status: 409, body: { code: "account_mismatch" }, hint: '"h-bob"' },
    });
    await s.client.me();
    await s.client.sessions();
    expect(await s.client.me()).toMatchObject({ ok: false, code: "account_mismatch" });
    await s.client.revokeOtherSessions();
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, null, null, '"h-alice"', '"h-alice"']);
  });

  it("changes with a sign-in, and is nobody after a sign-out", async () => {
    const s = fakeServer({
      [ME]: me('"h-alice"'),
      "POST /api/auth/logout": { status: 204, hint: '""' },
      [LOGIN]: {
        status: 200,
        body: fixture("SignInOutcome"),
        hint: '"h-bob"',
      },
      [OTHERS]: { status: 204 },
    });
    await s.client.me();
    await s.client.logout();
    await s.client.loginPassword({ username: "bob@home", password: "hunter22" });
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, '"h-alice"', '""', '"h-bob"']);
  });

  it.each<[string, string, unknown, (c: AuthClient) => Promise<unknown>]>([
    [
      "a password that asks for a second factor",
      LOGIN,
      fixture("SignInOutcome.pending"),
      (c) => c.loginPassword({ username: "alice@home", password: "hunter22" }),
    ],
    [
      "a start of single sign-on",
      "POST /api/auth/oidc/start/signin",
      fixture("OIDCStartResponse"),
      (c) => c.oidcStartSignIn({ redirect: "/" }),
    ],
    [
      "a new password of the sign-in",
      "POST /api/auth/login/set-password",
      { credential_set: {} },
      (c) => c.loginSetPassword("ticket", "hunter22"),
    ],
  ])("stays with %s, which signs nobody in yet", async (_, route, body, call) => {
    const s = fakeServer({
      [ME]: me('"h-alice"'),
      [route]: { status: 200, body, hint: '"h-bob"' },
      [OTHERS]: { status: 409, body: { code: "account_mismatch" }, hint: '"h-bob"' },
    });
    await s.client.me();
    expect(await call(s.client)).toMatchObject({ ok: true });
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, '"h-alice"', '"h-alice"']);
  });

  it("is not the one of a save that is answered late", async () => {
    const SAVE = "POST /api/auth/profile/set-display-name";
    const late = Promise.withResolvers<undefined>();
    const s = fakeServer(
      {
        [ME]: me('"h-alice"'),
        [LOGIN]: { status: 200, body: fixture("SignInOutcome"), hint: '"h-bob"' },
        [SAVE]: me('"h-alice"'),
        [OTHERS]: { status: 204 },
      },
      undefined,
      { answer: (route) => (route === SAVE ? late.promise : undefined) },
    );
    await s.client.me();
    const saving = s.client.updateProfile({ display_name: "Alice" });
    await s.client.loginPassword({ username: "bob@home", password: "hunter22" });
    late.resolve(undefined);
    await saving;
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, '"h-alice"', '"h-alice"', '"h-bob"']);
  });

  it.each<[string, (s: FakeServer) => Promise<unknown>, string]>([
    ["another me() was answered first", (s) => s.client.me(), '"h-bob"'],
    ["the page signed out meanwhile", (s) => s.client.logout(), '""'],
  ])("is not the one of a me() that is answered late, when %s", async (_, first, want) => {
    const late = Promise.withResolvers<undefined>();
    let asked = 0;
    const s = fakeServer(
      {
        [ME]: [me('"h-bob"'), me('"h-alice"')], // in the order in which they go out
        "POST /api/auth/logout": { status: 204, hint: '""' },
        [OTHERS]: { status: 204 },
      },
      undefined,
      { answer: (route) => (route === ME && asked++ === 0 ? late.promise : undefined) },
    );
    const old = s.client.me();
    await first(s);
    late.resolve(undefined);
    expect(await old).toMatchObject({ ok: false, code: "account_mismatch" });
    await s.client.revokeOtherSessions();
    expect(expected(s).at(-1)).toBe(want);
  });

  it("is the next one's a me() names once nobody is signed in on the page", async () => {
    const s = fakeServer({
      [ME]: [me('"h-alice"'), me('"h-bob"')],
      "POST /api/auth/logout": { status: 204, hint: '""' },
      [OTHERS]: { status: 204 },
    });
    await s.client.me();
    await s.client.logout();
    await s.client.me();
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, '"h-alice"', null, '"h-bob"']);
  });

  it("stays when a step-up asks who is signed in, and the person cancels it", async () => {
    const s = fakeServer({
      [ME]: [me('"h-alice"'), me('"h-bob"')],
      "GET /app/x": { status: 403, body: { code: "auth_recent_auth_required" }, hint: '"h-bob"' },
      [OTHERS]: { status: 409, body: { code: "account_mismatch" }, hint: '"h-bob"' },
    });
    await s.client.me();
    const res = await withStepUp(s.client, () => s.client.request("GET", "/app/x"), {
      prompt: () => Promise.resolve("cancel"),
      password: () => Promise.resolve(null),
      code: () => Promise.resolve(null),
    });
    expect(res).toEqual({ kind: "cancelled" });
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, null, null, '"h-alice"']);
  });

  it("is not sent to a server that names none, and the app's own word stands", async () => {
    const s = fakeServer({
      [ME]: [me(), me('"h-alice"')],
      [OTHERS]: { status: 204 },
      "PUT /app/x": { status: 204 },
    });
    await s.client.me();
    await s.client.revokeOtherSessions();
    await s.client.me();
    await s.client.request("PUT", "/app/x", { expect: "h-own" });
    expect(expected(s)).toEqual([null, null, null, '"h-own"']);
  });
});
