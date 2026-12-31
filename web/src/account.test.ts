import { describe, expect, it } from "vitest";
import { credential } from "./test-helpers/bindings.js";
import { fakeServer } from "./test-helpers/server.js";
import type { FakeServer } from "./test-helpers/server.js";
import { forbidStorage } from "./test-helpers/storage.js";
import { fixture } from "./test-helpers/wire.js";

forbidStorage();

const ME = "GET /api/auth/me";
const OTHERS = "POST /api/auth/sessions/revoke-others";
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
  it("is the one the last me() named, in every write and in no read", async () => {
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

  it("stays while another answer names somebody else, who signed in in another tab", async () => {
    const s = fakeServer({
      [ME]: me('"h-alice"'),
      "GET /api/auth/sessions": { status: 200, body: [], hint: '"h-bob"' },
      [OTHERS]: { status: 409, body: { code: "account_mismatch" }, hint: '"h-bob"' },
    });
    await s.client.me();
    await s.client.sessions();
    await s.client.revokeOtherSessions();
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, null, '"h-alice"', '"h-alice"']);
  });

  it("changes with a sign-in, and is nobody after a sign-out", async () => {
    const s = fakeServer({
      [ME]: me('"h-alice"'),
      "POST /api/auth/logout": { status: 204, hint: '""' },
      "POST /api/auth/login/password": {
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

  it.each([
    ["password", "POST /api/auth/login/set-password"],
    ["passkey", "POST /api/auth/login/set-passkey/finish"],
  ] as const)("changes when a new %s ends the sign-in", async (way, route) => {
    const s = fakeServer({
      "POST /api/auth/logout": { status: 204, hint: '""' },
      [route]: { status: 200, body: fixture("SignInOutcome"), hint: '"h-bob"' },
      [OTHERS]: { status: 204 },
    });
    await s.client.logout();
    if (way === "password") {
      await s.client.loginSetPassword("ticket", "hunter22");
    } else {
      await s.client.loginSetPasskeyFinish("ceremony", credential);
    }
    await s.client.revokeOtherSessions();
    expect(expected(s)).toEqual([null, '""', '"h-bob"']);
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
    await s.client.request("PUT", "/app/x", { headers: { "Account-Expect": '"h-own"' } });
    expect(expected(s)).toEqual([null, null, null, '"h-own"']);
  });
});
