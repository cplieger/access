import { request as httpRequest } from "node:http";
import { describe, expect, it } from "vitest";
import type { AuthClient } from "./client.js";
import type { AuthResult } from "./transport.js";
import { binding } from "./test-helpers/bindings.js";
import {
  ADMISSION_CODES,
  POLICIES,
  cases,
  clientOn,
  control,
  credential,
  reachedHandler,
  reset,
  world,
} from "./test-helpers/conformance.js";
import type { Credential, Policy } from "./test-helpers/conformance.js";
import { fixture, routes } from "./test-helpers/wire.js";

const PASSWORD = "correct-horse-battery-staple-9"; // gitleaks:allow (test fixture password)

// The routes the client calls: every JSON route but the well-known ones, which password and
// credential managers read, and those of an API key, which no page holds.
const clientRoutes = routes.filter((r) => r.kind === "json" && !r.well_known && r.class !== "key");

function codeOf(r: AuthResult<unknown>): string {
  return r.ok ? "" : (r.code ?? "");
}

// One call of route's client method, with the route's request fixture as its body.
function callRoute(c: AuthClient, name: string): Promise<AuthResult<unknown>> {
  const route = clientRoutes.find((r) => r.name === name);
  const b = binding(name);
  const body =
    route?.request === null || route?.request === undefined || b.credential === true
      ? undefined
      : fixture(route.request);
  return b.call(c, body as never);
}

async function presenting(origin: string, presented: string): Promise<Credential> {
  return presented === "anonymous" || presented === "bypass" ? {} : credential(origin, presented);
}

// The standard's rules 3.4, 4.1 and 4.3, read from the route expectation file through
// accesstest's case table: the client on reactive's fetch over Node's native fetch meets each
// route's admission exactly as the Go call and the mounted handler do.
describe("admission through the client", () => {
  const routeNames = new Set(clientRoutes.map((r) => r.name));
  it("covers every case of a route the client calls, and only the routes it does not call are left", () => {
    const left = new Set(cases.admission.map((c) => c.route).filter((n) => !routeNames.has(n)));
    expect([...left].sort()).toEqual(
      routes
        .filter((r) => !routeNames.has(r.name))
        .map((r) => r.name)
        .sort(),
    );
    expect(left.has("authOIDCCallback")).toBe(true);
  });

  for (const policy of POLICIES) {
    const presentedKinds = [...new Set(cases.admission.map((c) => c.presented))];
    it.each(presentedKinds)(`${policy}: %s`, async (presented) => {
      const origin = world(policy);
      await reset(origin, { bypass: presented === "bypass" });
      const wrong: string[] = [];
      for (const c of cases.admission) {
        if (c.policy !== policy || c.presented !== presented || !routeNames.has(c.route)) {
          continue;
        }
        const r = await callRoute(clientOn(origin, await presenting(origin, presented)), c.route);
        const got = ADMISSION_CODES.includes(codeOf(r)) ? codeOf(r) : "";
        const codes = clientRoutes.find((x) => x.name === c.route)?.codes ?? [];
        if (got === "" && c.code === "" && !r.ok && !reachedHandler(codes, r.status, codeOf(r))) {
          wrong.push(`${c.route}: admitted answered ${r.status} ${JSON.stringify(codeOf(r))}`);
        }
        if (got !== c.code) {
          wrong.push(`${c.route}: ${JSON.stringify(got)}, want ${JSON.stringify(c.code)}`);
        }
      }
      expect(wrong).toEqual([]);
    });
  }
});

// OWASP ASVS 5.0 V8.2.2: a person reaches only their own sessions, passkeys and keys. alice
// repeats, through the client, the write bob's own request then succeeds with.
describe("peer objects through the client", () => {
  const name = { name: "renamed" };
  const calls: Record<string, (c: AuthClient, id: string) => Promise<AuthResult<unknown>>> = {
    authSessionRename: (c, id) => c.renameSession(id, name),
    authSessionRevoke: (c, id) => c.revokeSession(id),
    authBrowserForget: (c, id) => c.forgetBrowser(id),
    authPasskeyRename: (c, id) => c.renamePasskey(Number(id), name),
    authPasskeyRemove: (c, id) => c.removePasskey(Number(id)),
    authKeyRename: (c, id) => c.renameKey(Number(id), name),
    authKeyRights: (c, id) => c.setKeyRights(Number(id), { rights: ["read"] }),
    authKeyPause: (c, id) => c.pauseKey(Number(id)),
    authKeyResume: (c, id) => c.resumeKey(Number(id)),
    authKeyRotate: (c, id) => c.rotateKey(Number(id)),
    authKeyRevoke: (c, id) => c.revokeKey(Number(id)),
  };
  const objectOf = (route: string): string =>
    route.startsWith("authSession")
      ? "session"
      : route.startsWith("authPasskey")
        ? "passkey"
        : route.startsWith("authBrowser")
          ? "browser"
          : "key";

  it("has a client call for every peer case", () => {
    expect(cases.peers.map((c) => c.route).sort()).toEqual(Object.keys(calls).sort());
  });

  it.each(cases.peers)("$policy: $route", async (c) => {
    const origin = world(c.policy);
    await reset(origin);
    await control(origin, "user", { name: "alice" });
    await control(origin, "user", { name: "bob" });
    const alice = clientOn(origin, await credential(origin, "session", "alice"));
    const bob = clientOn(origin, await credential(origin, "session", "bob"));
    const { id } = await control<{ id: string }>(origin, "object", {
      kind: objectOf(c.route),
      user: "bob",
    });
    await control(origin, "snapshot?user=bob", {});
    const call = calls[c.route];
    if (call === undefined) {
      throw new Error(`no client call for ${c.route}`);
    }
    expect(codeOf(await call(alice, id))).toBe(c.code);
    expect(await control(origin, "unchanged?user=bob")).toEqual({ unchanged: true });
    expect((await call(bob, id)).ok).toBe(true);
  });
});

// OWASP ASVS 5.0 V7.4.3: removing a factor offers to end every other session, in the same write.
describe("remove and end all other sessions through the client", () => {
  for (const policy of POLICIES) {
    for (const factor of ["totp", "passkey"] as const) {
      it.each([false, true])(`${policy}: ${factor}, end other sessions %s`, async (end) => {
        const origin = world(policy);
        await reset(origin);
        const caller = clientOn(origin, await credential(origin, "session"));
        const other = clientOn(origin, await credential(origin, "session"));
        const obj = await control<{ id: string; code?: string }>(origin, "object", {
          kind: factor,
          user: "root",
        });
        const r =
          factor === "totp"
            ? await caller.removeTOTP({ code: obj.code ?? "" }, { endOtherSessions: end })
            : await caller.removePasskey(Number(obj.id), undefined, { endOtherSessions: end });
        expect(r.ok, JSON.stringify(r)).toBe(true);
        expect((await caller.me()).ok).toBe(true);
        expect((await other.me()).ok).toBe(!end);
        const kinds = await control<string[]>(origin, "log");
        expect(kinds.filter((k) => k === "user_sessions_revoked")).toHaveLength(end ? 1 : 0);
      });
    }
  }
});

// The standard's rule 5.3: two first setups at once give one owner.
describe("first setup through the client", () => {
  it.each(POLICIES)("%s: two setups at once make one owner", async (policy: Policy) => {
    const origin = world(policy);
    await reset(origin, { owner: false });
    const answers = await Promise.all(
      ["alice@home", "bob@home"].map((username) =>
        clientOn(origin).setupPassword({ username, password: PASSWORD }),
      ),
    );
    expect(answers.filter((a) => a.ok)).toHaveLength(1);
    expect(answers.filter((a) => !a.ok).map(codeOf)).toEqual(["auth_setup_complete"]);
    expect(await control(origin, "users")).toEqual({ users: 1, owners: 1 });
  });
});

// The standard's rule 5.1 and the W3C Secure Contexts specification: the client sends nothing
// off a secure origin, and state() follows that rule too, since the app's transport may add a
// credential to any call (README, "Before sending any call"): the client refuses it as well,
// though the server admits it.
describe("the plain-HTTP pin", () => {
  // A plain request to path on the plain world, answering its code.
  async function serverCode(origin: string, method: string, path: string): Promise<string> {
    const r = await fetch(`${origin}${path}`, {
      method,
      headers: { "Sec-Fetch-Site": "same-origin", Origin: origin },
    });
    const body = (await r.json().catch(() => ({}))) as { code?: unknown };
    return typeof body.code === "string" ? body.code : "";
  }
  const pathOf = (path: string): string =>
    path
      .replace("{prefix}", "/api/auth")
      .replace("{oidcPrefix}", "/api/auth/oidc")
      .replace("{id}", "7");

  it.each(POLICIES)(
    "%s: with no page, the client refuses locally the routes the server refuses over plain HTTP, and state()",
    async (policy) => {
      const plain = world("plain");
      await reset(plain, { policy });
      // An app of one person has no routes about others, and the client does not know which app it is on.
      const served = new Set(
        cases.admission.filter((c) => c.policy === policy).map((c) => c.route),
      );
      const refusedByServer = new Set<string>();
      for (const r of routes) {
        if ((await serverCode(plain, r.method, pathOf(r.path))) === "auth_https_required") {
          refusedByServer.add(r.name);
        }
      }
      expect(refusedByServer.has("authState")).toBe(false);
      const port = new URL(plain).port;
      const client = clientOn(`http://app.example:${port}/`, {}, plain);
      const refusedLocally = new Set<string>();
      for (const r of clientRoutes) {
        const a = await callRoute(client, r.name);
        if (!a.ok && a.status === 0 && a.sent === false && a.code === "auth_https_required") {
          refusedLocally.add(r.name);
        }
      }
      expect([...refusedLocally].filter((n) => served.has(n)).sort()).toEqual(
        clientRoutes
          .map((r) => r.name)
          .filter((n) => refusedByServer.has(n) || n === "authState")
          .sort(),
      );
    },
  );

  // A plain request for authMe on the loopback world with Host host and any extra headers,
  // answering its code.
  function loopbackCode(
    origin: string,
    host: string,
    extra: Record<string, string> = {},
  ): Promise<string> {
    const u = new URL(origin);
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        { host: u.hostname, port: u.port, path: "/api/auth/me", headers: { ...extra, Host: host } },
        (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk: string) => (text += chunk));
          res.on("end", () => {
            try {
              resolve(String((JSON.parse(text) as { code?: unknown }).code ?? ""));
            } catch (e) {
              reject(e instanceof Error ? e : new Error(String(e)));
            }
          });
        },
      );
      req.on("error", reject);
      req.end();
    });
  }

  const admitted = ["localhost", "127.0.0.1", "127.1.2.3", "[::1]"];
  const refused = ["localhost.", "app.localhost", "[::ffff:7f00:1]", "127.0.0.1.nip.io"];

  it.each(POLICIES)(
    "%s: under the documented loopback resolver, the client and the server admit the same hosts",
    async (policy) => {
      const loopback = world("loopback");
      await reset(loopback, { policy });
      const port = new URL(loopback).port;
      for (const host of [...admitted, ...refused]) {
        const server = await loopbackCode(loopback, `${host}:${port}`);
        const local = await clientOn(`http://${host}:${port}/`, {}, loopback).me();
        const refusedLocally = !local.ok && local.status === 0 && local.sent === false;
        expect({ host, server, refusedLocally }).toEqual({
          host,
          server: admitted.includes(host) ? "auth_required" : "auth_https_required",
          refusedLocally: !admitted.includes(host),
        });
      }
    },
  );

  it.each(POLICIES)(
    "%s: a forwarding header, even empty, ends the loopback exception",
    async (policy) => {
      const loopback = world("loopback");
      await reset(loopback, { policy });
      const port = new URL(loopback).port;
      for (const name of ["Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto"]) {
        for (const value of ["", "127.0.0.1"]) {
          const server = await loopbackCode(loopback, `localhost:${port}`, { [name]: value });
          expect({ name, value, server }).toEqual({ name, value, server: "auth_https_required" });
        }
      }
    },
  );
});
