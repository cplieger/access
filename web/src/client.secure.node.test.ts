import { describe, expect, it, vi } from "vitest";
import { createAuthClient } from "./client.js";
import type { AuthClient } from "./client.js";
import type { AuthResult, AuthTransport } from "./transport.js";
import { fixture } from "./test-helpers/wire.js";

interface Recorded {
  readonly client: AuthClient;
  readonly urls: string[];
}

function recorded(base?: string): Recorded {
  const urls: string[] = [];
  const fetch: AuthTransport = {
    requestRaw<T>(_m: string, path: string): Promise<AuthResult<T>> {
      urls.push(path);
      return Promise.resolve({
        ok: true,
        status: 204,
        data: undefined as T,
        headers: new Headers(),
      });
    },
  };
  return {
    client: createAuthClient({
      fetch,
      ...(base === undefined ? {} : { base }),
      prefix: "/api/auth",
      oidcPrefix: "/api/auth/oidc",
    }),
    urls,
  };
}

// W3C Secure Contexts §3.1, "Is origin potentially trustworthy?": https, and http on
// localhost, 127.0.0.0/8 or ::1, after WHATWG URL parsing. With no page, only the scheme and
// the host decide (the standard's rules 5.1 and 11.8).
describe("a credential call off a secure origin", () => {
  it.each([
    "https://app.example",
    "https://192.168.1.5:8443",
    "http://localhost",
    "http://localhost:8080/app/",
    "http://LOCALHOST:8080",
    "http://127.0.0.1:3000",
    "http://127.1",
    "http://127.255.255.254",
    "http://[::1]:3000",
    "http://[0:0:0:0:0:0:0:1]",
  ])("%s is sent", async (base) => {
    const { client, urls } = recorded(base);
    expect((await client.me()).ok).toBe(true);
    expect(urls).toEqual([new URL("/api/auth/me", base).href]);
  });

  it.each([
    "http://app.example",
    "http://192.168.1.5:8080",
    "http://localhost.:8080",
    "http://app.localhost",
    "http://localhost.example",
    "http://[::ffff:7f00:1]",
    "http://[::ffff:127.0.0.1]",
    "http://127.0.0.1.nip.io",
    "http://128.0.0.1",
    "http://0.0.0.0",
  ])("%s is refused before sending, auth_https_required", async (base) => {
    const { client, urls } = recorded(base);
    expect(await client.loginPassword({ username: "alice", password: "pw" })).toEqual({
      ok: false,
      status: 0,
      sent: false,
      code: "auth_https_required",
      error: "This request needs HTTPS. Use the app's https:// address.",
    });
    expect(await client.me()).toMatchObject({ ok: false, code: "auth_https_required" });
    expect(urls).toEqual([]);
  });

  // state() is no exception, with a page or without: the app's transport may add a credential
  // to any call (RFC 6750 §5.2), so nothing leaves a plain origin, through the transport or the
  // page's own fetch.
  it.each([
    ["no page", undefined, "http://app.example"],
    ["a plain page, its own origin", "http://app.example/login", undefined],
    ["a plain page, another plain origin", "http://app.example/login", "http://other.example"],
  ] as const)("refuses state from %s and sends nothing", async (_name, page, base) => {
    if (page !== undefined) {
      vi.stubGlobal("location", new URL(page));
    }
    const sent: unknown[] = [];
    vi.stubGlobal("fetch", (...args: unknown[]) => {
      sent.push(args);
      return Promise.resolve(Response.json(fixture("StateResponse")));
    });
    try {
      const { client, urls } = recorded(base);
      expect(await client.state()).toEqual({
        ok: false,
        status: 0,
        sent: false,
        code: "auth_https_required",
        error: "This request needs HTTPS. Use the app's https:// address.",
      });
      expect(urls).toEqual([]);
      expect(sent).toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("refuses state from a plain page to a secure origin elsewhere, auth_cross_origin", async () => {
    vi.stubGlobal("location", new URL("http://app.example/login"));
    try {
      const { client, urls } = recorded("https://app.example");
      expect(await client.state()).toMatchObject({
        ok: false,
        sent: false,
        code: "auth_cross_origin",
      });
      expect(urls).toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  // WHATWG URL: a path that begins "//", or "/\\" under a special scheme, names another host.
  // With no page, only the origin of base keeps an app's own call from leaving it, and the origin is
  // checked before any userinfo the URL carries.
  it.each([
    "//other.example/api/items",
    "/\\other.example/api/items",
    "//user:secret@other.example/api/items",
  ])("sends nothing for an app call to %s", async (path) => {
    const { client, urls } = recorded("https://app.example");
    expect(await client.request("GET", path as `/${string}`)).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code: "auth_cross_origin",
    });
    expect(urls).toEqual([]);
  });

  it.each([
    ["a path that does not resolve", "//"],
    ["credentials in the URL", "//user:secret@app.example/api/items"],
  ] as const)("refuses %s as invalid, sending nothing", async (_, path) => {
    const { client, urls } = recorded("https://app.example");
    expect(await client.request("GET", path)).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code: "invalid",
    });
    expect(urls).toEqual([]);
  });

  it.each([
    ["a file: base", "file:///app/index.html", "auth_https_required"],
    ["a base with an opaque origin", "data:text/plain,app", "invalid"],
  ] as const)("sends nothing from %s", async (_, base, code) => {
    const { client, urls } = recorded(base);
    expect(await client.request("GET", "/api/items")).toMatchObject({
      ok: false,
      status: 0,
      sent: false,
      code,
    });
    expect(urls).toEqual([]);
  });

  it("hands the transport no userinfo from base", async () => {
    const { client, urls } = recorded("https://user:secret@app.example");
    expect((await client.me()).ok).toBe(true);
    expect(urls).toEqual(["https://app.example/api/auth/me"]);
  });

  it("sends an app call to the origin of base, with no prefix", async () => {
    const { client, urls } = recorded("https://app.example/some/page");
    expect((await client.request("PATCH", "/api/items/7", { body: { n: 2 } })).ok).toBe(true);
    expect(urls).toEqual(["https://app.example/api/items/7"]);
  });

  it("needs a base where no page exists", () => {
    expect(() => recorded()).toThrow(TypeError);
  });
});
