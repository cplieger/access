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
      error: "This needs HTTPS.",
    });
    expect(await client.me()).toMatchObject({ ok: false, code: "auth_https_required" });
    expect(urls).toEqual([]);
  });

  // Where no page exists, the plain route is no exception: a transport there may carry a key.
  it("refuses state to a plain origin too", async () => {
    const { client, urls } = recorded("http://app.example");
    expect(await client.state()).toMatchObject({
      ok: false,
      sent: false,
      code: "auth_https_required",
    });
    expect(urls).toEqual([]);
  });

  // A page served over plain HTTP may ask its own origin what the sign-in screen offers, since
  // the browser sends no __Host- Secure cookie there. That one call goes through the page's own
  // fetch with credentials omitted and no header but Accept, never the app's transport, which may
  // add an Authorization header (RFC 6750 §5.2); nothing else goes, and nothing goes elsewhere.
  it("sends state alone from a plain page to its own origin, outside the transport", async () => {
    vi.stubGlobal("location", new URL("http://app.example/login"));
    const sent: { url: string; init: RequestInit | undefined }[] = [];
    vi.stubGlobal("fetch", (url: string, init?: RequestInit) => {
      sent.push({ url, init });
      return Promise.resolve(Response.json(fixture("StateResponse")));
    });
    try {
      const { client, urls } = recorded();
      expect((await client.state()).ok).toBe(true);
      expect(await client.loginPassword({ username: "alice", password: "pw" })).toMatchObject({
        ok: false,
        sent: false,
        code: "auth_https_required",
      });
      const other = recorded("http://other.example");
      expect(await other.client.state()).toMatchObject({
        ok: false,
        sent: false,
        code: "auth_https_required",
      });
      expect(await recorded("https://app.example").client.state()).toMatchObject({
        ok: false,
        sent: false,
        code: "auth_cross_origin",
      });
      expect([...urls, ...other.urls]).toEqual([]);
      expect(sent).toEqual([
        {
          url: "http://app.example/api/auth/state",
          init: {
            method: "GET",
            credentials: "omit",
            redirect: "manual",
            headers: { Accept: "application/json" },
          },
        },
      ]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  // The plain call answers as the transport would: a redirect unfollowed, a refusal's code and
  // reason through the refusal hook, a body that is not the route's type as "decode", a failed
  // fetch as status 0.
  it.each([
    [
      "redirect",
      () => new Response(null, { status: 302, headers: { Location: "https://evil.example/" } }),
      { ok: false, status: 0, code: "redirect" },
    ],
    [
      "refusal",
      () => Response.json({ code: "auth_rate_limited", reason: "ip" }, { status: 429 }),
      { ok: false, status: 429, code: "auth_rate_limited", reason: "ip" },
    ],
    [
      "wrong body",
      () => Response.json({ secure: "no" }),
      { ok: false, status: 200, code: "decode" },
    ],
    [
      "network",
      () => {
        throw new TypeError("fetch failed");
      },
      { ok: false, status: 0, sent: true },
    ],
  ] as const)("answers a plain state %s as the transport would", async (_name, answer, want) => {
    vi.stubGlobal("location", new URL("http://app.example/login"));
    vi.stubGlobal("fetch", () => Promise.resolve().then(answer));
    try {
      expect(await recorded().client.state()).toMatchObject(want);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("needs a base where no page exists", () => {
    expect(() => recorded()).toThrow(TypeError);
  });
});
