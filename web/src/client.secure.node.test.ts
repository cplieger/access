import { describe, expect, it } from "vitest";
import { createAuthClient } from "./client.js";
import type { AuthClient } from "./client.js";
import type { AuthRequestOptions, AuthResult, AuthTransport } from "./transport.js";

interface Recorded {
  readonly client: AuthClient;
  readonly urls: string[];
}

function recorded(base?: string): Recorded {
  const urls: string[] = [];
  const fetch: AuthTransport = {
    requestRaw<T>(_m: string, path: string, _o?: AuthRequestOptions<T>): Promise<AuthResult<T>> {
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

  it("still sends the one plain route, state", async () => {
    const { client, urls } = recorded("http://app.example");
    expect((await client.state()).ok).toBe(true);
    expect(urls).toEqual(["http://app.example/api/auth/state"]);
  });

  it("needs a base where no page exists", () => {
    expect(() => recorded()).toThrow(TypeError);
  });
});
