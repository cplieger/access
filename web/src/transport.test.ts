import { createFetch } from "@cplieger/reactive/fetch";
import type { FetchInstance } from "@cplieger/reactive/fetch";
import { describe, expect, expectTypeOf, it } from "vitest";
import { createAuthClient } from "./client.js";
import type { AuthErr, AuthRequestOptions, AuthResult, AuthTransport } from "./transport.js";

// A transport on plain fetch with no library: what an app with neither reactive nor httpwire
// passes. A failure resolves as an AuthErr, as the transport contract says, never a rejection.
function plainTransport(fetchFn: typeof fetch): AuthTransport {
  return {
    async requestRaw<T>(method: string, path: string, o: AuthRequestOptions<T> = {}) {
      const init: RequestInit = {
        method,
        ...(o.redirect === "error" ? { redirect: "manual" } : {}),
      };
      if (o.body !== undefined) {
        init.body = JSON.stringify(o.body);
        init.headers = { "Content-Type": "application/json" };
      }
      const res = await fetchFn(path, init);
      const body: unknown = res.status === 204 ? undefined : await res.json();
      if (!res.ok) {
        return { ok: false, status: res.status, error: res.statusText, body, headers: res.headers };
      }
      const data = (o.ignoreBody === true ? undefined : o.decoder?.(body)) as T;
      return { ok: true, status: res.status, data, headers: res.headers };
    },
  };
}

function answering(status: number, body: unknown): typeof fetch {
  return () =>
    Promise.resolve(
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json", "Access-Change": "c1" },
      }),
    );
}

describe("AuthTransport", () => {
  it("is satisfied by reactive's FetchInstance", () => {
    expectTypeOf<FetchInstance>().toExtend<AuthTransport>();
    expectTypeOf<ReturnType<FetchInstance["requestRaw"]>>().toExtend<
      Promise<AuthResult<unknown>>
    >();
    const t: AuthTransport = createFetch({});
    expect(typeof t.requestRaw).toBe("function");
  });

  it("is satisfied by a plain-fetch transport the client then runs on", async () => {
    const c = createAuthClient({
      fetch: plainTransport(answering(401, { code: "auth_required", reason: "no_session" })),
      prefix: "/api/auth",
      oidcPrefix: "/api/auth/oidc",
    });
    const r = await c.me();
    expect(r.ok).toBe(false);
    const err = r as AuthErr;
    expect([err.status, err.code, err.reason]).toEqual([401, "auth_required", "no_session"]);
  });

  it("hands the answer's headers to the caller, on a success and a failure", async () => {
    const ok = await createAuthClient({
      fetch: createFetch({ fetchFn: answering(200, {}) }),
      prefix: "/api/auth",
      oidcPrefix: "/api/auth/oidc",
    }).logout();
    expect(ok.ok && ok.headers.get("Access-Change")).toBe("c1");
    const failed = await createAuthClient({
      fetch: createFetch({ fetchFn: answering(409, { code: "auth_username_taken" }) }),
      prefix: "/api/auth",
      oidcPrefix: "/api/auth/oidc",
    }).logout();
    expect(!failed.ok && failed.headers?.get("Access-Change")).toBe("c1");
  });
});
