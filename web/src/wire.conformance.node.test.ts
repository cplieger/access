// Every refusal read with Node's plain fetch and nothing of this package: an app's client that
// takes no dependency reads code, reason and fields at the top level of the error body.
import { readFileSync } from "node:fs";
import { describe, expect, inject, it } from "vitest";

interface Route {
  readonly name: string;
  readonly method: string;
  readonly path: string;
  readonly params: readonly { readonly type: string }[];
  readonly codes: readonly { readonly code: string }[];
}

interface Case {
  readonly policy: "single_owner" | "multi_user";
  readonly route: string;
  readonly presented: string;
  readonly code: string;
}

const read = (path: string): unknown =>
  JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const routes = read("../testdata/wire/routes.json") as readonly Route[];
const cases = (read("../../accesstest/testdata/conformance/cases.json") as { admission: Case[] })
  .admission;
const ADMISSION_CODES = [
  "auth_required",
  "person_required",
  "auth_right_required",
  "auth_recent_auth_required",
  "auth_key_required",
];
// The refusals a stage before a route's handler, or an outage, answers: none proves admission.
const BEFORE_HANDLER = [
  "internal_error",
  "accounts_unavailable",
  "method_not_allowed",
  "auth_cross_origin",
  "auth_https_required",
  "auth_mixed_credentials",
  "rate_limited",
];

async function control<T>(origin: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${origin}/__control/${path}`, {
    method: body === undefined ? "GET" : "POST",
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  expect(r.ok, `control ${path}`).toBe(true);
  return (await r.json()) as T;
}

// A path value of each parameter's declared type.
function pathOf(r: Route): string {
  const value = r.params.some((p) => p.type === "integer")
    ? "999999"
    : "0123456789abcdef0123456789abcdef";
  const path = r.path
    .replace("{prefix}", "/api/auth")
    .replace("{oidcPrefix}", "/api/auth/oidc")
    .replace(/\{[^}]+\}/, value);
  return r.name === "authAdminSSOReadiness" ? `${path}?mode=for_linked` : path;
}

interface Refusal {
  readonly code: string;
  readonly reason?: string;
  readonly fields?: readonly { readonly path: string; readonly code: string }[];
}

// The error body's top level, checked against the envelope configuration.md shows.
function topLevel(body: unknown): Refusal {
  expect(typeof body === "object" && body !== null && !Array.isArray(body)).toBe(true);
  const b = body as Record<string, unknown>;
  expect(typeof b["code"]).toBe("string");
  if ("reason" in b) {
    expect(typeof b["reason"]).toBe("string");
  }
  if ("fields" in b) {
    expect(Array.isArray(b["fields"])).toBe(true);
  }
  return b as unknown as Refusal;
}

describe.each(["single_owner", "multi_user"] as const)("%s", (policy) => {
  const origin = inject("conformance")[policy] ?? "";

  it.each([...new Set(cases.map((c) => c.presented))])(
    "answers each route's admission to %s at the top level of the body",
    async (presented) => {
      await control(origin, "reset", { owner: true, bypass: presented === "bypass" });
      const wrong: string[] = [];
      for (const c of cases) {
        if (c.policy !== policy || c.presented !== presented) {
          continue;
        }
        const route = routes.find((r) => r.name === c.route);
        if (route === undefined) {
          throw new Error(`routes.json has no ${c.route}`);
        }
        const cred =
          presented === "anonymous" || presented === "bypass"
            ? {}
            : await control<{ cookie?: string; bearer?: string }>(origin, "credential", {
                kind: presented,
                user: "root",
              });
        const headers: Record<string, string> = { "Sec-Fetch-Site": "same-origin", Origin: origin };
        if (cred.cookie !== undefined) {
          headers["Cookie"] = cred.cookie;
        }
        if (cred.bearer !== undefined) {
          headers["Authorization"] = `Bearer ${cred.bearer}`;
        }
        const r = await fetch(`${origin}${pathOf(route)}`, {
          method: route.method,
          headers,
          redirect: "manual",
        });
        let got = "";
        if (
          r.status >= 400 &&
          (r.headers.get("Content-Type") ?? "").startsWith("application/json")
        ) {
          got = topLevel(await r.json()).code;
        }
        // An admitted call's answer came from its handler: a success or a redirect, or a refusal
        // in access's envelope whose code the route declares and no earlier stage answers.
        const reached =
          (r.status >= 200 && r.status < 400) ||
          (got !== "" && !BEFORE_HANDLER.includes(got) && route.codes.some((a) => a.code === got));
        if (c.code === "" && !ADMISSION_CODES.includes(got) && !reached) {
          wrong.push(`${c.route}: admitted answered ${r.status} ${JSON.stringify(got)}`);
        }
        got = ADMISSION_CODES.includes(got) ? got : "";
        if (got !== c.code) {
          wrong.push(`${c.route}: ${JSON.stringify(got)}, want ${JSON.stringify(c.code)}`);
        }
      }
      expect(wrong).toEqual([]);
    },
  );

  // RFC 8259 and errcode's field paths: a mistyped member is refused in the typed stage,
  // its field named at the top level.
  it("answers a refused field at the top level of the body", async () => {
    await control(origin, "reset", { owner: true });
    const r = await fetch(`${origin}/api/auth/login/password`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json" },
      body: JSON.stringify({ username: 7, password: "x" }),
    });
    expect(r.status).toBe(400);
    const b = topLevel(await r.json());
    expect(b.code).toBe("invalid_body");
    expect(b.fields?.map((f) => f.path)).toEqual(["username"]);
  });
});
