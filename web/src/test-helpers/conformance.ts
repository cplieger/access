import { readFileSync } from "node:fs";
import { createFetch } from "@cplieger/reactive/fetch";
import { inject } from "vitest";
import { createAuthClient } from "../client.js";
import type { AuthClient } from "../client.js";

/** The origin of each world the fixture serves, by name. */
export function world(name: "single_owner" | "multi_user" | "plain" | "loopback"): string {
  const w = inject("conformance")[name];
  if (w === undefined) {
    throw new Error(`the fixture serves no world ${name}`);
  }
  return w;
}

export const POLICIES = ["single_owner", "multi_user"] as const;
export type Policy = (typeof POLICIES)[number];

/** One credential the suites present: a session cookie, a Bearer key or nothing. */
export interface Credential {
  readonly cookie?: string;
  readonly bearer?: string;
}

/** Sends a /__control/ request to the world at origin and answers its JSON. */
export async function control<T>(origin: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${origin}/__control/${path}`, {
    method: body === undefined ? "GET" : "POST",
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!r.ok) {
    throw new Error(`control ${path} answered ${String(r.status)}: ${await r.text()}`);
  }
  return (await r.json()) as T;
}

/** A new world at origin with root as its owner (owner unset or true). */
export function reset(
  origin: string,
  o: { readonly policy?: Policy; readonly owner?: boolean; readonly bypass?: boolean } = {},
): Promise<unknown> {
  return control(origin, "reset", { owner: true, ...o });
}

/** A new credential of kind for user. */
export function credential(origin: string, kind: string, user = "root"): Promise<Credential> {
  return control<Credential>(origin, "credential", { kind, user });
}

/**
 * A browser's fetch on origin's page: same-origin Fetch Metadata, its cookie jar seeded with c and
 * kept from each answer's Set-Cookie, and c's Bearer key. to, where set, is the origin the request
 * is sent to in place of its own.
 */
function browserFetch(origin: string, c: Credential = {}, to?: string): typeof fetch {
  const jar = new Map<string, string>();
  const keep = (line: string): void => {
    const pair = line.split(";")[0] ?? "";
    const i = pair.indexOf("=");
    if (i > 0) {
      jar.set(pair.slice(0, i), pair.slice(i + 1));
    }
  };
  if (c.cookie !== undefined) {
    keep(c.cookie);
  }
  return async (input, init) => {
    const u = new URL(input instanceof Request ? input.url : String(input));
    const url = to === undefined ? u : new URL(u.pathname + u.search, to);
    const headers = new Headers(init?.headers);
    headers.set("Origin", origin);
    headers.set("Sec-Fetch-Site", "same-origin");
    const cookies = [...jar].filter(([, v]) => v !== "").map(([k, v]) => `${k}=${v}`);
    if (cookies.length > 0) {
      headers.set("Cookie", cookies.join("; "));
    }
    if (c.bearer !== undefined) {
      headers.set("Authorization", `Bearer ${c.bearer}`);
    }
    const r = await fetch(url, { ...init, headers });
    for (const line of r.headers.getSetCookie()) {
      keep(line);
    }
    return r;
  };
}

/** The client on reactive's createFetch over browserFetch, its routes resolved against base. */
export function clientOn(base: string, c: Credential = {}, to?: string): AuthClient {
  return createAuthClient({
    fetch: createFetch({ fetchFn: browserFetch(new URL(base).origin, c, to) }),
    base,
    prefix: "/api/auth",
    oidcPrefix: "/api/auth/oidc",
  });
}

/** The refusals a stage before a route's handler, or an outage, answers: none proves admission. */
const BEFORE_HANDLER: readonly string[] = [
  "internal_error",
  "accounts_unavailable",
  "method_not_allowed",
  "auth_cross_origin",
  "auth_https_required",
  "auth_mixed_credentials",
  "rate_limited",
];

/**
 * Whether an admitted call's answer came from its route's handler: a success or a redirect, or a
 * refusal in access's envelope whose code the route declares and no earlier stage answers. A
 * router's own 404, an outage and a body the client could not read are none.
 */
export function reachedHandler(
  codes: readonly { readonly code: string }[],
  status: number,
  code: string,
): boolean {
  if (status >= 200 && status < 400) {
    return true;
  }
  return code !== "" && !BEFORE_HANDLER.includes(code) && codes.some((a) => a.code === code);
}

/** The codes a route's admission answers: rules 3.4, 4.1 and 4.3 of the standard. */
export const ADMISSION_CODES: readonly string[] = [
  "auth_required",
  "person_required",
  "auth_right_required",
  "auth_recent_auth_required",
  "auth_key_required",
];

interface AdmissionCase {
  readonly policy: Policy;
  readonly route: string;
  readonly presented: string;
  readonly code: string;
}

interface PeerCase {
  readonly policy: Policy;
  readonly route: string;
  readonly code: string;
}

/** accesstest's case table, written by its TestCasesFile from the Go suites' own table. */
export const cases = JSON.parse(
  readFileSync(
    new URL("../../../accesstest/testdata/conformance/cases.json", import.meta.url),
    "utf8",
  ),
) as { readonly admission: readonly AdmissionCase[]; readonly peers: readonly PeerCase[] };
