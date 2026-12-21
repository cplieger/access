// The published package, packed and installed into an empty project beside its one required
// peer and nothing else, signs in, reads a refusal and signs out over Node's plain fetch.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import type * as Access from "./index.js";
import type { AuthRequestOptions, AuthResult } from "./transport.js";

const PASSWORD = "correct-horse-battery-staple-9"; // gitleaks:allow (test fixture password)
const web = fileURLToPath(new URL("..", import.meta.url));
let dir = "";
let project = "";

function npm(cwd: string, ...args: string[]): string {
  return execFileSync("npm", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

// npm 12 answers --json as an object keyed by package name.
function pack(from: string): string {
  const out = JSON.parse(
    npm(web, "pack", "--json", "--ignore-scripts", "--pack-destination", dir, from),
  ) as Record<string, { readonly filename?: string }>;
  const name = Object.values(out)[0]?.filename;
  if (name === undefined) {
    throw new Error(`npm pack ${from} wrote no tarball`);
  }
  return join(dir, name);
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "access-packed-"));
  const access = pack(".");
  const httpwire = pack("./node_modules/@cplieger/httpwire");
  project = join(dir, "project");
  mkdirSync(project);
  writeFileSync(
    join(project, "package.json"),
    JSON.stringify({ name: "packed", private: true, type: "module" }),
  );
  // A consumer's own module: it reaches the package by name, through its exports map.
  writeFileSync(join(project, "consumer.ts"), 'export * from "@cplieger/access";\n');
  npm(
    project,
    "install",
    "--offline",
    "--no-audit",
    "--no-fund",
    "--ignore-scripts",
    access,
    httpwire,
  );
});

afterAll(() => {
  if (dir !== "") {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A transport on Node's plain fetch with a cookie jar: the AuthTransport contract and no more.
function plainTransport(origin: string): Access.AuthTransport {
  let cookie = "";
  return {
    async requestRaw<T>(
      method: Access.AuthMethod,
      path: string,
      o: AuthRequestOptions<T> = {},
    ): Promise<AuthResult<T>> {
      const headers: Record<string, string> = { "Sec-Fetch-Site": "same-origin", Origin: origin };
      if (cookie !== "") {
        headers["Cookie"] = cookie;
      }
      if (o.body !== undefined) {
        headers["Content-Type"] = "application/json";
      }
      const r = await fetch(path, {
        method,
        headers,
        redirect: o.redirect ?? "follow",
        ...(o.body === undefined ? {} : { body: JSON.stringify(o.body) }),
      });
      for (const line of r.headers.getSetCookie()) {
        const pair = line.split(";")[0] ?? "";
        if (pair.startsWith("__Host-auth_session=")) {
          cookie = pair;
        }
      }
      const text = await r.text();
      const body: unknown = text === "" ? undefined : JSON.parse(text);
      if (!r.ok) {
        return { ok: false, status: r.status, error: r.statusText, body, headers: r.headers };
      }
      const data = (
        o.ignoreBody === true || o.decoder === undefined ? undefined : o.decoder(body)
      ) as T;
      return { ok: true, status: r.status, data, headers: r.headers };
    },
  };
}

describe("the packed client", () => {
  it("installs with only its required peer", () => {
    expect(readdirSync(join(project, "node_modules", "@cplieger")).sort()).toEqual([
      "access",
      "httpwire",
    ]);
    expect(readdirSync(join(project, "node_modules")).filter((n) => !n.startsWith("."))).toEqual([
      "@cplieger",
    ]);
  });

  it("signs in, reads a refusal and signs out over plain fetch", async () => {
    const origin = inject("conformance")["multi_user"] ?? "";
    const reset = await fetch(`${origin}/__control/reset`, {
      method: "POST",
      body: '{"owner":true}',
    });
    expect(reset.ok).toBe(true);
    const packed = (await import(join(project, "consumer.ts"))) as typeof Access;
    const client = packed.createAuthClient({
      fetch: plainTransport(origin),
      base: origin,
      prefix: "/api/auth",
      oidcPrefix: "/api/auth/oidc",
    });
    const refused = await client.loginPassword({ username: "root", password: `${PASSWORD}-wrong` });
    expect(refused.ok ? "" : refused.code).toBe("auth_invalid_credentials");
    expect((await client.loginPassword({ username: "root", password: PASSWORD })).ok).toBe(true);
    expect((await client.me()).ok).toBe(true);
    expect((await client.logout()).ok).toBe(true);
    const after = await client.me();
    expect(after.ok ? "" : after.code).toBe("auth_required");
  });
});
