import { spawn } from "node:child_process";
import type { ChildProcessByStdio } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { createFetch } from "@cplieger/reactive/fetch";
import type { ApiResult } from "@cplieger/reactive/fetch";
import { afterEach, describe, expect, inject, it } from "vitest";
import { createAuthClient } from "./client.js";
import type { AuthClient } from "./client.js";
import { authCode } from "./wire.js";
import type { Pending, SignInOutcome } from "./wire.js";

// The web half of the homelab drill: the real client against the drill server, a store on disk
// across restarts, each step sent over plain HTTP first and refused there before it reads
// anything (the standard's rules 5.1 and 5.2), then over the self-signed HTTPS port.

const OWNER = "owner";
const FIRST = "drill-first-password-7Qk2"; // gitleaks:allow (test fixture password)
const CHOSEN = "drill-chosen-password-9Lm4"; // gitleaks:allow (test fixture password)
const UNLOCKED = "drill-unlocked-password-3Rt8"; // gitleaks:allow (test fixture password)
const RECOVERED = "drill-recovered-password-5Wx1"; // gitleaks:allow (test fixture password)
const WRONG = "drill-wrong-password-0Zz0"; // gitleaks:allow (test fixture password)
const FAILURE_CAP = 100; // account.FailureCap: the wrong guesses that lock a password
const SESSION_COOKIE = "__Host-drill_session";
const TIMEOUT = 120_000;

/** RFC 4648 section 6 base32, padding optional, as an otpauth secret is written. */
function base32(text: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of text.replace(/=+$/, "")) {
    const i = alphabet.indexOf(ch);
    if (i < 0) {
      throw new Error(`not base32: ${ch}`);
    }
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

/** RFC 6238's six-digit HMAC-SHA1 code for the 30-second step holding unix seconds now. */
function totpCode(secret: Buffer, now: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30)));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac.at(-1) ?? 0) & 0x0f;
  const bin = mac.readUInt32BE(offset) & 0x7fffffff; // RFC 4226 section 5.3, dynamic truncation
  return String(bin % 1_000_000).padStart(6, "0");
}

interface Origins {
  readonly plain: string;
  readonly https: string;
  readonly ca: string;
}

interface Answer {
  readonly error?: string;
  readonly path?: string;
  readonly password?: string;
  readonly now?: number;
  readonly offset?: string;
}

/** One browser: a cookie jar shared by a client on each port, sending its Origin as a browser does. */
class Browser {
  readonly jar = new Map<string, string>();
  readonly plainCookies: string[] = [];
  readonly plain: AuthClient;
  readonly secure: AuthClient;

  private readonly lab: Homelab;

  constructor(lab: Homelab) {
    this.lab = lab;
    this.plain = this.client(lab.origins.plain, (c) => this.plainCookies.push(...c));
    this.secure = this.client(lab.origins.https, (c) => {
      for (const line of c) {
        this.keep(line);
      }
    });
  }

  private keep(setCookie: string): void {
    const [pair = "", ...attrs] = setCookie.split(";");
    const eq = pair.indexOf("=");
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    this.lab.secret("a cookie", value);
    const gone = attrs.some((a) => /^\s*max-age=(0|-)/i.test(a)) || value === "";
    if (gone) {
      this.jar.delete(name);
    } else {
      this.jar.set(name, value);
    }
  }

  private client(origin: string, setCookies: (c: string[]) => void): AuthClient {
    const fetchFn = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = new URL(
        typeof input === "string" ? input : input instanceof URL ? input.href : input.url,
      );
      const headers = new Headers(init?.headers);
      headers.set("Origin", origin);
      headers.set("Sec-Fetch-Site", "same-origin");
      const cookie = [...this.jar].map(([n, v]) => `${n}=${v}`).join("; ");
      if (cookie !== "") {
        headers.set("Cookie", cookie);
      }
      const body = typeof init?.body === "string" ? init.body : undefined;
      return send(url, init?.method ?? "GET", headers, body, this.lab.origins.ca, setCookies);
    };
    return createAuthClient({
      fetch: createFetch({ baseUrl: origin, fetchFn }),
      prefix: "/api/auth",
      oidcPrefix: "/api/auth/oidc",
    });
  }

  holdsSession(): boolean {
    return this.jar.has(SESSION_COOKIE);
  }
}

/** One request over node:http or node:https, trusting only the drill server's certificate. */
function send(
  url: URL,
  method: string,
  headers: Headers,
  body: string | undefined,
  ca: string,
  setCookies: (c: string[]) => void,
): Promise<Response> {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === "https:" ? https : http;
    const req = mod.request(url, { method, headers: Object.fromEntries(headers), ca }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("error", reject);
      res.on("end", () => {
        const out = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          for (const one of Array.isArray(v) ? v : v === undefined ? [] : [v]) {
            out.append(k, one);
          }
        }
        setCookies(res.headers["set-cookie"] ?? []);
        const status = res.statusCode ?? 0;
        const raw = Buffer.concat(chunks);
        resolve(
          new Response(status === 204 || raw.length === 0 ? null : raw, { status, headers: out }),
        );
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}

type Server = ChildProcessByStdio<Writable, Readable, Readable>;

/** The install across restarts: its store's directory, the running server and every secret seen. */
class Homelab {
  readonly dir = mkdtempSync(join(tmpdir(), "drill-"));
  origins: Origins = { plain: "", https: "", ca: "" };
  private proc: Server | undefined;
  private answers: AsyncIterator<string> | undefined;
  private stderr = "";
  private readonly secrets = new Map<string, string>();
  private readonly codes = new Map<string, string>();
  private clockOffset = "0s"; // the server's clock lead, kept across restarts as a used code's step is
  readonly refusals: unknown[] = [];

  private readonly requireSecondFactor: boolean;

  constructor(requireSecondFactor = false) {
    this.requireSecondFactor = requireSecondFactor;
  }

  async start(...flags: string[]): Promise<void> {
    const addr = (o: string): string => (o === "" ? "127.0.0.1:0" : new URL(o).host);
    const args = [
      "-dir",
      this.dir,
      "-plain",
      addr(this.origins.plain),
      "-tls",
      addr(this.origins.https),
      "-clock-offset",
      this.clockOffset,
    ];
    if (this.requireSecondFactor) {
      args.push("-require-second-factor");
    }
    const proc = spawn(inject("drillServer"), [...args, ...flags], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    proc.stderr.setEncoding("utf8");
    proc.stderr.on("data", (d: string) => (this.stderr += d));
    this.proc = proc;
    this.answers = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
    this.origins = JSON.parse(await this.line()) as Origins;
  }

  private async line(): Promise<string> {
    const next = await this.answers?.next();
    if (next === undefined || next.done === true) {
      throw new Error(`the drill server stopped: ${this.stderr}`);
    }
    return next.value;
  }

  /** One admin-socket request and its answer. */
  async socket(op: string, opts: { keep?: boolean; enable?: boolean } = {}): Promise<Answer> {
    this.proc?.stdin.write(`${JSON.stringify({ op, ...opts })}\n`);
    return JSON.parse(await this.line()) as Answer;
  }

  async stop(): Promise<void> {
    const proc = this.proc;
    if (proc === undefined) {
      return;
    }
    this.proc = undefined;
    const code = await new Promise<number | null>((resolve) => {
      proc.on("exit", resolve);
      proc.stdin.end();
    });
    expect(code, this.stderr).toBe(0);
  }

  async restart(...flags: string[]): Promise<void> {
    await this.stop();
    await this.start(...flags);
  }

  browser(): Browser {
    return new Browser(this);
  }

  secret(label: string, value: string | undefined): void {
    if (value !== undefined && value !== "") {
      this.secrets.set(value, label);
    }
  }

  temporary(pw: string | undefined): string {
    expect(pw).toBeTypeOf("string");
    this.secret("a temporary password", pw);
    this.secret("a temporary password's canonical form", pw?.replaceAll("-", ""));
    return pw ?? "";
  }

  /** The next step's authenticator code: the server's clock moves one period first. */
  async nextCode(secret: Buffer): Promise<string> {
    const { now, offset } = await this.socket("advance");
    this.clockOffset = offset ?? "0s";
    const c = totpCode(secret, now ?? 0);
    this.codes.set(c, "an authenticator code");
    return c;
  }

  private store(): string {
    return readFileSync(join(this.dir, "store.json"), "utf8");
  }

  /**
   * Sends call over plain HTTP from b and requires 403 auth_https_required, no cookie and the
   * store's file unchanged; then sends it over HTTPS and answers that.
   */
  async both<T>(b: Browser, call: (c: AuthClient) => Promise<ApiResult<T>>): Promise<ApiResult<T>> {
    const before = this.store();
    const cookies = b.plainCookies.length;
    const plain = await call(b.plain);
    expect(plain.ok).toBe(false);
    if (!plain.ok) {
      this.refusals.push(plain);
      expect([plain.status, authCode(plain)]).toEqual([403, "auth_https_required"]);
    }
    expect(b.plainCookies.slice(cookies)).toEqual([]);
    expect(this.store()).toBe(before);
    const secure = await call(b.secure);
    if (!secure.ok) {
      this.refusals.push(secure);
    }
    return secure;
  }

  /** Every secret the drill saw, in no server log, client refusal or the store's file at rest. */
  check(): void {
    for (const pw of [FIRST, CHOSEN, UNLOCKED, RECOVERED, WRONG]) {
      this.secret("a drill password", pw);
    }
    const sinks = {
      "a server log": this.stderr,
      "a client refusal": JSON.stringify(this.refusals),
      "the store's file": this.store(),
    };
    expect(this.stderr).toContain('"msg":"refusal"');
    for (const [sink, text] of Object.entries(sinks)) {
      for (const [value, label] of this.secrets) {
        expect(text.includes(value), `${label} in ${sink}`).toBe(false);
      }
      for (const [c, label] of this.codes) {
        expect(new RegExp(`(^|\\D)${c}(\\D|$)`).test(text), `${label} in ${sink}`).toBe(false);
      }
    }
  }

  async close(): Promise<void> {
    await this.stop();
    rmSync(this.dir, { recursive: true, force: true });
  }
}

function ok<T>(r: ApiResult<T>): T {
  if (!r.ok) {
    throw new Error(`refused ${r.status} ${r.code ?? ""}`);
  }
  return r.data;
}

function pending(out: SignInOutcome, next: Pending["next"]): Pending {
  if (!("pending" in out) || out.pending.next !== next) {
    throw new Error(`outcome ${JSON.stringify(Object.keys(out))}, want ${next}`);
  }
  return out.pending;
}

function signedIn(out: SignInOutcome): void {
  expect("signed_in" in out && out.signed_in.user.username).toBe(OWNER);
}

let lab: Homelab | undefined;
afterEach(async () => {
  await lab?.close();
  lab = undefined;
});

/** Drill steps one browser takes, each through Homelab.both. */
function steps(h: Homelab, b: Browser) {
  const outcome = async (
    call: (c: AuthClient) => Promise<ApiResult<SignInOutcome>>,
  ): Promise<SignInOutcome> => {
    const out = ok(await h.both(b, call));
    if ("pending" in out) {
      h.secret("a pending sign-in's ticket", out.pending.ticket);
    }
    if ("signed_in" in out) {
      h.secret("a recovery code", out.signed_in.recovery_code);
    }
    if ("credential_set" in out) {
      h.secret("a recovery code", out.credential_set.recovery_code);
    }
    return out;
  };
  return {
    outcome,
    login: (password: string) => outcome((c) => c.loginPassword({ username: OWNER, password })),
    async code(p: Pending, secret: Buffer): Promise<SignInOutcome> {
      expect(p.methods).toContain("totp");
      const code = await h.nextCode(secret);
      return outcome((c) => c.loginCode(p.ticket, code));
    },
    async setPassword(p: Pending, password: string): Promise<void> {
      expect(p.next).toBe("set_credential");
      expect(
        "credential_set" in (await outcome((c) => c.loginSetPassword(p.ticket, password))),
      ).toBe(true);
      expect(b.holdsSession()).toBe(false);
    },
    async enrolTOTP(): Promise<Buffer> {
      const begin = ok(await h.both(b, (c) => c.beginTOTP()));
      h.secret("the authenticator secret", begin.text);
      const secret = base32(begin.text);
      const code = await h.nextCode(secret);
      h.secret(
        "a recovery code",
        ok(await h.both(b, (c) => c.finishTOTP({ ticket: begin.ticket, code }))).recovery_code,
      );
      return secret;
    },
    async enrolPending(p: Pending): Promise<Buffer> {
      expect([p.next, p.methods.includes("totp")]).toEqual(["enrol", true]);
      const begin = ok(await h.both(b, (c) => c.pendingTOTPBegin({ ticket: p.ticket })));
      h.secret("the authenticator secret", begin.text);
      const secret = base32(begin.text);
      const code = await h.nextCode(secret);
      const got = ok(await h.both(b, (c) => c.pendingTOTPFinish(p.ticket, code)));
      if ("signed_in" in got) {
        h.secret("a recovery code", got.signed_in.recovery_code);
      }
      if ("credential_set" in got) {
        h.secret("a recovery code", got.credential_set.recovery_code);
      }
      return secret;
    },
  };
}

/** The owner's first visit by IP address: plain HTTP offers no form, setup runs over HTTPS. */
async function firstSetup(h: Homelab): Promise<{ owner: Browser; out: SignInOutcome }> {
  const owner = h.browser();
  const plain = ok(await owner.plain.state());
  expect([plain.setup_required, plain.secure, plain.password_login, plain.passkeys]).toEqual([
    true,
    false,
    false,
    false,
  ]);
  expect(plain.https_required).toContain("setup");
  expect(plain.https_origin).toBe(h.origins.https);
  const secure = ok(await owner.secure.state());
  expect([
    secure.setup_required,
    secure.secure,
    secure.password_login,
    secure.passkeys,
    secure.https_required,
  ]).toEqual([true, true, true, false, []]);
  const { path, error } = await h.socket("setup-token");
  expect(error).toBeUndefined();
  const raw = readFileSync(path ?? "", "utf8");
  expect(raw).toMatch(/^[^\r\n]+\n$/);
  const token = raw.slice(0, -1);
  h.secret("the setup token", token);
  const out = await steps(h, owner).outcome((c) =>
    c.setupPassword({ token, username: OWNER, password: FIRST }),
  );
  return { owner, out };
}

describe("the homelab drill through the client", () => {
  it("matches RFC 6238 Appendix B's SHA-1 vectors, cut to six digits", () => {
    const key = Buffer.from("12345678901234567890");
    expect([59, 1111111109, 1234567890, 2000000000].map((t) => totpCode(key, t))).toEqual([
      "287082",
      "081804",
      "005924",
      "279037",
    ]);
    expect(base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").toString()).toBe("12345678901234567890");
  });

  it(
    "sets up, loses every factor, unlocks, recovers with password sign-in off and signs in with the provider down",
    async () => {
      const h = new Homelab();
      lab = h;
      await h.start();
      const { owner, out } = await firstSetup(h);
      expect("signed_in" in out && out.signed_in.user.owner).toBe(true);
      let secret = await steps(h, owner).enrolTOTP();

      // A restart keeps the account; the owner signs in from a new browser.
      await h.restart();
      const b0 = h.browser();
      expect(ok(await b0.secure.state()).setup_required).toBe(false);
      let s = steps(h, b0);
      signedIn(await s.code(pending(await s.login(FIRST), "second_factor"), secret));

      // Every factor lost: the socket's temporary password, then the chosen password.
      let temp = h.temporary((await h.socket("issue")).password);
      s = steps(h, h.browser());
      await s.setPassword(pending(await s.login(temp), "set_credential"), CHOSEN);
      const spent = await h.both(h.browser(), (c) =>
        c.loginPassword({ username: OWNER, password: temp }),
      );
      expect(spent.status).toBe(401);
      s = steps(h, h.browser());
      signedIn(await s.login(CHOSEN));
      secret = await s.enrolTOTP();

      // A stranger locks the password; the socket unlocks it, keeping the authenticator app.
      const stranger = h.browser();
      for (let i = 0; i < FAILURE_CAP; i++) {
        expect(
          (await h.both(stranger, (c) => c.loginPassword({ username: OWNER, password: WRONG })))
            .status,
        ).toBe(401);
      }
      expect(
        (await h.both(h.browser(), (c) => c.loginPassword({ username: OWNER, password: CHOSEN })))
          .status,
      ).toBe(401);
      temp = h.temporary((await h.socket("issue", { keep: true })).password);
      s = steps(h, h.browser());
      const factor = pending(await s.login(temp), "second_factor");
      await s.setPassword(pending(await s.code(factor, secret), "set_credential"), UNLOCKED);
      s = steps(h, h.browser());
      signedIn(await s.code(pending(await s.login(UNLOCKED), "second_factor"), secret));

      // Password sign-in turned off, the authenticator lost: owner recovery from the socket.
      expect((await h.socket("password-off")).error).toBeUndefined();
      expect(
        (await h.both(h.browser(), (c) => c.loginPassword({ username: OWNER, password: UNLOCKED })))
          .status,
      ).toBe(401);
      expect(await h.socket("recover")).toEqual({ error: "password_login_disabled" });
      temp = h.temporary((await h.socket("recover", { enable: true })).password);
      s = steps(h, h.browser());
      await s.setPassword(pending(await s.login(temp), "set_credential"), RECOVERED);

      // A restart with the identity provider down: password sign-in still works.
      h.secret("the client secret", "drill-client-secret");
      await h.restart("-oidc-down");
      const b = h.browser();
      const state = ok(await b.secure.state());
      expect([state.oidc_provider, state.password_login]).toEqual([undefined, true]);
      signedIn(await steps(h, b).login(RECOVERED));
      expect(ok(await h.both(b, (c) => c.me())).user.username).toBe(OWNER);
      h.check();
    },
    TIMEOUT,
  );

  it(
    "writes the chosen password with a new authenticator app under the second-factor rule",
    async () => {
      const h = new Homelab(true);
      lab = h;
      await h.start();
      const { owner, out } = await firstSetup(h);
      await steps(h, owner).enrolPending(pending(out, "enrol"));
      const temp = h.temporary((await h.socket("issue")).password);
      let s = steps(h, h.browser());
      const set = pending(await s.login(temp), "set_credential");
      const staged = await s.outcome((c) => c.loginSetPassword(set.ticket, CHOSEN));
      const secret = await s.enrolPending(pending(staged, "enrol"));
      s = steps(h, h.browser());
      signedIn(await s.code(pending(await s.login(CHOSEN), "second_factor"), secret));
      h.check();
    },
    TIMEOUT,
  );
});
