import type { AuthErr } from "./transport.js";
import { decoder } from "./client.js";
import type { AuthClient, Settled } from "./client.js";
import { assign } from "./navigate.js";
import { stepUpWithPasskey } from "./webauthn.js";
import type { StepUpOutcome } from "./webauthn.js";
import { authCode, errorReason, parseMeResponse } from "./wire.js";
import type { MeResponse } from "./wire.js";

const STEP_UP_METHODS = ["password", "passkey", "oidc", "totp", "password_and_code"] as const;

/** A way to re-authenticate; "password_and_code" asks for both at once. */
export type StepUpMethod = (typeof STEP_UP_METHODS)[number];

function isStepUpMethod(m: string): m is StepUpMethod {
  return (STEP_UP_METHODS as readonly string[]).includes(m);
}

/**
 * Asks the user how to re-authenticate, given the methods the account holds and what withStepUp
 * offers: what methods.step_up lists for this page. For a full_sign_in refusal the code alone is
 * never among them, and password_and_code is where methods.step_up_with_code says so.
 * A choice outside offered is answered cancelled, with no request.
 */
export type StepUpPrompt = (
  methods: MeResponse["methods"],
  offered: readonly StepUpMethod[],
) => Promise<StepUpMethod | "cancel">;

export interface StepUpOptions {
  readonly prompt: StepUpPrompt;
  /** The user's current password, or null when the user cancels. */
  readonly password: () => Promise<string | null>;
  /** A code from the user's authenticator app, or null when the user cancels. */
  readonly code: () => Promise<string | null>;
  /**
   * Where an OIDC step-up returns: the app's own relative path, at most 512 bytes, in which
   * the app encodes what to continue. Default location.pathname + location.search, or
   * location.pathname, or "/", the first that fits 512 bytes counted in UTF-8.
   */
  readonly redirect?: string;
  /** Default location.assign. */
  readonly navigate?: (url: string) => void;
  /** Ends a passkey step-up's prompt until its finish is handed to the client, as `PromptOptions` says. */
  readonly signal?: AbortSignal;
}

/** The client calls withStepUp makes, all an app's own client needs to give it. */
export type StepUpClient = Pick<
  AuthClient,
  | "prefix"
  | "request"
  | "stepUpPassword"
  | "stepUpCode"
  | "stepUpPasskeyBegin"
  | "stepUpPasskeyFinish"
  | "oidcStartStepUp"
>;

export type StepUpResult<T> =
  /** The action's own result, after at most one retry. */
  | { readonly kind: "done"; readonly result: Settled<T> }
  | { readonly kind: "cancelled" }
  | {
      readonly kind: "step-up-failed";
      readonly error: AuthErr | Exclude<StepUpOutcome, { kind: "stepped-up" }>;
    }
  /** OIDC: the page is leaving; nothing was retried. */
  | { readonly kind: "redirecting" };

const MAX_REDIRECT_BYTES = 512;

function fits(path: string): boolean {
  return new TextEncoder().encode(path).length <= MAX_REDIRECT_BYTES;
}

function defaultRedirect(): string {
  const { pathname, search } = globalThis.location;
  if (fits(pathname + search)) {
    return pathname + search;
  }
  return fits(pathname) ? pathname : "/";
}

/**
 * Runs action, one of the client's calls or an app's own through its `request`; on an
 * auth_recent_auth_required refusal with no reason or the reason full_sign_in, asks prompt for a
 * method, re-authenticates and retries action once. Any other reason is returned as done. The
 * OIDC branch navigates away and never re-runs action. Keeps nothing in browser storage.
 */
export async function withStepUp<T>(
  c: StepUpClient,
  action: () => Promise<Settled<T>>,
  o: StepUpOptions,
): Promise<StepUpResult<T>> {
  const first = await action();
  if (first.ok || authCode(first) !== "auth_recent_auth_required") {
    return { kind: "done", result: first };
  }
  const retry = async (): Promise<StepUpResult<T>> => ({
    kind: "done",
    result: await action(),
  });
  const reason = errorReason(first);
  if (reason !== undefined && reason !== "full_sign_in") {
    return { kind: "done", result: first };
  }
  // Not me(), whose answer names the account of the page: the page still shows the one before.
  const me = await c.request("GET", (c.prefix + "/me") as `/${string}`, {
    decoder: decoder(parseMeResponse),
  });
  if (!me.ok) {
    return { kind: "step-up-failed", error: me };
  }
  if (me.data === undefined) {
    return { kind: "done", result: first };
  }
  const { methods } = me.data;
  const full = reason !== undefined;
  const offered: StepUpMethod[] = methods.step_up
    .filter(isStepUpMethod)
    .filter((m) => m !== "totp" || !full);
  if (full && methods.step_up_with_code) {
    offered.push("password_and_code");
  }
  const choice = await o.prompt(methods, offered);
  if (choice !== "cancel" && !offered.includes(choice)) {
    return { kind: "cancelled" };
  }
  switch (choice) {
    case "cancel":
      return { kind: "cancelled" };
    case "password": {
      const password = await o.password();
      if (password === null) {
        return { kind: "cancelled" };
      }
      const res = await c.stepUpPassword({ password });
      return res.ok ? retry() : { kind: "step-up-failed", error: res };
    }
    case "password_and_code": {
      const password = await o.password();
      const code = password === null ? null : await o.code();
      if (password === null || code === null) {
        return { kind: "cancelled" };
      }
      const res = await c.stepUpPassword({ password, code });
      return res.ok ? retry() : { kind: "step-up-failed", error: res };
    }
    case "totp": {
      const code = await o.code();
      if (code === null) {
        return { kind: "cancelled" };
      }
      const res = await c.stepUpCode(code);
      return res.ok ? retry() : { kind: "step-up-failed", error: res };
    }
    case "passkey": {
      const out = await stepUpWithPasskey(c, o.signal === undefined ? {} : { signal: o.signal });
      switch (out.kind) {
        case "stepped-up":
          return retry();
        case "cancelled":
          return { kind: "cancelled" };
        default:
          return { kind: "step-up-failed", error: out };
      }
    }
    case "oidc": {
      const res = await c.oidcStartStepUp({ redirect: o.redirect ?? defaultRedirect() });
      if (!res.ok) {
        return { kind: "step-up-failed", error: res };
      }
      (o.navigate ?? assign)(res.data.url);
      return { kind: "redirecting" };
    }
  }
}
