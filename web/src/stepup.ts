import type { AuthErr, AuthResult } from "./transport.js";
import type { AuthClient } from "./client.js";
import { assign } from "./navigate.js";
import { startOIDC } from "./oidc.js";
import { stepUpWithPasskey } from "./webauthn.js";
import type { StepUpOutcome } from "./webauthn.js";
import { authCode, errorReason } from "./wire.js";
import type { MeResponse } from "./wire.js";

/** A way to re-authenticate. */
export type StepUpMethod = "password" | "passkey" | "oidc" | "totp";

/**
 * Asks the user how to re-authenticate, given the methods the account holds and what withStepUp
 * offers: the password only while methods.password_step_up, a passkey only while state().passkeys
 * and the user holds one, single sign-on only while the user is linked, it is available and
 * state().https_required does not list it, and the code only while methods.totp.usable and never
 * for a full_sign_in refusal. A choice outside offered is answered cancelled, with no request.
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
  /** Ends a passkey step-up's prompt, as stepUpWithPasskey's does. */
  readonly signal?: AbortSignal;
}

export type StepUpResult<T> =
  /** The action's own result, after at most one retry. */
  | { readonly kind: "done"; readonly result: AuthResult<T> }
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
 * Runs action, an app's own call or one of c's, and reads its result through c.settle; on an
 * auth_recent_auth_required refusal with no reason or the reason full_sign_in, asks prompt for a
 * method, re-authenticates and retries action once. Any other reason is returned as done. The
 * OIDC branch navigates away and never re-runs action. Keeps nothing in browser storage.
 */
export async function withStepUp<T>(
  c: AuthClient,
  action: () => Promise<AuthResult<T>>,
  o: StepUpOptions,
): Promise<StepUpResult<T>> {
  const first = c.settle(await action());
  if (first.ok || authCode(first) !== "auth_recent_auth_required") {
    return { kind: "done", result: first };
  }
  const retry = async (): Promise<StepUpResult<T>> => ({
    kind: "done",
    result: c.settle(await action()),
  });
  const reason = errorReason(first);
  if (reason !== undefined && reason !== "full_sign_in") {
    return { kind: "done", result: first };
  }
  const [me, state] = await Promise.all([c.me(), c.state()]);
  if (!me.ok) {
    return { kind: "step-up-failed", error: me };
  }
  if (!state.ok) {
    return { kind: "step-up-failed", error: state };
  }
  const { methods } = me.data;
  const offered: StepUpMethod[] = [];
  if (methods.password_step_up) {
    offered.push("password");
  }
  if (state.data.passkeys && methods.passkey_count > 0) {
    offered.push("passkey");
  }
  if (
    methods.oidc_linked &&
    methods.oidc_available &&
    !state.data.https_required.includes("oidc")
  ) {
    offered.push("oidc");
  }
  if (methods.totp.usable && reason === undefined) {
    offered.push("totp");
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
      const res = await startOIDC(c, "stepup", o.redirect ?? defaultRedirect());
      if (!res.ok) {
        return { kind: "step-up-failed", error: res };
      }
      (o.navigate ?? assign)(res.data.url);
      return { kind: "redirecting" };
    }
  }
}
