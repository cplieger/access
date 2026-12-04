import type { ApiResult } from "@cplieger/reactive/fetch";
import type { AuthClient } from "./client.js";
import { knownCode } from "./wire.js";
import type {
  AuthCode,
  ConfirmIntent,
  MeResponse,
  OIDCStartResponse,
  PendingLinkResponse,
} from "./wire.js";

/**
 * The URL that starts an OIDC sign-in, for a plain navigation or a link: GET
 * {oidcPrefix}/start/signin, with redirect, the app's relative return path, when given. The
 * server lands on "/" for a redirect it refuses.
 */
export function oidcSignInURL(c: AuthClient, redirect?: string): string {
  const start = `${c.oidcPrefix}/start/signin`;
  return redirect === undefined || redirect === ""
    ? start
    : `${start}?${new URLSearchParams({ redirect }).toString()}`;
}

/**
 * Link and step-up POST same-origin first, then navigate to the returned URL. redirect is the
 * app's relative return path, at most 512 bytes (access.MaxOIDCRedirectBytes); the server refuses a
 * longer one.
 */
export function startOIDC(
  c: AuthClient,
  intent: "link" | "stepup",
  redirect?: string,
): Promise<ApiResult<OIDCStartResponse>> {
  const r = redirect === undefined ? {} : { redirect };
  return intent === "link" ? c.oidcStartLink(r) : c.oidcStartStepUp(r);
}

export type OIDCReturn =
  | { readonly kind: "none" }
  | { readonly kind: "not_linked" }
  | { readonly kind: "linked" }
  | { readonly kind: "stepped_up" }
  | { readonly kind: "confirmed" }
  | { readonly kind: "continue" }
  | { readonly kind: "error"; readonly code: AuthCode | undefined };

/**
 * Reads the callback's markers from search (location.search). An auth_error outside the
 * AuthCode union gives code undefined, and an auth_error beside an oidc marker is the error.
 * A marker is a hint any link can carry, so the page dispatches on none without the user's
 * click but "continue", whose oidcContinue commits only what this browser's continuation
 * cookie sealed. A lasting continuation is bound to continuation.put's nonce, never to URL
 * arguments alone.
 */
export function readOIDCReturn(search: string): OIDCReturn {
  const q = new URLSearchParams(search);
  const errors = q.getAll("auth_error");
  if (errors.length > 0) {
    const only = errors.length === 1 ? errors[0] : undefined;
    return { kind: "error", code: only === undefined ? undefined : knownCode(only) };
  }
  const markers = q.getAll("oidc");
  if (markers.length !== 1) {
    return { kind: "none" };
  }
  switch (markers[0]) {
    case "not_linked":
      return { kind: "not_linked" };
    case "linked":
      return { kind: "linked" };
    case "stepped_up":
      return { kind: "stepped_up" };
    case "confirmed":
      return { kind: "confirmed" };
    case "continue":
      return { kind: "continue" };
    default:
      return { kind: "none" };
  }
}

/**
 * The IdP identity a not-linked OIDC sign-in left in its pending-link cookie. The read is
 * admitted like the sign-in start: `auth_https_required` over plain HTTP,
 * `auth_oidc_unavailable` with OIDC off, and `auth_rate_limited` past the per-IP request limit.
 */
export function pendingLink(c: AuthClient): Promise<ApiResult<PendingLinkResponse>> {
  return c.oidcPending();
}

/**
 * Asks the IdP to sign the pending identity in again for the submit named by intent: navigate to
 * the answer's URL, which returns to the sign-in page with oidc=confirmed and the renewed pending
 * state. The renewed proof serves that submit alone: "link" from this session, "admin_link" to
 * username and its current temporary password, "create" any creation. Run it when pendingLink
 * answers fresh false, or a submit answers confirm_required.
 */
export function confirmPendingLink(
  c: AuthClient,
  intent: ConfirmIntent,
  username?: string,
): Promise<ApiResult<OIDCStartResponse>> {
  return c.oidcStartConfirm(username === undefined ? { intent } : { intent, username });
}

/** Links the pending IdP identity to the signed-in user and returns the updated user. */
export function completePendingLink(c: AuthClient): Promise<ApiResult<MeResponse>> {
  return c.oidcLinkPending();
}
