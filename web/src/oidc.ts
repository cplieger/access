import type { AuthClient, Settled } from "./client.js";
import { knownCode } from "./wire.js";
import type { AuthCode, MeResponse, OIDCStartResponse, PendingLinkResponse } from "./wire.js";

/**
 * Sign-in, link and step-up POST same-origin first; the page then navigates to the answered url.
 * redirect is the app's relative return path, at most 512 bytes (access.MaxOIDCRedirectBytes); the
 * server refuses a longer one.
 */
export function startOIDC(
  c: AuthClient,
  intent: "signin" | "link" | "stepup",
  redirect?: string,
): Promise<Settled<OIDCStartResponse>> {
  const r = redirect === undefined ? {} : { redirect };
  switch (intent) {
    case "signin":
      return c.oidcStartSignIn(r);
    case "link":
      return c.oidcStartLink(r);
    case "stepup":
      return c.oidcStartStepUp(r);
  }
}

export type OIDCReturn =
  | { readonly kind: "none" }
  | { readonly kind: "not_linked" }
  | { readonly kind: "link" }
  | { readonly kind: "stepped_up" }
  | { readonly kind: "confirmed" }
  | { readonly kind: "error"; readonly code: AuthCode | undefined };

/**
 * Reads the callback's markers from search (location.search). An auth_error outside the
 * AuthCode union gives code undefined, and an auth_error beside an oidc marker is the error.
 * A marker is a hint any link can carry: the page never dispatches on it without the user's
 * click, and a lasting continuation is bound to same-origin state, continuation.put's nonce,
 * never to URL arguments alone. "link" is a link that waits: nothing is linked until the page has
 * shown pendingLink's name and the person said yes, with completePendingLink.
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
    case "link":
      return { kind: "link" };
    case "stepped_up":
      return { kind: "stepped_up" };
    case "confirmed":
      return { kind: "confirmed" };
    default:
      return { kind: "none" };
  }
}

/**
 * The IdP identity a not-linked OIDC sign-in, or a link that waits for the person's yes, left in
 * its pending-link cookie. The read is
 * admitted like the sign-in start: `auth_https_required` over plain HTTP,
 * `auth_oidc_unavailable` with OIDC off, and `rate_limited` past the per-IP request limit.
 */
export function pendingLink(c: AuthClient): Promise<Settled<PendingLinkResponse>> {
  return c.oidcPending();
}

/**
 * Asks the IdP to sign the pending identity in again, so a link may use it: navigate to the
 * answer's URL, which returns to the sign-in page with oidc=confirmed and the renewed pending
 * state, under the same attempt. Run it when pendingLink answers fresh false, or a submit answers
 * confirm_required. attempt is pendingLink's answer for the identity the page shows; another
 * attempt's answers not_found.
 */
export function confirmPendingLink(
  c: AuthClient,
  attempt: string,
): Promise<Settled<OIDCStartResponse>> {
  return c.oidcStartConfirm({ attempt });
}

/**
 * Links the pending IdP identity named by attempt, pendingLink's answer, to the signed-in user and
 * returns the updated user; another attempt's answers not_found.
 */
export function completePendingLink(c: AuthClient, attempt: string): Promise<Settled<MeResponse>> {
  return c.oidcLinkPending({ attempt });
}
