import type { Settled } from "./client.js";

const HOUR = 3_600_000;
const MINUTE = 60_000;

/** What a person does on a page. Moving the mouse over it is not using it. */
const USE = ["pointerdown", "keydown"] as const;

/** Asks for another session cookie while somebody uses the page. */
export interface Renewal {
  /** The session is another one or was read again: renewAfter is me's session.renew_after. */
  readonly start: (renewAfter: string) => void;
  /** Nobody is signed in any more. */
  readonly stop: () => void;
}

/**
 * Calls renew when a person uses the page and the cookie is due, about once an hour, so that a copy
 * of it is noticed. A page nobody touches asks for nothing, so it keeps nobody signed in. A failure
 * is tried again after a minute of use, a 401 is the end. Outside a page it does nothing.
 */
export function createRenewal(renew: () => Promise<Settled<void>>): Renewal {
  let due = Number.POSITIVE_INFINITY;
  let listening: AbortController | undefined;
  let session = 0; // which start an answer belongs to: a late one says nothing about the next
  const stop = (): void => {
    listening?.abort();
    listening = undefined;
  };
  const used = (): void => {
    if (Date.now() < due) {
      return;
    }
    due = Date.now() + HOUR; // before the answer: one question at a time
    const asked = session;
    void renew()
      // The second one carries the new cookie, from whose first use on the old one ends.
      .then((res) => (res.ok ? renew() : res))
      .then((res) => {
        if (!res.ok && asked === session) {
          due = Date.now() + MINUTE;
          if (res.status === 401) {
            stop();
          }
        }
      });
  };
  return {
    start(renewAfter) {
      due = Date.parse(renewAfter);
      session++;
      const page = globalThis as { readonly document?: Document };
      if (listening !== undefined || page.document === undefined) {
        return;
      }
      listening = new AbortController();
      for (const event of USE) {
        page.document.addEventListener(event, used, {
          capture: true,
          passive: true,
          signal: listening.signal,
        });
      }
    },
    stop,
  };
}
