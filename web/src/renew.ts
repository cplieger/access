import type { Settled } from "./client.js";
import type { SessionRenewedResponse } from "./wire.js";

const HOUR = 3_600_000;
const MINUTE = 60_000;
/** Well below the minute in which the server gives no second cookie: a late one is never kept. */
const GIVE_UP = 30_000;

/** What a person does on a page. Moving the mouse over it is not using it. */
const USE = ["pointerdown", "keydown"] as const;

/** Never set back, unlike the clock of the computer. */
const now = (): number => performance.now();

type Renew = (signal: AbortSignal) => Promise<Settled<SessionRenewedResponse>>;

/** Asks for another session cookie while somebody uses the page. */
export interface Renewal {
  /** Somebody is signed in. */
  readonly start: () => void;
  /** Nobody is any more. */
  readonly stop: () => void;
}

/**
 * Asks once, and once more with the cookie that came: from its first use on the old one ends. After
 * a failure the question may still be on its way, so no tab asks until it can do no harm.
 */
async function ask(renew: Renew): Promise<Settled<SessionRenewedResponse>> {
  const res = await renew(AbortSignal.timeout(GIVE_UP));
  if (!res.ok && res.status === 0) {
    await new Promise((resolve) => setTimeout(resolve, MINUTE));
  }
  return res.ok && res.data.renewed ? renew(AbortSignal.timeout(GIVE_UP)) : res;
}

/** ask, in one tab at a time: a browser has one cookie for all. undefined while another asks. */
function askAlone(renew: Renew): Promise<Settled<SessionRenewedResponse> | undefined> {
  const { locks } = globalThis.navigator as { readonly locks?: LockManager };
  return locks === undefined
    ? ask(renew)
    : locks.request("access session cookie", { ifAvailable: true }, (lock) =>
        lock === null ? undefined : ask(renew),
      );
}

/**
 * Calls renew when a person uses the page and the cookie may be due, about once an hour, so that a
 * copy of it is noticed. A page nobody touches asks for nothing, so it keeps nobody signed in.
 * Outside a page it does nothing.
 */
export function createRenewal(renew: Renew): Renewal {
  let due = 0;
  let listening: AbortController | undefined;
  const used = (): void => {
    if (now() < due) {
      return;
    }
    due = now() + MINUTE; // before the answer: one question at a time
    void askAlone(renew).then((res) => {
      if (res?.ok === true) {
        due = now() + res.data.next_ms;
      } else if (res?.status === 401) {
        due = now() + HOUR; // signed out, and the app hears it from its own calls
      }
    });
  };
  return {
    start() {
      const page = globalThis as { readonly document?: Document };
      if (listening !== undefined || page.document === undefined) {
        return;
      }
      due = 0; // the server knows how old the cookie is
      listening = new AbortController();
      for (const event of USE) {
        page.document.addEventListener(event, used, {
          capture: true,
          passive: true,
          signal: listening.signal,
        });
      }
    },
    stop() {
      listening?.abort();
      listening = undefined;
    },
  };
}
