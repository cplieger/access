import type { Settled } from "./client.js";

/**
 * The shortest time without use that an app can set is a minute, and the server writes a use once
 * half of it has gone since the last one: so the second report after a use is always in time.
 */
const BEAT = 20_000;

type Report = (signal: AbortSignal) => Promise<Settled<void>>;

/** Tells the server that a page is open in front of somebody. */
interface Presence {
  /** Somebody is signed in. */
  readonly start: () => void;
  /** Nobody is any more. */
  readonly stop: () => void;
}

/** An answer of the server that says no, and not that it is busy or away. */
const isRefusal = (res: Settled<void>): boolean =>
  !res.ok && res.status >= 400 && res.status < 500 && res.status !== 429;

/**
 * Calls report every 20 seconds while the page can be seen, and at once when it is shown again, so
 * that nobody who reads it is signed out. A hidden page reports nothing and may run out. Outside a
 * page it does nothing.
 */
export function createPresence(report: Report): Presence {
  let watching: AbortController | undefined;
  let timer: ReturnType<typeof setInterval> | undefined;
  const pause = (): void => {
    clearInterval(timer);
    timer = undefined;
  };
  const stop = (): void => {
    watching?.abort();
    watching = undefined;
    pause();
  };
  let refused = 0; // in a row
  const beat = (): void => {
    const mine = watching;
    void report(AbortSignal.timeout(BEAT)).then((res) => {
      if (watching !== mine) {
        return;
      }
      refused = isRefusal(res) ? refused + 1 : 0;
      // A single one can be a cookie that changed under way. After two the person is signed out, which
      // the app hears from its own calls, or the app does not serve this route.
      if (refused > 1) {
        stop();
      }
    });
  };
  return {
    start() {
      const { document } = globalThis as { readonly document?: Document };
      if (watching !== undefined || document === undefined) {
        return;
      }
      watching = new AbortController();
      refused = 0;
      const run = (): void => {
        timer ??= setInterval(beat, BEAT);
      };
      const look = (): void => {
        if (document.visibilityState !== "visible") {
          pause();
        } else if (timer === undefined) {
          run();
          beat();
        }
      };
      document.addEventListener("visibilitychange", look, { signal: watching.signal });
      if (document.visibilityState === "visible") {
        run(); // the me() before it was a use already
      }
    },
    stop,
  };
}
