import type { Settled } from "./client.js";

/** Half of the shortest time without use that an app can set. */
const BEAT = 30_000;

type Report = (signal: AbortSignal) => Promise<Settled<void>>;

/** Tells the server that a page is open in front of somebody. */
interface Presence {
  /** Somebody is signed in. */
  readonly start: () => void;
  /** Nobody is any more. */
  readonly stop: () => void;
}

/**
 * Calls report every half minute while the page can be seen, so that nobody who reads it is signed
 * out. A hidden page reports nothing and may run out. Outside a page it does nothing.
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
  const beat = (): void => {
    const mine = watching;
    void report(AbortSignal.timeout(BEAT)).then((res) => {
      if (!res.ok && res.status === 401 && watching === mine) {
        stop(); // signed out, and the app hears it from its own calls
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
      const look = (): void => {
        if (document.visibilityState !== "visible") {
          pause();
        } else {
          timer ??= setInterval(beat, BEAT);
        }
      };
      document.addEventListener("visibilitychange", look, { signal: watching.signal });
      look();
    },
    stop,
  };
}
