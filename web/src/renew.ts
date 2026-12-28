import type { AuthClient } from "./client.js";
import type { MeResponse } from "./wire.js";

const HOUR = 3_600_000;
const MINUTE = 60_000;

/** What a person does on a page. Moving the mouse over it is not using it. */
const USE = ["pointerdown", "keydown"] as const;

/**
 * Changes the session's cookie about once an hour, while somebody uses the page, so that a copy of
 * it stops working. Call it with what me() answered, once per page, after the sign-in; the answer
 * ends it, for a sign-out. A page nobody touches asks for nothing, so it keeps nobody signed in.
 *
 * The person sees nothing of it. A failed change is tried again after a minute of use.
 */
export function renewOnUse(
  c: Pick<AuthClient, "renewSession">,
  session: Pick<MeResponse["session"], "renew_after">,
): () => void {
  let due = Date.parse(session.renew_after);
  const used = (): void => {
    if (Date.now() < due) {
      return;
    }
    due = Date.now() + HOUR; // before the answer: one question at a time
    void c.renewSession().then((res) => {
      if (!res.ok) {
        due = Date.now() + MINUTE;
      }
    });
  };
  const end = new AbortController();
  for (const event of USE) {
    globalThis.addEventListener(event, used, { capture: true, passive: true, signal: end.signal });
  }
  return () => {
    end.abort();
  };
}
