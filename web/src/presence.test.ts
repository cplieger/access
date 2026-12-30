import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Settled } from "./client.js";
import { createPresence } from "./presence.js";
import { fakeServer } from "./test-helpers/server.js";
import { fixture } from "./test-helpers/wire.js";

const BEAT = 20_000;
const PRESENT = "POST /api/auth/session/present";
type Answered = Settled<void>;
const heard = { ok: true, status: 204, data: undefined } as unknown as Answered;
const failed = (status: number): Answered =>
  ({ ok: false, status, code: "x" }) as unknown as Answered;

let seen: DocumentVisibilityState = "visible";
const show = (state: DocumentVisibilityState): void => {
  seen = state;
  document.dispatchEvent(new Event("visibilitychange"));
};
const pass = async (ms: number): Promise<void> => {
  await vi.advanceTimersByTimeAsync(ms);
};

beforeEach(() => {
  vi.useFakeTimers();
  seen = "visible";
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() => seen);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("createPresence", () => {
  const report = vi.fn<(signal: AbortSignal) => Promise<Answered>>();
  const presence = createPresence(report);
  beforeEach(() => {
    report.mockReset().mockResolvedValue(heard);
  });
  afterEach(() => {
    presence.stop();
  });

  it("reports a page that can be seen every 20 seconds, at once when it is shown again, and a hidden one never", async () => {
    presence.start();
    presence.start(); // a second me() begins nothing twice
    await pass(3 * BEAT);
    expect(report).toHaveBeenCalledTimes(3);
    show("hidden");
    await pass(10 * BEAT);
    expect(report).toHaveBeenCalledTimes(3);
    show("visible");
    show("visible");
    expect(report).toHaveBeenCalledTimes(4);
    await pass(BEAT);
    expect(report).toHaveBeenCalledTimes(5);
  });

  it("begins hidden without a word, and reports once it is seen", async () => {
    seen = "hidden";
    presence.start();
    await pass(5 * BEAT);
    expect(report).toHaveBeenCalledTimes(0);
    show("visible");
    expect(report).toHaveBeenCalledTimes(1);
  });

  it.each([401, 403, 404])(
    "ends after two refusals in a row with %d, until somebody signs in",
    async (status) => {
      report.mockResolvedValueOnce(failed(status)).mockResolvedValueOnce(heard);
      report.mockResolvedValue(failed(status));
      presence.start();
      await pass(10 * BEAT);
      expect(report).toHaveBeenCalledTimes(4);
      show("hidden");
      show("visible");
      await pass(BEAT);
      expect(report).toHaveBeenCalledTimes(4);
      presence.start();
      await pass(BEAT);
      expect(report).toHaveBeenCalledTimes(5);
    },
  );

  it.each([0, 429, 500, 503])("goes on after failures with %d", async (status) => {
    report.mockResolvedValue(failed(status));
    presence.start();
    await pass(10 * BEAT);
    expect(report).toHaveBeenCalledTimes(10);
  });

  it("does nothing after a stop", async () => {
    presence.start();
    presence.stop();
    show("hidden");
    show("visible");
    await pass(5 * BEAT);
    expect(report).toHaveBeenCalledTimes(0);
  });
});

describe("an AuthClient", () => {
  it("reports the page from a me() on, and no more after a logout()", async () => {
    const server = fakeServer({
      "GET /api/auth/me": { status: 200, body: fixture("MeResponse") },
      "POST /api/auth/logout": { status: 204 },
      [PRESENT]: { status: 204 },
    });
    const reports = (): number => server.sent.filter((r) => r.route === PRESENT).length;
    await pass(BEAT);
    expect(reports()).toBe(0);
    await server.client.me();
    await pass(BEAT);
    expect(reports()).toBe(1);
    await server.client.logout();
    await pass(5 * BEAT);
    expect(reports()).toBe(1);
  });
});
