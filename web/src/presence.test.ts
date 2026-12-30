import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Settled } from "./client.js";
import { createPresence } from "./presence.js";
import { fakeServer } from "./test-helpers/server.js";
import { fixture } from "./test-helpers/wire.js";

const HALF_A_MINUTE = 30_000;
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

  it("reports a page that can be seen every half minute, and a hidden one never", async () => {
    presence.start();
    presence.start(); // a second me() begins nothing twice
    await pass(3 * HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(3);
    show("hidden");
    await pass(10 * HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(3);
    show("visible");
    await pass(HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(4);
  });

  it("begins hidden without a word, and reports once it is seen", async () => {
    seen = "hidden";
    presence.start();
    await pass(5 * HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(0);
    show("visible");
    await pass(HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(1);
  });

  it("goes on after a failure, and ends with the session until somebody signs in", async () => {
    report.mockResolvedValueOnce(failed(0)).mockResolvedValueOnce(failed(503));
    report.mockResolvedValueOnce(failed(401));
    presence.start();
    await pass(10 * HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(3);
    show("hidden");
    show("visible");
    await pass(HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(3);
    presence.start();
    await pass(HALF_A_MINUTE);
    expect(report).toHaveBeenCalledTimes(4);
  });

  it("does nothing after a stop", async () => {
    presence.start();
    presence.stop();
    show("hidden");
    show("visible");
    await pass(5 * HALF_A_MINUTE);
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
    await pass(HALF_A_MINUTE);
    expect(reports()).toBe(0);
    await server.client.me();
    await pass(HALF_A_MINUTE);
    expect(reports()).toBe(1);
    await server.client.logout();
    await pass(5 * HALF_A_MINUTE);
    expect(reports()).toBe(1);
  });
});
