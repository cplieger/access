import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Settled } from "./client.js";
import { createRenewal } from "./renew.js";
import { fakeServer } from "./test-helpers/server.js";
import { fixture } from "./test-helpers/wire.js";
import type { SessionRenewedResponse } from "./wire.js";

const NOW = Date.parse("2026-12-28T12:00:00Z");
const MINUTE = 60_000;
const press = (): void => {
  document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
};
const settle = async (): Promise<void> => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
  }
};

beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
});
afterEach(() => {
  vi.useRealTimers();
});

type Answered = Settled<SessionRenewedResponse>;
const came = (renewed: boolean, next_ms: number): Answered =>
  ({ ok: true, status: 200, data: { renewed, next_ms } }) as unknown as Answered;
const failed = (status: number): Answered =>
  ({ ok: false, status, code: "x" }) as unknown as Answered;

describe("createRenewal", () => {
  const renew = vi.fn<(signal: AbortSignal) => Promise<Answered>>();
  const renewal = createRenewal(renew);
  let then = NOW;
  const asked = async (times: number): Promise<void> => {
    await vi.waitFor(() => {
      expect(renew).toHaveBeenCalledTimes(times);
    });
    await settle();
    then = Date.now(); // waitFor moves the clock on
  };

  beforeEach(() => {
    renew.mockReset().mockResolvedValue(came(false, 60 * MINUTE));
  });
  afterEach(() => {
    renewal.stop();
  });

  it("asks at the first use, and then when the server says, once at a time", async () => {
    renew.mockResolvedValueOnce(came(false, 10 * MINUTE));
    renewal.start();
    await settle();
    expect(renew).toHaveBeenCalledTimes(0); // nobody touched it yet
    press();
    press();
    document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
    await asked(1);
    vi.setSystemTime(then + 9 * MINUTE);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(1);
    vi.setSystemTime(then + 10 * MINUTE);
    press();
    await asked(2);
  });

  it("uses a cookie that came at once", async () => {
    renew.mockResolvedValueOnce(came(true, 60 * MINUTE));
    renewal.start();
    press();
    await asked(2);
    vi.setSystemTime(then + 59 * MINUTE);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(2);
  });

  it("asks again a minute after a failure, and an hour after a 401", async () => {
    renew.mockResolvedValueOnce(failed(503)).mockResolvedValueOnce(failed(401));
    renewal.start();
    press();
    await asked(1);
    vi.setSystemTime(then + MINUTE / 2);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(1);
    vi.setSystemTime(then + MINUTE);
    press();
    await asked(2);
    vi.setSystemTime(then + 59 * MINUTE);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(2);
    vi.setSystemTime(then + 60 * MINUTE);
    press();
    await asked(3);
  });

  it("asks nothing while another tab does, for a moving mouse, or after a stop", async () => {
    renewal.start();
    document.body.dispatchEvent(new PointerEvent("pointermove", { bubbles: true }));
    let done = (): void => undefined;
    const other = navigator.locks.request(
      "access session cookie",
      () =>
        new Promise<void>((resolve) => {
          done = resolve;
        }),
    );
    await vi.waitFor(async () => {
      expect((await navigator.locks.query()).held).toHaveLength(1);
    });
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(0);
    done();
    await other;
    vi.setSystemTime(NOW + MINUTE);
    renewal.stop();
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(0);
    renewal.start();
    press();
    await asked(1);
  });

  it("gives a question up in half a minute, before the server gives another cookie", async () => {
    const given = vi.spyOn(AbortSignal, "timeout");
    renewal.start();
    press();
    await asked(1);
    expect(given).toHaveBeenCalledWith(30_000);
    expect(renew.mock.calls[0]?.[0]).toBe(given.mock.results[0]?.value);
    given.mockRestore();
  });
});

describe("the client", () => {
  const RENEW = "POST /api/auth/session/renew";

  it("changes the cookie by itself after me, and no more after a sign-out", async () => {
    const s = fakeServer({
      "GET /api/auth/me": { status: 200, body: fixture("MeResponse") },
      "POST /api/auth/logout": { status: 204 },
      [RENEW]: { status: 200, body: { renewed: false, next_ms: 60_000 } },
    });
    const asked = (): number => s.sent.filter((r) => r.route === RENEW).length;
    press();
    await settle();
    expect(asked()).toBe(0); // nobody is signed in yet
    await s.client.me();
    press();
    await vi.waitFor(() => {
      expect(asked()).toBe(1);
    });
    await s.client.logout();
    vi.setSystemTime(NOW + 120 * MINUTE);
    press();
    await settle();
    expect(asked()).toBe(1);
  });
});
