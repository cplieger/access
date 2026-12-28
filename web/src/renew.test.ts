import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Settled } from "./client.js";
import { createRenewal } from "./renew.js";
import { fakeServer } from "./test-helpers/server.js";
import { fixture } from "./test-helpers/wire.js";
import type { SessionRenewedResponse } from "./wire.js";

const MINUTE = 60_000;
const press = (): void => {
  document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
};
const settle = async (): Promise<void> => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
  }
};

let clock = 0;
const pass = (ms: number): void => {
  clock += ms;
};
beforeEach(() => {
  clock = 1000;
  vi.spyOn(performance, "now").mockImplementation(() => clock);
});
afterEach(() => {
  vi.restoreAllMocks();
});

type Answered = Settled<SessionRenewedResponse>;
const came = (renewed: boolean, next_ms: number): Answered =>
  ({ ok: true, status: 200, data: { renewed, next_ms } }) as unknown as Answered;
const failed = (status: number): Answered =>
  ({ ok: false, status, code: "x" }) as unknown as Answered;

describe("createRenewal", () => {
  const renew = vi.fn<(signal: AbortSignal) => Promise<Answered>>();
  const renewal = createRenewal(renew);
  const asked = async (times: number): Promise<void> => {
    await vi.waitFor(() => {
      expect(renew).toHaveBeenCalledTimes(times);
    });
    await settle();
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
    pass(10 * MINUTE - 1);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(1);
    pass(1);
    press();
    await asked(2);
  });

  it("uses a cookie that came at once", async () => {
    renew.mockResolvedValueOnce(came(true, 60 * MINUTE));
    renewal.start();
    press();
    await asked(2);
    pass(60 * MINUTE - 1);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(2);
  });

  it("asks again a minute after a failure, and an hour after a 401", async () => {
    renew.mockResolvedValueOnce(failed(503)).mockResolvedValueOnce(failed(401));
    renewal.start();
    press();
    await asked(1);
    pass(MINUTE - 1);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(1);
    pass(1);
    press();
    await asked(2);
    pass(60 * MINUTE - 1);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(2);
    pass(1);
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
    pass(MINUTE);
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
  });

  it("lets no tab ask for a minute after a question that may still be on its way", async () => {
    const waits = new Map<number | undefined, () => void>();
    vi.spyOn(globalThis, "setTimeout").mockImplementation(
      ((done: () => void, ms?: number) => waits.set(ms, done).size) as typeof setTimeout,
    );
    renew.mockResolvedValueOnce(failed(0));
    renewal.start();
    press();
    const held = async (): Promise<boolean> =>
      (await navigator.locks.query()).held?.some((l) => l.name === "access session cookie") ??
      false;
    while (!waits.has(MINUTE)) {
      await held();
    }
    expect(await held()).toBe(true);
    waits.get(MINUTE)?.();
    while (await held()) {
      await settle();
    }
    expect(renew).toHaveBeenCalledTimes(1);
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
    pass(120 * MINUTE);
    press();
    await settle();
    expect(asked()).toBe(1);
  });
});
