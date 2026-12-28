import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Settled } from "./client.js";
import { createRenewal } from "./renew.js";
import { fakeServer } from "./test-helpers/server.js";
import { fixture } from "./test-helpers/wire.js";

const NOW = Date.parse("2026-12-28T12:00:00Z");
const MINUTE = 60_000;
const after = (minutes: number): string => new Date(NOW + minutes * MINUTE).toISOString();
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

describe("createRenewal", () => {
  const answer = (status: number): Settled<void> =>
    (status === 204
      ? { ok: true, status, data: undefined }
      : { ok: false, status, code: "x" }) as unknown as Settled<void>;
  const renew = vi.fn<() => Promise<Settled<void>>>();
  const renewal = createRenewal(renew);

  beforeEach(() => {
    renew.mockReset().mockResolvedValue(answer(204));
  });
  afterEach(() => {
    renewal.stop();
  });

  it("asks once the cookie is due and somebody uses the page, uses the new one, and again an hour later", async () => {
    renewal.start(after(10));
    press();
    vi.setSystemTime(NOW + 11 * MINUTE);
    await settle();
    expect(renew).toHaveBeenCalledTimes(0); // nobody touched it since
    press();
    press();
    document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
    expect(renew).toHaveBeenCalledTimes(1);
    await settle();
    expect(renew).toHaveBeenCalledTimes(2);
    vi.setSystemTime(NOW + 70 * MINUTE);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(2);
    vi.setSystemTime(NOW + 71 * MINUTE);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(4);
  });

  it("asks again a minute after a failure", async () => {
    renew.mockResolvedValueOnce(answer(503));
    renewal.start(after(0));
    press();
    await settle();
    vi.setSystemTime(NOW + MINUTE - 1);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(1);
    vi.setSystemTime(NOW + MINUTE);
    press();
    expect(renew).toHaveBeenCalledTimes(2);
  });

  it("asks nothing after a 401 or a stop, nor for a moving mouse", async () => {
    renewal.start(after(0));
    document.body.dispatchEvent(new PointerEvent("pointermove", { bubbles: true }));
    expect(renew).toHaveBeenCalledTimes(0);
    renew.mockResolvedValueOnce(answer(401));
    press();
    await settle();
    vi.setSystemTime(NOW + 5 * MINUTE);
    press();
    await settle();
    expect(renew).toHaveBeenCalledTimes(1);
    renewal.start(after(0));
    renewal.stop();
    press();
    expect(renew).toHaveBeenCalledTimes(1);
  });
});

describe("an answer that comes late", () => {
  it("does not end the renewal of the next sign-in", async () => {
    let refuse = (): void => undefined;
    const late = new Promise<Settled<void>>((resolve) => {
      refuse = () => {
        resolve({ ok: false, status: 401, code: "x" } as unknown as Settled<void>);
      };
    });
    const renew = vi.fn<() => Promise<Settled<void>>>().mockReturnValueOnce(late);
    renew.mockResolvedValue({ ok: true, status: 204, data: undefined } as unknown as Settled<void>);
    const renewal = createRenewal(renew);
    renewal.start(after(0));
    press();
    renewal.start(after(1)); // signed in again
    refuse();
    await settle();
    vi.setSystemTime(NOW + MINUTE);
    press();
    expect(renew).toHaveBeenCalledTimes(2);
    renewal.stop();
  });
});

describe("the client", () => {
  const RENEW = "POST /api/auth/session/renew";

  it("changes the cookie by itself after me, and no more after a sign-out", async () => {
    const view = fixture("MeResponse") as { session: object };
    const me = { ...view, session: { ...view.session, renew_after: after(-1) } };
    const s = fakeServer({
      "GET /api/auth/me": { status: 200, body: me },
      "POST /api/auth/logout": { status: 204 },
      [RENEW]: { status: 204 },
    });
    const asked = (): number => s.sent.filter((r) => r.route === RENEW).length;
    press();
    expect(asked()).toBe(0); // nobody is signed in yet
    await s.client.me();
    press();
    await vi.waitFor(() => {
      expect(asked()).toBe(2);
    });
    await s.client.logout();
    vi.setSystemTime(NOW + 120 * MINUTE);
    press();
    await settle();
    expect(asked()).toBe(2);
  });
});
