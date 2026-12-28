import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { renewOnUse } from "./renew.js";
import type { Settled } from "./client.js";

const NOW = Date.parse("2026-12-28T12:00:00Z");
const at = (minutes: number): { renew_after: string } => ({
  renew_after: new Date(NOW + minutes * 60_000).toISOString(),
});
const press = (): void => {
  document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
};

describe("renewOnUse", () => {
  const done = { ok: true, data: undefined } as Settled<void>;
  const failed = { ok: false, status: 0, code: "network" } as Settled<void>;
  const renewSession = vi.fn<() => Promise<Settled<void>>>();
  let stop = (): void => undefined;

  beforeEach(() => {
    vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
    renewSession.mockReset().mockResolvedValue(done);
  });
  afterEach(() => {
    stop();
    vi.useRealTimers();
  });

  it("asks once the cookie is old enough and somebody uses the page, then an hour later", async () => {
    stop = renewOnUse({ renewSession }, at(10));
    press();
    expect(renewSession).toHaveBeenCalledTimes(0);
    vi.setSystemTime(NOW + 11 * 60_000);
    await Promise.resolve();
    expect(renewSession).toHaveBeenCalledTimes(0); // nobody touched it
    press();
    press();
    document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
    expect(renewSession).toHaveBeenCalledTimes(1);
    vi.setSystemTime(NOW + 70 * 60_000);
    press();
    expect(renewSession).toHaveBeenCalledTimes(1);
    vi.setSystemTime(NOW + 71 * 60_000);
    press();
    expect(renewSession).toHaveBeenCalledTimes(2);
  });

  it("asks again a minute after a failure", async () => {
    renewSession.mockResolvedValueOnce(failed);
    stop = renewOnUse({ renewSession }, at(0));
    press();
    expect(renewSession).toHaveBeenCalledTimes(1);
    await renewSession.mock.results[0]?.value;
    await Promise.resolve();
    vi.setSystemTime(NOW + 59_000);
    press();
    expect(renewSession).toHaveBeenCalledTimes(1);
    vi.setSystemTime(NOW + 60_000);
    press();
    expect(renewSession).toHaveBeenCalledTimes(2);
  });

  it("does not take a moving mouse for use, and asks nothing once it ended", () => {
    stop = renewOnUse({ renewSession }, at(0));
    document.body.dispatchEvent(new PointerEvent("pointermove", { bubbles: true }));
    expect(renewSession).toHaveBeenCalledTimes(0);
    stop();
    press();
    expect(renewSession).toHaveBeenCalledTimes(0);
  });
});
