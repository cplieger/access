import { createFetch } from "@cplieger/reactive/fetch";
import { describe, expect, it } from "vitest";
import { createAuthClient } from "./client.js";

interface Hits {
  readonly from: number;
  readonly to: number;
  readonly body?: string;
}

async function hits(id: string): Promise<Hits> {
  const res = await fetch(`/__redirect/hits/${id}`);
  return (await res.json()) as Hits;
}

const LOGIN = { username: "alice", password: "correct horse" };

// WHATWG Fetch §4.4, HTTP-redirect fetch: a 307 keeps the method and the body, so a followed
// redirect sends the password to its target. The client on reactive's fetch over the browser's
// own fetch reaches the origin once and the target never.
describe("a 307 answer to a credential write", () => {
  it("is followed by a plain fetch, which resends the body", async () => {
    const id = crypto.randomUUID();
    const res = await fetch(`/__redirect/from/${id}/login/password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(LOGIN),
    });
    expect(res.status).toBe(200);
    expect(await hits(id)).toEqual({ from: 1, to: 1, body: JSON.stringify(LOGIN) });
  });

  it("is refused by the client as code redirect, its target never reached", async () => {
    const id = crypto.randomUUID();
    const client = createAuthClient({
      fetch: createFetch({}),
      prefix: `/__redirect/from/${id}`,
      oidcPrefix: `/__redirect/from/${id}/oidc`,
    });
    expect(await client.loginPassword(LOGIN)).toMatchObject({
      ok: false,
      status: 0,
      code: "redirect",
    });
    expect(await hits(id)).toEqual({ from: 1, to: 0 });
  });
});
