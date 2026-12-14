import { describe, expect, it } from "vitest";
import { PLAIN_HTTP } from "./routes.js";
import { routes } from "./test-helpers/wire.js";

// The standard's rule 5.1: a route refuses a plain request before it reads a credential unless
// it is served over plain HTTP, and the client's table says which, route for route.
describe("PLAIN_HTTP", () => {
  it("names every route of routes.json with its plain_http", () => {
    expect(PLAIN_HTTP).toEqual(Object.fromEntries(routes.map((r) => [r.name, r.plain_http])));
  });

  it("marks plain exactly the routes that never answer auth_https_required", () => {
    for (const r of routes) {
      const refusesPlain = r.codes.some((c) => c.code === "auth_https_required");
      expect([r.name, refusesPlain]).toEqual([r.name, !r.plain_http]);
    }
  });
});
