import { existsSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { playwright } from "@vitest/browser-playwright";
import { chromium } from "playwright";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

// vitest exits 0 with a project left out, so a missing browser must fail the run rather
// than drop the browser project and pass every gate on the node tests alone.
const browserBinary = chromium.executablePath();
if (!existsSync(browserBinary)) {
  throw new Error(
    `no Playwright Chromium at ${browserBinary}: run npx --no-install playwright install chromium`,
  );
}

// Only a browser's network stack applies fetch's redirect mode, so the redirect test needs a real
// server: /__redirect/from/<id>/... answers 307 to /__redirect/to/<id>, and /__redirect/hits/<id>
// answers how often each was reached, then forgets the id. <id> is a UUID; anything else is 404.
const REDIRECT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_REDIRECT_IDS = 256;

function redirectFixture(): Plugin {
  const hits = new Map<string, { from: number; to: number; body?: string }>();
  const countOf = (id: string) => {
    let c = hits.get(id);
    if (c === undefined) {
      const oldest = hits.keys().next();
      if (hits.size >= MAX_REDIRECT_IDS && oldest.done !== true) {
        hits.delete(oldest.value);
      }
      c = { from: 0, to: 0 };
      hits.set(id, c);
    }
    return c;
  };
  const answer = (req: IncomingMessage, res: ServerResponse): void => {
    const [, kind = "", id = ""] = (req.url ?? "").split("?")[0]?.split("/") ?? [];
    res.setHeader("Cache-Control", "no-store");
    if (!REDIRECT_ID.test(id) || !["from", "to", "hits"].includes(kind)) {
      res.statusCode = 404;
      res.end();
      return;
    }
    if (kind === "hits") {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(hits.get(id) ?? { from: 0, to: 0 }));
      hits.delete(id);
      return;
    }
    const count = countOf(id);
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => {
      body = (body + chunk).slice(0, 4096);
    });
    req.on("end", () => {
      if (kind === "to") {
        count.to++;
        count.body = body;
        res.setHeader("Content-Type", "application/json");
        res.end("{}");
        return;
      }
      count.from++;
      res.statusCode = 307;
      res.setHeader("Location", `/__redirect/to/${id}`);
      res.end();
    });
  };
  return {
    name: "access-redirect-fixture",
    configureServer(server) {
      server.middlewares.use("/__redirect", answer);
    },
  };
}

// The conformance project runs the client against the Go fixture CI builds from package.json's
// sseFixture and names in SSE_FIXTURE. Unset outside CI it is left out with a warning; in CI a
// missing fixture fails the run, since vitest exits 0 with a project left out.
const conformanceFixture = process.env["SSE_FIXTURE"] ?? "";
if (conformanceFixture === "") {
  if (process.env["CI"]) {
    throw new Error("SSE_FIXTURE is unset: CI builds the conformance fixture from sseFixture");
  }
  console.warn(
    "[vitest] conformance project skipped: build ../internal/conformance and set SSE_FIXTURE to it",
  );
}

// `extends: true` is what makes a project inherit the root `test` block; without it
// every strictness option below is silently dropped for that project.
const projects = [
  {
    extends: true,
    test: {
      name: "node",
      environment: "node",
      include: ["src/**/*.node.test.ts"],
      exclude: ["src/**/*.conformance.node.test.ts", "node_modules/**"],
    },
  },
  ...(conformanceFixture === ""
    ? []
    : [
        {
          extends: true,
          test: {
            name: "conformance",
            environment: "node",
            include: ["src/**/*.conformance.node.test.ts"],
            // The fixture's worlds are shared state each file resets, so files run one at a time.
            fileParallelism: false,
            testTimeout: 120_000,
            // The packed client is TypeScript under a node_modules folder, which Node will not
            // strip types from, so vitest transforms it.
            server: { deps: { inline: [/node_modules\/@cplieger\//] } },
          },
        },
      ]),
  {
    extends: true,
    plugins: [redirectFixture()],
    // Vite finds a dependency that only production modules import after the run starts and
    // reloads the page, failing a file on a cold cache; listing it optimizes it up front.
    optimizeDeps: { include: ["@cplieger/httpwire"] },
    test: {
      name: "browser",
      include: ["src/**/*.test.ts"],
      exclude: ["src/**/*.node.test.ts", "node_modules/**"],
      browser: {
        enabled: true,
        headless: true,
        // Chromium caps animation frames at ~60Hz, and throttles them further after
        // about 49 test files in one session; this removes the cap.
        provider: playwright({
          launchOptions: { channel: "chromium", args: ["--disable-frame-rate-limit"] },
        }),
        instances: [{ browser: "chromium" }],
        viewport: { width: 1280, height: 720 },
        screenshotFailures: false,
      },
    },
  },
];

export default defineConfig({
  test: {
    projects,
    // A no-op with SSE_FIXTURE unset; it lives here, not on the conformance project, so the
    // config names it whether or not that project runs.
    globalSetup: ["./src/test-helpers/conformance-setup.ts"],
    setupFiles: ["./src/fc-strict-setup.ts"],
    exclude: ["node_modules/**"],
    isolate: true,
    passWithNoTests: false,
    allowOnly: false,
    globals: false,
    expect: {
      requireAssertions: true,
    },
    clearMocks: true,
    mockReset: true,
    restoreMocks: true,
    unstubEnvs: true,
    unstubGlobals: true,
    bail: process.env["CI"] ? 1 : 0,
    testTimeout: 5000,
    hookTimeout: 10000,
    slowTestThreshold: 300,
    sequence: {
      shuffle: { files: false, tests: false },
      concurrent: false,
      hooks: "stack",
    },
    printConsoleTrace: true,
  },
});
