import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { TestProject } from "vitest/node";

declare module "vitest" {
  export interface ProvidedContext {
    drillServer: string;
  }
}

/**
 * The node project's global setup: provides the drill server's binary as "drillServer". CI builds
 * it from package.json's sseFixture into SSE_FIXTURE; a local run without it builds it here, and
 * a CI run without it fails rather than skipping the drill.
 */
export default function setup(project: TestProject): (() => void) | undefined {
  const given = process.env["SSE_FIXTURE"];
  if (given !== undefined && given !== "") {
    project.provide("drillServer", given);
    return undefined;
  }
  if (process.env["CI"] !== undefined) {
    throw new Error("SSE_FIXTURE is unset in CI: the drill server was not built");
  }
  const dir = mkdtempSync(join(tmpdir(), "drillserver-"));
  const bin = join(dir, "drillserver");
  execFileSync("go", ["build", "-o", bin, "."], {
    cwd: fileURLToPath(new URL("../../testdata/drillserver", import.meta.url)),
    stdio: "inherit",
  });
  project.provide("drillServer", bin);
  return () => {
    rmSync(dir, { recursive: true, force: true });
  };
}
