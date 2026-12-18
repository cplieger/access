import { type ChildProcess, spawn } from "node:child_process";
import type { TestProject } from "vitest/node";

declare module "vitest" {
  export interface ProvidedContext {
    /** Each world the fixture serves, by name, to its origin. */
    conformance: Record<string, string>;
  }
}

const LISTEN_TIMEOUT_MS = 30_000;
const WORLDS = ["single_owner", "multi_user", "plain", "loopback"];

interface Listening {
  readonly ca: string;
  readonly worlds: Record<string, string>;
}

function waitForListen(child: ChildProcess): Promise<Listening> {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      reject(
        new Error(
          `the conformance fixture listened on no world within ${String(LISTEN_TIMEOUT_MS)} ms`,
        ),
      );
    }, LISTEN_TIMEOUT_MS);
    child.stdout?.on("data", (chunk: Buffer) => {
      buffer += chunk.toString();
      const ca = /^CA (\S+)$/m.exec(buffer)?.[1];
      const worlds = Object.fromEntries(
        [...buffer.matchAll(/^LISTEN (\S+) (\S+)$/gm)].map((m) => [m[1], m[2]]),
      ) as Record<string, string>;
      if (ca !== undefined && WORLDS.every((w) => worlds[w] !== undefined)) {
        clearTimeout(timer);
        resolve({ ca, worlds });
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`the conformance fixture exited with ${String(code)} before listening`));
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

/**
 * Starts the Go fixture SSE_FIXTURE names and hands its worlds to the conformance project. Its
 * certificate reaches the test forks through NODE_EXTRA_CA_CERTS, which Node reads at start, so
 * it is set here, before the pool spawns them.
 */
export default async function setup(project: TestProject): Promise<(() => void) | undefined> {
  const binary = process.env["SSE_FIXTURE"];
  if (binary === undefined || binary === "") {
    return undefined;
  }
  const child = spawn(binary, [], { stdio: ["ignore", "pipe", "inherit"] });
  const { ca, worlds } = await waitForListen(child);
  process.env["NODE_EXTRA_CA_CERTS"] = ca;
  project.provide("conformance", worlds);
  return () => {
    child.kill("SIGTERM");
  };
}
