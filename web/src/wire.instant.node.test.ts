import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseInstant } from "@cplieger/httpwire";
import { describe, expect, it } from "vitest";
import { parseUserView } from "./wire.js";
import { fixture, isObject } from "./test-helpers/wire.js";

// RFC 3339 §5.6 instants as Go's time.Time JSON writes them. @cplieger/httpwire's parseInstant
// owns which text is an instant; this package reads every instant through it and declares none.
const SRC = fileURLToPath(new URL(".", import.meta.url));

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) {
      return e.name === "test-helpers" ? [] : sources(path);
    }
    return e.name.endsWith(".ts") && !e.name.endsWith(".test.ts") ? [path] : [];
  });
}

describe("instants (RFC 3339 §5.6) through httpwire's parseInstant", () => {
  it("reads every instant Go's time.Time JSON writes in instants.json to its milliseconds", () => {
    const user = fixture("UserView") as Record<string, unknown>;
    const rows = fixture("instants");
    if (!Array.isArray(rows) || rows.length === 0) {
      throw new Error("instants.json is not a list of rows");
    }
    for (const row of rows as readonly unknown[]) {
      if (!isObject(row) || typeof row["text"] !== "string") {
        throw new Error("an instants.json row is not {text, unix_ms}");
      }
      expect(parseInstant(row["text"]), row["text"]).toBe(row["unix_ms"]);
      expect(parseUserView({ ...user, created_at: row["text"] }), row["text"]).toBeDefined();
    }
  });

  it("declares no instant parser of its own and reads views' instants through httpwire's", () => {
    const IMPORT = /^import \{ parseInstant \} from "@cplieger\/httpwire";$/m;
    expect(readFileSync(join(SRC, "wire.ts"), "utf8")).toMatch(IMPORT);
    for (const path of sources(SRC)) {
      const text = readFileSync(path, "utf8");
      expect(text, path).not.toMatch(/function parseInstant\b|\\d\{4\}\)?-\(?\\d\{2\}/);
      if (/\bparseInstant\b/.test(text)) {
        expect(text, path).toMatch(IMPORT);
      }
    }
  });
});
