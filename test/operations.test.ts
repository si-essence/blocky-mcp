import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  EXCLUSIONS,
  OPERATIONS,
  SOURCE_COMMIT,
  SOURCE_VERSION,
  toolNames,
} from "../src/operations.js";

interface InventoryFile {
  path: string;
  sha256: string;
}

interface InventoryRoute {
  method: string;
  path: string;
  operationId: string;
  spec: boolean;
}

interface Inventory {
  project: string;
  version: string;
  license: string;
  commit: string;
  tag: string;
  sourceSha256: string;
  routeTreeSha256: string;
  files: InventoryFile[];
  routes: InventoryRoute[];
}

function loadInventory(): Inventory {
  return JSON.parse(
    readFileSync(new URL("../spec/api-inventory.json", import.meta.url), "utf8"),
  ) as Inventory;
}

function treeHash(files: InventoryFile[], routes: InventoryRoute[]): string {
  const lines = [
    ...files.map((file) => `${file.path} ${file.sha256}`),
    ...routes.map((route) => `${route.method} ${route.path} ${route.operationId}`),
  ];
  return createHash("sha256")
    .update(`${lines.join("\n")}\n`)
    .digest("hex");
}

describe("Blocky inventory", () => {
  const inventory = loadInventory();

  it("pins 0xERR0R/blocky 0.38.0 Apache-2.0 and a self-consistent route tree", () => {
    expect(inventory.project).toBe("0xERR0R/blocky");
    expect(inventory.version).toBe("0.38.0");
    expect(inventory.license).toBe("Apache-2.0");
    expect(inventory.commit).toBe("b8176d2cfef0a3b8db4404c1a98432c66c3b1ba1");
    expect(inventory.tag).toBe("v0.38.0");
    expect(SOURCE_VERSION).toBe("0.38.0");
    expect(SOURCE_COMMIT).toBe(inventory.commit);
    expect(inventory.routeTreeSha256).toBe(treeHash(inventory.files, inventory.routes));
    expect(inventory.files[0]?.sha256).toBe(inventory.sourceSha256);
    expect(inventory.routes).toHaveLength(33);
    expect(inventory.routes.filter((route) => route.spec)).toHaveLength(7);
    expect(OPERATIONS).toHaveLength(7);
    expect(EXCLUSIONS).toHaveLength(26);
  });

  it("maps every OpenAPI operation and excludes every code-only route once", () => {
    const mapped = new Set(OPERATIONS.map((row) => `${row.method} ${row.path}`));
    const excluded = new Set(EXCLUSIONS.map((row) => `${row.method} ${row.path}`));
    for (const route of inventory.routes) {
      const key = `${route.method} ${route.path}`;
      const inMap = mapped.has(key);
      const inEx = excluded.has(key);
      expect(inMap || inEx, key).toBe(true);
      expect(inMap && inEx, key).toBe(false);
      if (route.spec) expect(inMap, key).toBe(true);
      else expect(inEx, key).toBe(true);
    }
    expect(mapped.size + excluded.size).toBe(inventory.routes.length);
  });

  it("publishes five tools and gates every state change", () => {
    expect(toolNames()).toEqual([
      "blocky_blocking",
      "blocky_cache",
      "blocky_lists",
      "blocky_query",
      "blocky_stats",
    ]);
    const writes = OPERATIONS.filter((operation) => operation.write).map(
      (operation) => operation.action,
    );
    expect(writes.sort()).toEqual(["disable", "enable", "flush", "refresh"]);
    expect(OPERATIONS.find((operation) => operation.action === "query")?.write).toBe(false);
    expect(OPERATIONS.find((operation) => operation.action === "disable")?.destructive).toBe(true);
    const excludedPaths = EXCLUSIONS.map((row) => row.path);
    expect(excludedPaths).toContain("/dns-query");
    expect(excludedPaths).toContain("/metrics");
    expect(excludedPaths).toContain("/");
  });
});
