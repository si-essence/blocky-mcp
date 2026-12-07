import { describe, expect, it } from "vitest";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { fillPath } from "../src/json.js";
import { OPERATIONS, type Operation } from "../src/operations.js";
import { WRITES_DISABLED } from "../src/write-gate.js";
import {
  BASIC_PASSWORD,
  BASIC_USER,
  BEARER,
  basicEncoded,
  bearerHeader,
  jsonFetch,
  jsonResponse,
  runtimeFor,
} from "./harness.js";
import { connectServer } from "./mcp.js";
import { readToolText } from "./result.js";

const TOOL_NAMES = [
  "blocky_blocking",
  "blocky_cache",
  "blocky_lists",
  "blocky_query",
  "blocky_stats",
];
const WRITE_TOOLS = new Set(
  OPERATIONS.filter((operation) => operation.write).map((operation) => operation.tool),
);
const WRITES = OPERATIONS.filter((operation) => operation.write);

function requiredArgs(operation: Operation): Record<string, unknown> {
  const args: Record<string, unknown> = { action: operation.action };
  for (const field of [...operation.fields, ...operation.bodyFields]) {
    if (!field.required) continue;
    if (field.type === "dns_type") args[field.name] = "A";
    else if (field.type === "qname") args[field.name] = "blocked.example";
    else args[field.name] = "value";
  }
  return args;
}

async function withClient(
  fetchImpl: typeof fetch,
  extra: NodeJS.ProcessEnv,
  run: (client: Client) => Promise<void>,
): Promise<void> {
  const runtime = runtimeFor(fetchImpl, extra);
  const connected = await connectServer(runtime);
  try {
    await run(connected.client);
  } finally {
    await connected.close();
  }
}

async function call(
  client: Client,
  name: string,
  args: Record<string, unknown>,
): Promise<{ text: string; isError: boolean; json: Record<string, unknown> | null }> {
  const result = readToolText(await client.callTool({ name, arguments: args }));
  expect(result.text).not.toContain(BEARER);
  expect(result.text).not.toContain(encodeURIComponent(BEARER));
  expect(result.text).not.toContain(BASIC_PASSWORD);
  expect(result.text).not.toContain(basicEncoded());
  if (result.isError) return { ...result, json: null };
  return { ...result, json: JSON.parse(result.text) as Record<string, unknown> };
}

describe("blocky tools", () => {
  it("publishes every tool with confirm only on tools that write", async () => {
    const { fetchImpl } = jsonFetch(() => jsonResponse({ enabled: true }));
    await withClient(fetchImpl, {}, async (client) => {
      const listed = await client.listTools();
      const names = listed.tools.map((tool) => tool.name).sort();
      expect(names).toEqual(TOOL_NAMES);
      for (const tool of listed.tools) {
        expect((tool.description ?? "").trim().length).toBeGreaterThan(40);
        const schema = JSON.stringify(tool.inputSchema);
        expect(schema).toContain("action");
        if (WRITE_TOOLS.has(tool.name)) expect(schema).toContain("confirm");
        else expect(schema).not.toContain("confirm");
      }
    });
  });

  it("reads status and posts a DNS query without confirm", async () => {
    const { fetchImpl, calls } = jsonFetch((captured) => {
      expect(captured.authorization).toBe(bearerHeader());
      expect(captured.url).not.toContain(BEARER);
      expect(captured.redirect).toBe("manual");
      if (captured.url.includes("/api/query")) {
        expect(captured.method).toBe("POST");
        expect(captured.body).toEqual({ query: "allowed.example", type: "AAAA" });
        return jsonResponse({
          reason: "RESOLVED",
          response: "allowed.example. 30 IN AAAA 2001:db8::50",
          responseType: "RESOLVED",
          returnCode: "NOERROR",
        });
      }
      return jsonResponse({ enabled: true });
    });
    await withClient(fetchImpl, {}, async (client) => {
      const status = await call(client, "blocky_blocking", { action: "status" });
      expect(status.isError).toBe(false);
      expect(status.json).toMatchObject({ enabled: true });
      const query = await call(client, "blocky_query", {
        action: "query",
        query: "allowed.example",
        type: "AAAA",
      });
      expect(query.isError).toBe(false);
      expect(query.json).toMatchObject({ responseType: "RESOLVED" });
    });
    expect(calls).toHaveLength(2);
    expect(calls[0]?.method).toBe("GET");
    expect(calls[0]?.url).toContain("/api/blocking/status");
  });

  it("rejects unknown fields, a bad DNS type, a bad duration, and the string true", async () => {
    const { fetchImpl, calls } = jsonFetch(() => jsonResponse({ enabled: true }));
    await withClient(fetchImpl, {}, async (client) => {
      const unknown = await call(client, "blocky_stats", { action: "get", extra: 1 });
      expect(unknown.isError).toBe(true);
      expect(unknown.text.toLowerCase()).toMatch(/input|unrecognized key|invalid/);
      const foreign = await call(client, "blocky_blocking", {
        action: "status",
        duration: "5m",
      });
      expect(foreign.isError).toBe(true);
      expect(foreign.text).toContain("duration");
      const typed = await call(client, "blocky_query", {
        action: "query",
        query: "example.com",
        type: "not-a-type",
      });
      expect(typed.isError).toBe(true);
      expect(typed.text.toLowerCase()).toMatch(/type|invalid|input/);
      const duration = await call(client, "blocky_blocking", {
        action: "disable",
        duration: "forever",
        confirm: true,
      });
      expect(duration.isError).toBe(true);
      expect(duration.text.toLowerCase()).toMatch(/duration|invalid|input/);
      const confirm = await call(client, "blocky_cache", {
        action: "flush",
        confirm: "true",
      });
      expect(confirm.isError).toBe(true);
      expect(confirm.text.toLowerCase()).toMatch(/confirm|boolean|invalid/);
    });
    expect(calls).toHaveLength(0);
  });

  it("runs the full write gate matrix with zero HTTP on previews", async () => {
    for (const operation of WRITES) {
      const args = requiredArgs(operation);
      if (operation.action === "disable") {
        args["duration"] = "5m";
        args["groups"] = "ads";
      }
      const cases: { env: string | undefined; confirm: unknown; expectWrite: boolean }[] = [
        { env: undefined, confirm: undefined, expectWrite: false },
        { env: undefined, confirm: false, expectWrite: false },
        { env: undefined, confirm: true, expectWrite: false },
        { env: "true", confirm: undefined, expectWrite: false },
        { env: "true", confirm: false, expectWrite: false },
        { env: "true", confirm: true, expectWrite: true },
        { env: "TRUE", confirm: true, expectWrite: false },
        { env: "1", confirm: true, expectWrite: false },
      ];
      for (const item of cases) {
        const extra: NodeJS.ProcessEnv = {};
        if (item.env === undefined) extra["BLOCKY_ALLOW_WRITES"] = "";
        else extra["BLOCKY_ALLOW_WRITES"] = item.env;
        const { fetchImpl, calls } = jsonFetch(() => jsonResponse({ enabled: true }));
        await withClient(fetchImpl, extra, async (client) => {
          const payload = { ...args };
          if (item.confirm !== undefined) payload["confirm"] = item.confirm;
          const result = await call(client, operation.tool, payload);
          expect(result.isError, `${operation.routeId} ${item.env} ${String(item.confirm)}`).toBe(
            false,
          );
          if (item.expectWrite) {
            expect(result.json).toMatchObject({ executed: true, dry_run: false, blocked: false });
            expect(calls).toHaveLength(1);
            expect(calls[0]?.method).toBe(operation.method);
            const filled = fillPath(operation.path, {});
            expect(calls[0]?.url).toContain(`/${filled}`);
            expect(calls[0]?.authorization).toBe(bearerHeader());
            if (operation.action === "disable") {
              expect(calls[0]?.url).toContain("duration=5m");
              expect(calls[0]?.url).toContain("groups=ads");
            }
          } else {
            expect(result.json).toMatchObject({ executed: false, dry_run: true });
            expect(calls).toHaveLength(0);
            if (item.confirm === true && item.env !== "true") {
              expect(result.json).toMatchObject({ blocked: true, reason: WRITES_DISABLED });
            }
          }
        });
      }
    }
  });

  it("maps plain-text HTTP errors and does not retry", async () => {
    const cases: { status: number; body: string; snippet: string }[] = [
      { status: 400, body: "unknown group 'nope'", snippet: "[input]" },
      { status: 401, body: `SIMULATED unauthorized ${BEARER}`, snippet: "[unauthorized]" },
      { status: 403, body: `SIMULATED forbidden ${BEARER}`, snippet: "[forbidden]" },
      { status: 404, body: "SIMULATED missing", snippet: "[not-found]" },
      { status: 422, body: `SIMULATED ${BEARER}`, snippet: "[input]" },
      { status: 429, body: `SIMULATED slow ${BEARER}`, snippet: "[rate-limit]" },
      { status: 503, body: "statistics are disabled", snippet: "[upstream]" },
    ];
    for (const item of cases) {
      const counted = jsonFetch(() =>
        jsonResponse(
          item.body,
          item.status,
          item.status === 429 ? { "retry-after": "3" } : undefined,
        ),
      );
      await withClient(counted.fetchImpl, {}, async (client) => {
        const result = await call(client, "blocky_stats", { action: "get" });
        expect(result.isError).toBe(true);
        expect(result.text).toContain(item.snippet);
        expect(result.text).toContain(`HTTP ${item.status}`);
        if (item.status === 503) expect(result.text).toContain("statistics are disabled");
        if (item.status === 400) expect(result.text).toContain("unknown group");
      });
      expect(counted.calls).toHaveLength(1);
    }
  });

  it("does not echo bearer or basic credentials from an upstream body", async () => {
    const encoded = basicEncoded();
    const { fetchImpl } = jsonFetch(() =>
      jsonResponse(`denied ${encoded} ${BASIC_USER}:${BASIC_PASSWORD}`, 403),
    );
    await withClient(
      fetchImpl,
      {
        BLOCKY_BEARER_TOKEN: "",
        BLOCKY_BASIC_USER: BASIC_USER,
        BLOCKY_BASIC_PASSWORD: BASIC_PASSWORD,
      },
      async (client) => {
        const result = await call(client, "blocky_blocking", { action: "status" });
        expect(result.isError).toBe(true);
        expect(result.text).toContain("[forbidden]");
        expect(result.text).not.toContain(BEARER);
        expect(result.text).not.toContain(encoded);
        expect(result.text).not.toContain(BASIC_USER);
        expect(result.text).not.toContain(BASIC_PASSWORD);
        expect(result.text).not.toContain(encodeURIComponent(BASIC_PASSWORD));
      },
    );
  });
});
