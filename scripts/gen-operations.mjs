#!/usr/bin/env node
/**
 * Generate blocky.routes.json and src/operations.ts from spec/api-inventory.json.
 * Facts are method and path from 0xERR0R/blocky v0.38.0 OpenAPI plus routes
 * registered in Go and absent from that spec. Upstream files are not copied.
 *
 *   node scripts/gen-operations.mjs
 *   node scripts/gen-operations.mjs --check
 *   node scripts/gen-operations.mjs --source-root /path/to/blocky --check
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const specPath = join(root, "spec", "api-inventory.json");
const routesPath = join(root, "blocky.routes.json");
const outPath = join(root, "src", "operations.ts");
const PINNED_VERSION = "0.38.0";
const PINNED_LICENSE = "Apache-2.0";
const PINNED_COMMIT = "b8176d2cfef0a3b8db4404c1a98432c66c3b1ba1";

const WRITE_GATE =
  "Requires confirm true and BLOCKY_ALLOW_WRITES=true. Otherwise this is a dry-run preview and no HTTP write is sent.";

const qname = (name, required = false) => ({ name, required, type: "qname" });
const dnsType = (name, required = false) => ({ name, required, type: "dns_type" });
const duration = (name, required = false) => ({ name, required, type: "duration" });
const groups = (name, required = false) => ({ name, required, type: "groups" });

function read(tool, action, summary, extra = {}) {
  return {
    write: false,
    destructive: false,
    tool,
    action,
    summary,
    path: extra.path ?? [],
    query: extra.query ?? [],
    body: extra.body ?? [],
  };
}

function write(tool, action, summary, extra = {}) {
  return {
    write: true,
    destructive: extra.destructive === true,
    tool,
    action,
    summary,
    warning: extra.warning ?? `${summary} ${WRITE_GATE}`,
    path: extra.path ?? [],
    query: extra.query ?? [],
    body: extra.body ?? [],
  };
}

/** @type {Record<string, object>} */
const MAP = {
  "GET /api/blocking/status": read(
    "blocky_blocking",
    "status",
    "Read whether blocking is enabled, which groups are disabled, and seconds until a timed disable ends.",
  ),
  "GET /api/blocking/enable": write(
    "blocky_blocking",
    "enable",
    "Enable blocking for every group. This clears a timed or group disable.",
  ),
  "GET /api/blocking/disable": write(
    "blocky_blocking",
    "disable",
    "Disable blocking. Omit duration to leave it off until enable. duration is a Go duration (300s, 5m, 1h, 5m30s). groups is a comma-separated list; omit it to disable every group. An unknown group is HTTP 400.",
    {
      destructive: true,
      query: [duration("duration"), groups("groups")],
    },
  ),
  "POST /api/query": read(
    "blocky_query",
    "query",
    "Resolve one DNS name through Blocky. type is a DNS type such as A or AAAA. This POST does not change blocking, lists, or the cache. responseType BLOCKED is a denylist hit.",
    { body: [qname("query", true), dnsType("type", true)] },
  ),
  "POST /api/lists/refresh": write(
    "blocky_lists",
    "refresh",
    "Reload every denylist and allowlist. A download or parse failure is HTTP 500 with a plain-text body.",
  ),
  "POST /api/cache/flush": write(
    "blocky_cache",
    "flush",
    "Remove every DNS response from the cache.",
  ),
  "GET /api/stats": read(
    "blocky_stats",
    "get",
    "Read the in-memory 24h statistics snapshot. When statistics are disabled, Blocky returns HTTP 503 and the plain text 'statistics are disabled'.",
  ),
};

/** @type {Record<string, string>} */
const EXCLUDE = {
  "GET /dns-query":
    "DNS-over-HTTPS binary query (application/dns-message) on the default ports.dohPath. Not a JSON control API.",
  "GET /dns-query/":
    "Same DoH GET handler registered on the trailing-slash form of ports.dohPath. Binary DNS, not JSON.",
  "GET /dns-query/{clientID}":
    "DoH GET with a client id path segment. The body is a DNS message, so it is not an MCP tool.",
  "POST /dns-query":
    "DoH POST of a raw DNS message. The connector uses POST /api/query for a JSON lookup instead.",
  "POST /dns-query/":
    "Same DoH POST handler on the trailing-slash form of ports.dohPath. Binary DNS, not JSON.",
  "POST /dns-query/{clientID}":
    "DoH POST with a client id path segment. Binary DNS, not a JSON control call.",
  "GET /docs/openapi.yaml":
    "Embedded OpenAPI document for humans and RapiDoc. The connector pins its own inventory instead of fetching this.",
  "GET /docs/config.schema.json":
    "Embedded configuration JSON Schema. It is documentation, not a runtime control endpoint.",
  "ANY /static/*":
    "Static files for the built-in docs page (RapiDoc and assets). chi Handle matches every method.",
  "ANY /robots.txt": "Static robots.txt from the embedded web filesystem. Not a JSON API.",
  "GET /":
    "HTML index that links to the OpenAPI file, RapiDoc, and the config schema. Not a JSON API.",
  "ANY /metrics":
    "Prometheus text scrape. Registered only when prometheus.enable is true (default false) at prometheus.path (default /metrics).",
  "GET /debug/":
    "pprof index redirect. Registered only when pprof.enable is true, which is the upstream default. Not a DNS API.",
  "ANY /debug/pprof":
    "pprof redirect to the profile index. Go profiler, registered only when pprof.enable is true.",
  "ANY /debug/pprof/*":
    "pprof index and named profiles under a wildcard. Go profiler, not a Blocky control API.",
  "ANY /debug/pprof/cmdline":
    "pprof command-line dump. Registered only when pprof.enable is true (default true).",
  "ANY /debug/pprof/profile":
    "pprof CPU profile. Registered only when pprof.enable is true (default true).",
  "ANY /debug/pprof/symbol":
    "pprof symbol lookup. Registered only when pprof.enable is true (default true).",
  "ANY /debug/pprof/trace":
    "pprof execution trace. Registered only when pprof.enable is true (default true).",
  "ANY /debug/vars":
    "expvar dump mounted with the profiler. Registered only when pprof.enable is true.",
  "ANY /debug/pprof/goroutine":
    "pprof goroutine dump. Registered only when pprof.enable is true (default true).",
  "ANY /debug/pprof/threadcreate":
    "pprof thread-creation profile. Registered only when pprof.enable is true.",
  "ANY /debug/pprof/mutex": "pprof mutex profile. Registered only when pprof.enable is true.",
  "ANY /debug/pprof/heap": "pprof heap profile. Registered only when pprof.enable is true.",
  "ANY /debug/pprof/block": "pprof block profile. Registered only when pprof.enable is true.",
  "ANY /debug/pprof/allocs": "pprof allocation profile. Registered only when pprof.enable is true.",
};

function treeHash(files, routes) {
  const lines = [
    ...files.map((file) => `${file.path} ${file.sha256}`),
    ...routes.map((route) => `${route.method} ${route.path} ${route.operationId}`),
  ];
  return createHash("sha256")
    .update(`${lines.join("\n")}\n`)
    .digest("hex");
}

function loadInventory() {
  const inventory = JSON.parse(readFileSync(specPath, "utf8"));
  if (inventory.version !== PINNED_VERSION) {
    throw new Error(`Inventory version ${inventory.version} != ${PINNED_VERSION}`);
  }
  if (inventory.license !== PINNED_LICENSE) {
    throw new Error(`Inventory license ${inventory.license} != ${PINNED_LICENSE}`);
  }
  if (inventory.commit !== PINNED_COMMIT) {
    throw new Error(`Inventory commit ${inventory.commit} != ${PINNED_COMMIT}`);
  }
  const hashed = treeHash(inventory.files, inventory.routes);
  if (inventory.routeTreeSha256 !== hashed) {
    throw new Error(
      `routeTreeSha256 mismatch. Inventory has ${inventory.routeTreeSha256}, computed ${hashed}.`,
    );
  }
  if (inventory.files[0]?.sha256 !== inventory.sourceSha256) {
    throw new Error("sourceSha256 does not match the pinned openapi.yaml hash.");
  }
  const specCount = inventory.routes.filter((route) => route.spec === true).length;
  if (specCount !== 7) {
    throw new Error(`Expected 7 OpenAPI operations, found ${specCount}.`);
  }
  return inventory;
}

function verifySource(inventory, sourceRoot) {
  for (const file of inventory.files) {
    const bytes = readFileSync(join(sourceRoot, file.path));
    const digest = createHash("sha256").update(bytes).digest("hex");
    if (digest !== file.sha256) throw new Error(`sha256 mismatch for ${file.path}`);
  }
}

function buildRow(operation, mapped) {
  const path = mapped.path ?? [];
  const query = mapped.query ?? [];
  const body = mapped.body ?? [];
  const fields = [
    ...path.map((field) => ({ ...field, in: "path" })),
    ...query.map((field) => ({ ...field, in: "query" })),
  ];
  return {
    method: operation.method,
    path: operation.path,
    routeId: operation.operationId,
    operationId: operation.operationId,
    tool: mapped.tool,
    action: mapped.action,
    write: mapped.write,
    destructive: mapped.destructive,
    kind: "json",
    summary: mapped.summary,
    pathParams: path.map((field) => field.name),
    queryParams: query.map((field) => field.name),
    fields,
    bodyFields: body.map((field) => ({
      name: field.name,
      type: field.type,
      required: field.required,
    })),
    warnings: mapped.warning === undefined ? [] : [mapped.warning],
  };
}

function planOperations(operations) {
  for (const key of Object.keys(MAP)) {
    if (!operations.some((item) => `${item.method} ${item.path}` === key)) {
      throw new Error(`Mapped route is not in the inventory: ${key}`);
    }
  }
  const rows = [];
  const exclusions = [];
  const pairs = new Set();
  const missing = [];
  for (const operation of operations) {
    const key = `${operation.method} ${operation.path}`;
    const mapped = MAP[key];
    if (mapped !== undefined) {
      if (!/^blocky_[a-z0-9_]+$/.test(mapped.tool)) {
        throw new Error(`Bad tool name ${mapped.tool}`);
      }
      const pair = `${mapped.tool}:${mapped.action}`;
      if (pairs.has(pair)) throw new Error(`Duplicate tool action ${pair}`);
      pairs.add(pair);
      rows.push(buildRow(operation, mapped));
      continue;
    }
    const reason = EXCLUDE[key];
    if (reason === undefined) {
      missing.push(key);
      continue;
    }
    if (reason.length < 20) throw new Error(`Exclusion reason too short for ${key}`);
    exclusions.push({
      method: operation.method,
      path: operation.path,
      routeId: operation.operationId,
      operationId: operation.operationId,
      reason,
    });
  }
  if (missing.length > 0) {
    throw new Error(`Unmapped Blocky operations (map or exclude each): ${missing.join(", ")}`);
  }
  return { rows, exclusions };
}

function tsString(value) {
  return JSON.stringify(value);
}

function emitObjectList(items, indent) {
  if (items.length === 0) return "[]";
  if (items.length === 1) return `[${items[0]}]`;
  const inner = indent + "  ";
  return `[\n${items.map((item) => `${inner}${item}`).join(",\n")},\n${indent}]`;
}

function emitFields(fields, withIn, indent) {
  const items = fields.map((field) => {
    const loc = withIn && field.in !== undefined ? `, in: ${tsString(field.in)}` : "";
    return `{ name: ${tsString(field.name)}, type: ${tsString(field.type)}, required: ${field.required}${loc} }`;
  });
  return emitObjectList(items, indent);
}

function emitRow(row) {
  const warningItems = row.warnings.map((item) => tsString(item));
  const oneLineWarnings = `[${warningItems.join(", ")}]`;
  const warnings =
    warningItems.length === 0
      ? "[]"
      : oneLineWarnings.length <= 80
        ? oneLineWarnings
        : `[\n      ${warningItems.join(",\n      ")},\n    ]`;
  return `  row(${tsString(row.method)}, ${tsString(row.path)}, ${tsString(row.tool)}, {
    action: ${tsString(row.action)},
    routeId: ${tsString(row.routeId)},
    operationId: ${tsString(row.operationId)},
    write: ${row.write},
    destructive: ${row.destructive},
    kind: ${tsString(row.kind)},
    summary: ${tsString(row.summary)},
    pathParams: [${row.pathParams.map((name) => tsString(name)).join(", ")}],
    queryParams: [${row.queryParams.map((name) => tsString(name)).join(", ")}],
    fields: ${emitFields(row.fields, true, "    ")},
    bodyFields: ${emitFields(row.bodyFields, false, "    ")},
    warnings: ${warnings},
  })`;
}

function emitExclusions(exclusions) {
  if (exclusions.length === 0) return "";
  return exclusions
    .map(
      (row) => `  {
    method: ${tsString(row.method)},
    path: ${tsString(row.path)},
    routeId: ${tsString(row.routeId)},
    operationId: ${tsString(row.operationId)},
    reason:
      ${tsString(row.reason)},
  }`,
    )
    .join(",\n");
}

function emitOperations(rows, exclusions) {
  return `/** Generated by scripts/gen-operations.mjs from 0xERR0R/blocky 0.38.0 spec/api-inventory.json. Do not edit by hand. */

import { ConnectorError } from "./errors.js";

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "ANY";
export type ResponseKind = "json";

export interface FieldSchema {
  readonly name: string;
  readonly type: string;
  readonly required: boolean;
  readonly in?: "path" | "query";
}

export interface Operation {
  readonly method: HttpMethod;
  readonly path: string;
  readonly routeId: string;
  readonly tool: string;
  readonly action: string;
  readonly operationId: string;
  readonly write: boolean;
  readonly destructive: boolean;
  readonly kind: ResponseKind;
  readonly summary: string;
  readonly pathParams: readonly string[];
  readonly queryParams: readonly string[];
  readonly fields: readonly FieldSchema[];
  readonly bodyFields: readonly FieldSchema[];
  readonly warnings: readonly string[];
}

export interface ExcludedOperation {
  readonly method: HttpMethod;
  readonly path: string;
  readonly routeId: string;
  readonly operationId: string;
  readonly reason: string;
}

function row(
  method: HttpMethod,
  path: string,
  tool: string,
  options: {
    action: string;
    routeId: string;
    operationId: string;
    write: boolean;
    destructive: boolean;
    kind: ResponseKind;
    summary: string;
    pathParams: readonly string[];
    queryParams: readonly string[];
    fields: readonly FieldSchema[];
    bodyFields: readonly FieldSchema[];
    warnings: readonly string[];
  },
): Operation {
  return {
    method,
    path,
    tool,
    action: options.action,
    routeId: options.routeId,
    operationId: options.operationId,
    write: options.write,
    destructive: options.destructive,
    kind: options.kind,
    summary: options.summary,
    pathParams: options.pathParams,
    queryParams: options.queryParams,
    fields: options.fields,
    bodyFields: options.bodyFields,
    warnings: options.warnings,
  };
}

export const SOURCE_VERSION = ${tsString(PINNED_VERSION)};
export const SOURCE_COMMIT = ${tsString(PINNED_COMMIT)};

export const OPERATIONS: readonly Operation[] = [
${rows.map((item) => emitRow(item)).join(",\n")},
];

export const EXCLUSIONS: readonly ExcludedOperation[] = [
${emitExclusions(exclusions)},
];

export function toolNames(): string[] {
  return [...new Set(OPERATIONS.map((operation) => operation.tool))].sort();
}

export function operationsForTool(name: string): Operation[] {
  return OPERATIONS.filter((operation) => operation.tool === name);
}

export function requireOp(tool: string, action: string): Operation {
  const found = OPERATIONS.find(
    (operation) => operation.tool === tool && operation.action === action,
  );
  if (found === undefined) {
    throw new ConnectorError("input", \`Unknown Blocky operation \${tool} \${action}.\`);
  }
  return found;
}
`;
}

function catalog(inventory, plan) {
  return {
    source: {
      project: inventory.project,
      version: inventory.version,
      license: inventory.license,
      commit: inventory.commit,
      tag: inventory.tag,
      tagObject: inventory.tagObject,
      root: inventory.root,
      sourceSha256: inventory.sourceSha256,
      routeTreeSha256: inventory.routeTreeSha256,
      files: inventory.files,
    },
    operations: inventory.routes.map((operation) => {
      const row = plan.rows.find((item) => item.routeId === operation.operationId);
      const excluded = plan.exclusions.find((item) => item.operationId === operation.operationId);
      if (row !== undefined) {
        return {
          method: operation.method,
          path: operation.path,
          operationId: operation.operationId,
          sourceFile: operation.sourceFile,
          spec: operation.spec === true,
          exclude: false,
          tool: row.tool,
          action: row.action,
          write: row.write,
          destructive: row.destructive,
          summary: row.summary,
        };
      }
      if (excluded !== undefined) {
        return {
          method: operation.method,
          path: operation.path,
          operationId: operation.operationId,
          sourceFile: operation.sourceFile,
          spec: operation.spec === true,
          exclude: true,
          reason: excluded.reason,
        };
      }
      throw new Error(`Missing plan for ${operation.operationId}`);
    }),
  };
}

function readFlag(flag) {
  const index = process.argv.indexOf(flag);
  if (index === -1) return undefined;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
  return value;
}

function formatText(text, filepath) {
  const bin = join(root, "node_modules", "prettier", "bin", "prettier.cjs");
  const result = spawnSync(process.execPath, [bin, "--stdin-filepath", filepath], {
    input: text,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(result.stderr || "prettier failed");
  }
  return result.stdout;
}

function main() {
  const check = process.argv.includes("--check");
  const sourceRoot = readFlag("--source-root");
  const inventory = loadInventory();
  if (sourceRoot !== undefined) verifySource(inventory, sourceRoot);
  const plan = planOperations(inventory.routes);
  const operationsText = formatText(emitOperations(plan.rows, plan.exclusions), outPath);
  const catalogJson = formatText(
    `${JSON.stringify(catalog(inventory, plan), null, 2)}\n`,
    routesPath,
  );
  const summary = `${plan.rows.length} mapped routes, ${plan.exclusions.length} excluded routes, ${plan.rows.length} registry actions\n`;
  if (check) {
    const currentOps = readFileSync(outPath, "utf8");
    const currentRoutes = readFileSync(routesPath, "utf8");
    if (currentOps !== operationsText || currentRoutes !== catalogJson) {
      throw new Error(
        "Generated operations are stale. Run node scripts/gen-operations.mjs and commit the result.",
      );
    }
    process.stderr.write(summary);
    return;
  }
  writeFileSync(outPath, operationsText);
  writeFileSync(routesPath, catalogJson);
  process.stderr.write(summary);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    main();
  } catch (error) {
    const message = error instanceof Error ? error.message : "generator failed";
    process.stderr.write(`${message}\n`);
    process.exit(1);
  }
}
