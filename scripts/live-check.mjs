#!/usr/bin/env node
/**
 * Live check against loopback Blocky v0.38.0 behind a labelled bearer proxy.
 * Spawns dist/index.js over stdio. Does not print secrets.
 * HTTP 403, 422, and 429 are not produced by Blocky 0.38.0. Those codes are unit-tested.
 * A second loopback Blocky with statistics off is used for the real HTTP 503.
 */
import { readFileSync } from "node:fs";
import { createSocket } from "node:dgram";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

delete process.env["DATABASE_URL"];

const root = fileURLToPath(new URL("..", import.meta.url));
const baseUrl = process.env["BLOCKY_URL"] ?? "";
const directUrl = process.env["BLOCKY_DIRECT_URL"] ?? "";
const nostatsUrl = process.env["BLOCKY_NOSTATS_URL"] ?? "";
const tokenFile = process.env["BLOCKY_BEARER_TOKEN_FILE"] ?? "";
const dnsPort = Number(process.env["BLOCKY_DNS_PORT"] ?? "15353");

function readToken() {
  if (tokenFile.length === 0) return "";
  try {
    return readFileSync(tokenFile, "utf8").trim();
  } catch {
    return "";
  }
}

const token = readToken();
const secrets = [token].filter((value) => value.length >= 8);

function redact(text) {
  let out = String(text);
  for (const secret of secrets) {
    out = out.split(secret).join("[redacted]");
    out = out.split(encodeURIComponent(secret)).join("[redacted]");
    out = out.split(Buffer.from(secret).toString("base64")).join("[redacted]");
  }
  out = out.replace(/(authorization:\s*)\S+/gi, "$1[redacted]");
  out = out.replace(/(bearer\s+)\S+/gi, "$1[redacted]");
  return out;
}

function clip(text) {
  let shortened = redact(text).replace(/\s+/g, " ").trim();
  if (shortened.length > 240) shortened = `${shortened.slice(0, 237)}...`;
  return shortened;
}

const writeLine = console.log.bind(console);
console.log = (line) => writeLine(redact(String(line)));
console.error = (line) => writeLine(redact(String(line)));

let failed = 0;
let passed = 0;
/** @type {string[]} */
const rows = [];
/** @type {number[]} */
const realStatuses = [];

function record(name, ok, detail) {
  if (ok) passed += 1;
  else failed += 1;
  rows.push(`${ok ? "PASS" : "FAIL"}  ${name}  ${clip(detail)}`);
}

function assertNoSecret(text) {
  for (const secret of secrets) {
    if (secret.length >= 8 && text.includes(secret)) {
      throw new Error("secret leaked into tool output");
    }
  }
}

async function raw(url, init) {
  const response = await fetch(url, { redirect: "manual", ...init });
  realStatuses.push(response.status);
  const proxy = response.headers.get("x-blocky-auth-proxy");
  const text = await response.text();
  return { status: response.status, proxy, text: clip(text) };
}

async function call(client, name, args) {
  const result = await client.callTool({ name, arguments: args });
  const content = result.content;
  const block = Array.isArray(content) ? content[0] : undefined;
  const text = block && typeof block === "object" && "text" in block ? String(block.text) : "";
  assertNoSecret(text);
  const isError = result.isError === true;
  let json = null;
  if (!isError && text.length > 0) json = JSON.parse(text);
  return { text, isError, json };
}

function encodeName(name) {
  const parts = name.replace(/\.$/, "").split(".");
  const chunks = parts.map((part) => {
    const body = Buffer.from(part, "ascii");
    return Buffer.concat([Buffer.from([body.length]), body]);
  });
  return Buffer.concat([...chunks, Buffer.from([0])]);
}

function dnsQuery(name, port) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x4d51, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const packet = Buffer.concat([header, encodeName(name), Buffer.from([0x00, 0x01, 0x00, 0x01])]);
  return new Promise((resolve, reject) => {
    const socket = createSocket("udp4");
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error("dns timeout"));
    }, 2000);
    socket.on("error", (error) => {
      clearTimeout(timer);
      socket.close();
      reject(error);
    });
    socket.on("message", (msg) => {
      clearTimeout(timer);
      socket.close();
      const rcode = msg.readUInt16BE(2) & 0x000f;
      const ancount = msg.readUInt16BE(6);
      const answers = [];
      let offset = 12;
      while (offset < msg.length && msg[offset] !== 0) {
        const len = msg[offset] ?? 0;
        if ((len & 0xc0) === 0xc0) {
          offset += 2;
          break;
        }
        offset += 1 + len;
      }
      if (msg[offset] === 0) offset += 1;
      offset += 4;
      for (let i = 0; i < ancount && offset + 12 <= msg.length; i += 1) {
        if ((msg[offset] & 0xc0) === 0xc0) offset += 2;
        else {
          while (offset < msg.length && msg[offset] !== 0) offset += 1 + (msg[offset] ?? 0);
          offset += 1;
        }
        const type = msg.readUInt16BE(offset);
        const rdlength = msg.readUInt16BE(offset + 8);
        const rdata = msg.subarray(offset + 10, offset + 10 + rdlength);
        if (type === 1 && rdata.length === 4) answers.push([...rdata].join("."));
        offset += 10 + rdlength;
      }
      resolve({ rcode, ancount, answers });
    });
    socket.send(packet, port, "127.0.0.1");
  });
}

if (!baseUrl.startsWith("http://127.0.0.1:") && !baseUrl.startsWith("http://localhost:")) {
  record("loopback", false, "BLOCKY_URL must be an http loopback origin");
  console.log(rows.join("\n"));
  process.exit(1);
}
if (token.length < 16) {
  record("token-file", false, "BLOCKY_BEARER_TOKEN_FILE is missing");
  console.log(rows.join("\n"));
  process.exit(1);
}

const transport = new StdioClientTransport({
  command: "node",
  args: ["dist/index.js"],
  cwd: root,
  env: {
    ...process.env,
    BLOCKY_URL: baseUrl,
    BLOCKY_BEARER_TOKEN_FILE: tokenFile,
    BLOCKY_BEARER_TOKEN: "",
    BLOCKY_ALLOW_WRITES: "true",
    BLOCKY_PER_MINUTE: process.env["BLOCKY_PER_MINUTE"] ?? "600",
    BLOCKY_CACHE_TTL_SEC: "0",
    DATABASE_URL: "",
  },
});
const client = new Client({ name: "blocky-live-check", version: "0" });
await client.connect(transport);

try {
  const listed = await client.listTools();
  const names = listed.tools.map((tool) => tool.name).sort();
  record(
    "tools",
    names.join(",") === "blocky_blocking,blocky_cache,blocky_lists,blocky_query,blocky_stats",
    names.join(","),
  );

  const direct = await raw(`${directUrl}/api/blocking/status`);
  record(
    "real-status-direct",
    directUrl.startsWith("http://127.0.0.1:") && direct.status === 200 && direct.proxy === null,
    `status ${direct.status} proxy ${direct.proxy ?? "none"}`,
  );

  const missing = await raw(`${baseUrl}/api/blocking/status`);
  record(
    "real-401-proxy",
    missing.status === 401 && missing.proxy === "loopback-bearer-not-blocky",
    `status ${missing.status} proxy ${missing.proxy ?? "none"}`,
  );

  const authed = await raw(`${baseUrl}/api/blocking/status`, {
    headers: { authorization: `Bearer ${token}`, accept: "application/json" },
  });
  record(
    "real-200-proxy",
    authed.status === 200 && authed.proxy === "loopback-bearer-not-blocky",
    `status ${authed.status} proxy ${authed.proxy ?? "none"}`,
  );

  const badType = await raw(`${directUrl}/api/query`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ query: "allowed.example", type: "NOT_A_TYPE" }),
  });
  record(
    "real-400-query-type",
    badType.status === 400 && /unknown query type/i.test(badType.text),
    `status ${badType.status} ${badType.text}`,
  );

  const unknownGroup = await raw(`${directUrl}/api/blocking/disable?groups=not-a-real-group`);
  record(
    "real-400-unknown-group",
    unknownGroup.status === 400,
    `status ${unknownGroup.status} ${unknownGroup.text}`,
  );

  const missingPath = await raw(`${directUrl}/api/does-not-exist`);
  record(
    "real-404",
    missingPath.status === 404,
    `status ${missingPath.status} ${missingPath.text}`,
  );

  const nostats = await raw(`${nostatsUrl}/api/stats`);
  record(
    "real-503-stats-disabled",
    nostats.status === 503 && nostats.text.includes("statistics are disabled"),
    `status ${nostats.status} ${nostats.text}`,
  );

  const status = await call(client, "blocky_blocking", { action: "status" });
  record(
    "mcp-status",
    status.isError === false && status.json?.["enabled"] === true,
    JSON.stringify(status.json),
  );

  const preview = await call(client, "blocky_blocking", {
    action: "disable",
    duration: "30s",
    confirm: false,
  });
  record(
    "mcp-disable-preview",
    preview.isError === false &&
      preview.json?.["executed"] === false &&
      preview.json?.["dry_run"] === true,
    JSON.stringify(preview.json),
  );

  const blocked = await call(client, "blocky_query", {
    action: "query",
    query: "blocked.example",
    type: "A",
  });
  record(
    "mcp-query-blocked",
    blocked.isError === false && blocked.json?.["responseType"] === "BLOCKED",
    JSON.stringify(blocked.json),
  );

  const allowed = await call(client, "blocky_query", {
    action: "query",
    query: "allowed.example",
    type: "A",
  });
  const responseText = JSON.stringify(allowed.json ?? {});
  record(
    "mcp-query-allowed",
    allowed.isError === false &&
      allowed.json?.["responseType"] !== "BLOCKED" &&
      responseText.includes("192.0.2.50"),
    responseText,
  );

  let dnsBlocked = { rcode: -1, answers: [] };
  let dnsAllowed = { rcode: -1, answers: [] };
  try {
    dnsBlocked = await dnsQuery("blocked.example", dnsPort);
    dnsAllowed = await dnsQuery("allowed.example", dnsPort);
  } catch (error) {
    record("dns-udp", false, error instanceof Error ? error.message : "dns failed");
  }
  if (dnsBlocked.rcode !== -1) {
    record(
      "dns-udp-blocked",
      dnsBlocked.answers.includes("0.0.0.0"),
      `rcode ${dnsBlocked.rcode} answers ${dnsBlocked.answers.join(",")}`,
    );
    record(
      "dns-udp-allowed",
      dnsAllowed.answers.includes("192.0.2.50"),
      `rcode ${dnsAllowed.rcode} answers ${dnsAllowed.answers.join(",")}`,
    );
  }

  const disabled = await call(client, "blocky_blocking", {
    action: "disable",
    duration: "45s",
    groups: "ads",
    confirm: true,
  });
  record(
    "mcp-disable",
    disabled.isError === false && disabled.json?.["executed"] === true,
    JSON.stringify(disabled.json),
  );
  const whileOff = await call(client, "blocky_blocking", { action: "status" });
  record(
    "mcp-status-disabled",
    whileOff.isError === false && whileOff.json?.["enabled"] === false,
    JSON.stringify(whileOff.json),
  );
  const enabled = await call(client, "blocky_blocking", { action: "enable", confirm: true });
  record(
    "mcp-enable",
    enabled.isError === false && enabled.json?.["executed"] === true,
    JSON.stringify(enabled.json),
  );
  const restored = await call(client, "blocky_blocking", { action: "status" });
  record(
    "mcp-status-restored",
    restored.isError === false && restored.json?.["enabled"] === true,
    JSON.stringify(restored.json),
  );

  const refresh = await call(client, "blocky_lists", { action: "refresh", confirm: true });
  record(
    "mcp-lists-refresh",
    refresh.isError === false && refresh.json?.["executed"] === true,
    JSON.stringify(refresh.json),
  );
  const flush = await call(client, "blocky_cache", { action: "flush", confirm: true });
  record(
    "mcp-cache-flush",
    flush.isError === false && flush.json?.["executed"] === true,
    JSON.stringify(flush.json),
  );
  const stats = await call(client, "blocky_stats", { action: "get" });
  const summary = stats.json?.["summary"];
  record(
    "mcp-stats",
    stats.isError === false && summary !== null && typeof summary === "object",
    JSON.stringify(stats.json).slice(0, 180),
  );

  const transportOff = new StdioClientTransport({
    command: "node",
    args: ["dist/index.js"],
    cwd: root,
    env: {
      ...process.env,
      BLOCKY_URL: nostatsUrl,
      BLOCKY_BEARER_TOKEN: "",
      BLOCKY_BEARER_TOKEN_FILE: "",
      BLOCKY_BASIC_USER: "",
      BLOCKY_BASIC_PASSWORD: "",
      BLOCKY_ALLOW_WRITES: "false",
      BLOCKY_PER_MINUTE: "600",
      BLOCKY_CACHE_TTL_SEC: "0",
      DATABASE_URL: "",
    },
  });
  const offClient = new Client({ name: "blocky-live-check-nostats", version: "0" });
  await offClient.connect(transportOff);
  try {
    const off = await call(offClient, "blocky_stats", { action: "get" });
    record(
      "mcp-503-stats",
      off.isError === true &&
        off.text.includes("HTTP 503") &&
        off.text.includes("statistics are disabled"),
      off.text,
    );
  } finally {
    await offClient.close();
    await transportOff.close();
  }
} finally {
  await client.close();
  await transport.close();
}

console.log(rows.join("\n"));
console.log(`real-status-codes ${[...new Set(realStatuses)].sort((a, b) => a - b).join(",")}`);
console.log(`passed ${passed} failed ${failed}`);
if (failed > 0) process.exit(1);
