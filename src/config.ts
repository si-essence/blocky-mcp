import { readFileSync } from "node:fs";
import { z } from "zod";
import { brandBaseUrl, brandSecret, type BaseUrl, type Secret } from "./brand.js";
import { CONNECTOR_NAME, CONNECTOR_VERSION } from "./constants.js";
import { ConnectorError } from "./errors.js";
import { MIN_CONFIG_SECRET } from "./redact.js";
import { fixedError } from "./zod-messages.js";

const invalid = fixedError("invalid");

const secretField = z
  .string({ error: invalid })
  .min(MIN_CONFIG_SECRET, { error: invalid })
  .max(4096, { error: invalid });

const EnvSchema = z.object({
  BLOCKY_URL: z.url({ error: invalid }),
  BLOCKY_BEARER_TOKEN: secretField.optional(),
  BLOCKY_BASIC_USER: secretField.optional(),
  BLOCKY_BASIC_PASSWORD: secretField.optional(),
  BLOCKY_ALLOW_WRITES: z.string({ error: invalid }).optional(),
  BLOCKY_PER_MINUTE: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
  BLOCKY_TIMEOUT_MS: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
  BLOCKY_CONTACT: z
    .string({ error: invalid })
    .trim()
    .min(1, { error: invalid })
    .max(120, { error: invalid })
    .optional(),
  MCP_TRANSPORT: z.enum(["stdio", "http"], { error: invalid }).optional(),
  PORT: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
  BLOCKY_CACHE_TTL_SEC: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
});

export type AuthMode = "none" | "bearer" | "basic";

export interface Config {
  secret: Secret;
  extraSecrets: readonly string[];
  /** Every configured credential form, including the Basic base64 value. */
  redactSecrets: readonly string[];
  baseUrl: BaseUrl;
  authMode: AuthMode;
  /** Full Authorization header value when authMode is not none. */
  authorization: string | undefined;
  allowWrites: boolean;
  perMinute: number;
  timeoutMs: number;
  contact: string;
  transport: "stdio" | "http";
  port: number;
  cacheTtlSec: number;
  userAgent: string;
}

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

function blank(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function read(env: NodeJS.ProcessEnv, name: string): string | undefined {
  return blank(env[name]);
}

function issueSummary(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      const path =
        issue.path.length === 0 ? "(root)" : issue.path.map((part) => String(part)).join(".");
      return `${path} (${issue.code})`;
    })
    .join("; ");
}

function boundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
  field: string,
): number {
  if (raw === undefined) return fallback;
  const parsed = z.number().int().min(min).max(max).safeParse(Number(raw));
  if (!parsed.success) {
    throw new ConnectorError("config", `Invalid environment: ${field} (out_of_range).`);
  }
  return parsed.data;
}

function userAgentFor(contact: string): string {
  const clean = contact
    .replace(/[\r\n]+/g, " ")
    .trim()
    .slice(0, 120);
  return `${CONNECTOR_NAME}/${CONNECTOR_VERSION} (${clean.length > 0 ? clean : "contact@example.com"})`;
}

function normalizeBaseUrl(value: string): BaseUrl {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConnectorError("config", "Invalid environment: BLOCKY_URL (invalid_url).");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ConnectorError("config", "Invalid environment: BLOCKY_URL (invalid_url).");
  }
  if (url.username !== "" || url.password !== "") {
    throw new ConnectorError("config", "Invalid environment: BLOCKY_URL (userinfo).");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new ConnectorError("config", "Invalid environment: BLOCKY_URL (query_or_hash).");
  }
  const path = url.pathname.replace(/\/+$/, "");
  const banned = ["/api", "/dns-query", "/metrics", "/docs", "/debug", "/static"];
  if (banned.some((suffix) => path === suffix || path.endsWith(suffix))) {
    throw new ConnectorError(
      "config",
      "Invalid environment: BLOCKY_URL (api_prefix). Pass the HTTP listener origin. The client adds /api.",
    );
  }
  const prefix = path === "" || path === "/" ? "" : path;
  return brandBaseUrl(`${url.origin}${prefix}`);
}

function readSecretFile(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const filePath = read(env, name);
  if (filePath === undefined) return undefined;
  try {
    const text = readFileSync(filePath, "utf8").trim();
    if (text.length === 0) {
      throw new ConnectorError("config", `Invalid environment: ${name} (empty).`);
    }
    return text;
  } catch (error) {
    if (error instanceof ConnectorError) throw error;
    throw new ConnectorError("config", `Invalid environment: ${name} (unreadable).`);
  }
}

/** FILE wins when both are set. The unused inline value is still redacted. */
function readPreferred(
  env: NodeJS.ProcessEnv,
  name: string,
): {
  value: string | undefined;
  extras: string[];
} {
  const fromFile = readSecretFile(env, `${name}_FILE`);
  const inline = read(env, name);
  if (fromFile !== undefined) {
    return {
      value: fromFile,
      extras: inline !== undefined && inline !== fromFile ? [inline] : [],
    };
  }
  return { value: inline, extras: [] };
}

function assertControl(value: string, field: string): void {
  if (hasControlChar(value)) {
    throw new ConnectorError("config", `Invalid environment: ${field} (control_character).`);
  }
}

export function loadConfig(env: NodeJS.ProcessEnv, argv: readonly string[]): Config {
  const urlRaw = read(env, "BLOCKY_URL");
  if (urlRaw === undefined) {
    throw new ConnectorError(
      "config",
      "Invalid environment: BLOCKY_URL (required). Set it to the Blocky origin, for example http://127.0.0.1:8080.",
    );
  }

  const bearer = readPreferred(env, "BLOCKY_BEARER_TOKEN");
  const basicUser = readPreferred(env, "BLOCKY_BASIC_USER");
  const basicPassword = readPreferred(env, "BLOCKY_BASIC_PASSWORD");
  const basicRequested = basicUser.value !== undefined || basicPassword.value !== undefined;
  if (bearer.value !== undefined && basicRequested) {
    throw new ConnectorError(
      "config",
      "Invalid environment: BLOCKY_BEARER_TOKEN (conflict). Set a bearer token or basic user and password, not both.",
    );
  }
  if (basicRequested && (basicUser.value === undefined || basicPassword.value === undefined)) {
    throw new ConnectorError(
      "config",
      "Invalid environment: BLOCKY_BASIC_USER (incomplete). Basic auth needs both user and password. *_FILE variants are preferred.",
    );
  }

  const parsed = EnvSchema.safeParse({
    BLOCKY_URL: urlRaw,
    BLOCKY_BEARER_TOKEN: bearer.value,
    BLOCKY_BASIC_USER: basicUser.value,
    BLOCKY_BASIC_PASSWORD: basicPassword.value,
    BLOCKY_ALLOW_WRITES: read(env, "BLOCKY_ALLOW_WRITES"),
    BLOCKY_PER_MINUTE: read(env, "BLOCKY_PER_MINUTE"),
    BLOCKY_TIMEOUT_MS: read(env, "BLOCKY_TIMEOUT_MS"),
    BLOCKY_CONTACT: read(env, "BLOCKY_CONTACT"),
    MCP_TRANSPORT: read(env, "MCP_TRANSPORT"),
    PORT: read(env, "PORT"),
    BLOCKY_CACHE_TTL_SEC: read(env, "BLOCKY_CACHE_TTL_SEC"),
  });
  if (!parsed.success) {
    throw new ConnectorError("config", `Invalid environment: ${issueSummary(parsed.error)}.`);
  }

  const data = parsed.data;
  const extras = [...bearer.extras, ...basicUser.extras, ...basicPassword.extras];
  let authMode: AuthMode = "none";
  let authorization: string | undefined;
  let primary = "";
  const redactSecrets: string[] = [];

  if (data.BLOCKY_BEARER_TOKEN !== undefined) {
    assertControl(data.BLOCKY_BEARER_TOKEN, "BLOCKY_BEARER_TOKEN");
    authMode = "bearer";
    primary = data.BLOCKY_BEARER_TOKEN;
    authorization = `Bearer ${primary}`;
    redactSecrets.push(primary);
  } else if (data.BLOCKY_BASIC_USER !== undefined && data.BLOCKY_BASIC_PASSWORD !== undefined) {
    assertControl(data.BLOCKY_BASIC_USER, "BLOCKY_BASIC_USER");
    assertControl(data.BLOCKY_BASIC_PASSWORD, "BLOCKY_BASIC_PASSWORD");
    authMode = "basic";
    primary = data.BLOCKY_BASIC_PASSWORD;
    const pair = `${data.BLOCKY_BASIC_USER}:${data.BLOCKY_BASIC_PASSWORD}`;
    const encoded = Buffer.from(pair, "utf8").toString("base64");
    authorization = `Basic ${encoded}`;
    redactSecrets.push(data.BLOCKY_BASIC_USER, data.BLOCKY_BASIC_PASSWORD, pair, encoded);
  }
  for (const extra of extras) {
    assertControl(extra, "BLOCKY_BEARER_TOKEN");
    if (!redactSecrets.includes(extra)) redactSecrets.push(extra);
  }

  const secret = brandSecret(primary);
  const baseUrl = normalizeBaseUrl(data.BLOCKY_URL);
  const contact = data.BLOCKY_CONTACT ?? "contact@example.com";
  if (hasControlChar(contact)) {
    throw new ConnectorError("config", "Invalid environment: BLOCKY_CONTACT (control_character).");
  }
  const userAgent = userAgentFor(contact);
  for (const value of redactSecrets) {
    if (baseUrl.includes(value)) {
      throw new ConnectorError("config", "Invalid environment: BLOCKY_URL (contains_secret).");
    }
    if (contact.includes(value) || userAgent.includes(value)) {
      throw new ConnectorError("config", "Invalid environment: BLOCKY_CONTACT (contains_secret).");
    }
  }

  const envTransport = data.MCP_TRANSPORT ?? "stdio";
  const transport = argv.includes("--http") ? "http" : envTransport;

  return {
    secret,
    extraSecrets: extras,
    redactSecrets,
    baseUrl,
    authMode,
    authorization,
    allowWrites: data.BLOCKY_ALLOW_WRITES === "true",
    perMinute: boundedInt(data.BLOCKY_PER_MINUTE, 30, 1, 10_000, "BLOCKY_PER_MINUTE"),
    timeoutMs: boundedInt(data.BLOCKY_TIMEOUT_MS, 20_000, 100, 120_000, "BLOCKY_TIMEOUT_MS"),
    contact,
    transport,
    port: boundedInt(data.PORT, 3000, 1, 65_535, "PORT"),
    cacheTtlSec: boundedInt(data.BLOCKY_CACHE_TTL_SEC, 60, 0, 86_400, "BLOCKY_CACHE_TTL_SEC"),
    userAgent,
  };
}
