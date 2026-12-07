import { loadConfig } from "../src/config.js";
import { AUTHORIZATION_HEADER } from "../src/constants.js";
import { createRuntime, type Runtime } from "../src/runtime.js";

export const BEARER = 'scr_"bearer/token+value=99';
export const BASIC_USER = "proxy_user_0099";
export const BASIC_PASSWORD = "proxy_pass_word_99";
export const BASE = "https://blocky.test";
export const DEVICE_UUID = "868cc06a-61bb-500c-ac97-512763c9ff1c";

export function env(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    BLOCKY_URL: BASE,
    BLOCKY_BEARER_TOKEN: BEARER,
    BLOCKY_CACHE_TTL_SEC: "0",
    BLOCKY_ALLOW_WRITES: "true",
    ...extra,
  };
}

export function runtimeFor(
  fetchImpl: typeof fetch,
  extra: NodeJS.ProcessEnv = {},
  now?: () => number,
): Runtime {
  return createRuntime(loadConfig(env(extra), []), {
    fetchImpl,
    ...(now === undefined ? {} : { now }),
  });
}

export function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

export interface CapturedRequest {
  method: string;
  url: string;
  authorization: string | null;
  accept: string | null;
  contentType: string | null;
  redirect: RequestRedirect | undefined;
  body: unknown;
}

export function capturedFrom(input: RequestInfo | URL, init?: RequestInit): CapturedRequest {
  const headers = new Headers(init?.headers);
  let body: unknown;
  if (init?.body === undefined) body = undefined;
  else if (typeof init.body === "string") {
    try {
      body = JSON.parse(init.body) as unknown;
    } catch {
      body = init.body;
    }
  } else body = init.body;
  return {
    method: init?.method ?? "GET",
    url: requestUrl(input),
    authorization: headers.get(AUTHORIZATION_HEADER),
    accept: headers.get("accept"),
    contentType: headers.get("content-type"),
    redirect: init?.redirect,
    body,
  };
}

export function jsonFetch(impl: (captured: CapturedRequest) => Response | Promise<Response>): {
  fetchImpl: typeof fetch;
  calls: CapturedRequest[];
} {
  const calls: CapturedRequest[] = [];
  const fetchImpl: typeof fetch = (input, init) => {
    const captured = capturedFrom(input, init);
    calls.push(captured);
    return Promise.resolve(impl(captured));
  };
  return { fetchImpl, calls };
}

export function jsonResponse(
  body: unknown,
  status = 200,
  headers?: Record<string, string>,
): Response {
  const extra = headers ?? {};
  if (body === null || body === undefined) {
    return new Response(null, { status, headers: extra });
  }
  if (typeof body === "string") {
    return new Response(body, {
      status,
      headers: { "content-type": "text/plain", ...extra },
    });
  }
  return Response.json(body, { status, headers: extra });
}

export function bearerHeader(token = BEARER): string {
  return `Bearer ${token}`;
}

export function basicHeader(user = BASIC_USER, password = BASIC_PASSWORD): string {
  return `Basic ${Buffer.from(`${user}:${password}`, "utf8").toString("base64")}`;
}

export function basicEncoded(user = BASIC_USER, password = BASIC_PASSWORD): string {
  return Buffer.from(`${user}:${password}`, "utf8").toString("base64");
}
