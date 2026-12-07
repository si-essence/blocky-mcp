import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { ConnectorError } from "../src/errors.js";
import {
  BEARER,
  BASIC_PASSWORD,
  BASIC_USER,
  basicEncoded,
  basicHeader,
  bearerHeader,
  jsonResponse,
  requestUrl,
  runtimeFor,
} from "./harness.js";

describe("HttpClient", () => {
  it("sends a bearer Authorization header and never puts the token in the URL", async () => {
    const fetchImpl = vi.fn<typeof fetch>((input, init) => {
      const headers = new Headers(init?.headers);
      expect(headers.get("authorization")).toBe(bearerHeader());
      expect(requestUrl(input)).not.toContain(BEARER);
      expect(requestUrl(input)).not.toContain(encodeURIComponent(BEARER));
      expect(init?.redirect).toBe("manual");
      expect(headers.get("accept")).toBe("application/json");
      return Promise.resolve(jsonResponse({ success: true }));
    });
    const runtime = runtimeFor(fetchImpl);
    const body = await runtime.client.getJson(
      { path: "api/summary", query: undefined, ttlSec: 0 },
      z.object({ success: z.boolean() }),
    );
    expect(body.success).toBe(true);
  });

  it("omits Authorization when no proxy credential is configured", async () => {
    const fetchImpl = vi.fn<typeof fetch>((_input, init) => {
      const headers = new Headers(init?.headers);
      expect(headers.get("authorization")).toBeNull();
      return Promise.resolve(jsonResponse({ success: true }));
    });
    const runtime = runtimeFor(fetchImpl, {
      BLOCKY_BEARER_TOKEN: "",
    });
    await runtime.client.getJson({ path: "api/health", query: undefined, ttlSec: 0 }, z.unknown());
  });

  it("sends Basic and redacts the base64 form from an error body", async () => {
    const encoded = basicEncoded();
    const fetchImpl = vi.fn<typeof fetch>(() =>
      Promise.resolve(jsonResponse(`SIMULATED unauthorized ${encoded}`, 401)),
    );
    const runtime = runtimeFor(fetchImpl, {
      BLOCKY_BEARER_TOKEN: "",
      BLOCKY_BASIC_USER: BASIC_USER,
      BLOCKY_BASIC_PASSWORD: BASIC_PASSWORD,
    });
    expect(runtime.config.authorization).toBe(basicHeader());
    try {
      await runtime.client.getJson(
        { path: "api/summary", query: undefined, ttlSec: 0 },
        z.unknown(),
      );
      throw new Error("expected unauthorized");
    } catch (error) {
      expect(error).toBeInstanceOf(ConnectorError);
      if (!(error instanceof ConnectorError)) throw error;
      expect(error.code).toBe("unauthorized");
      expect(error.message).not.toContain(encoded);
      expect(error.message).not.toContain(BASIC_PASSWORD);
      expect(error.message).not.toContain(BASIC_USER);
    }
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("maps 400, 401, 403, 404, 422, 429, and 503 once and does not retry", async () => {
    const encoded = encodeURIComponent(BEARER);
    const cases: { status: number; body: unknown; code: string; snippet: string }[] = [
      {
        status: 400,
        body: `SIMULATED bad request ${BEARER}`,
        code: "input",
        snippet: "HTTP 400",
      },
      {
        status: 401,
        body: `SIMULATED unauthorized ${BEARER}`,
        code: "unauthorized",
        snippet: "HTTP 401",
      },
      {
        status: 403,
        body: { message: `SIMULATED forbidden ${encoded}` },
        code: "forbidden",
        snippet: "HTTP 403",
      },
      { status: 404, body: "SIMULATED missing", code: "not_found", snippet: "HTTP 404" },
      {
        status: 422,
        body: { success: false, errors: [`SIMULATED ${BEARER}`] },
        code: "input",
        snippet: "HTTP 422",
      },
      {
        status: 429,
        body: `SIMULATED slow ${BEARER}`,
        code: "rate_limit",
        snippet: "HTTP 429",
      },
      {
        status: 503,
        body: "statistics are disabled",
        code: "upstream",
        snippet: "HTTP 503 unavailable",
      },
    ];
    for (const item of cases) {
      const fetchImpl = vi.fn<typeof fetch>(() =>
        Promise.resolve(
          jsonResponse(
            item.body,
            item.status,
            item.status === 429 ? { "retry-after": "3" } : undefined,
          ),
        ),
      );
      const runtime = runtimeFor(fetchImpl);
      try {
        await runtime.client.getJson(
          { path: "api/summary", query: undefined, ttlSec: 0 },
          z.unknown(),
        );
        throw new Error(`expected ${item.code}`);
      } catch (error) {
        expect(error).toBeInstanceOf(ConnectorError);
        if (!(error instanceof ConnectorError)) throw error;
        expect(error.code).toBe(item.code);
        expect(error.message).toContain(item.snippet);
        expect(error.message).not.toContain(BEARER);
        expect(error.message).not.toContain(encoded);
        if (item.status === 429) expect(error.message).toContain("retry after 3s");
        if (item.status === 503) expect(error.message).toContain("statistics are disabled");
      }
      expect(fetchImpl).toHaveBeenCalledTimes(1);
    }
  });

  it("treats HTTP 200 success false with an errors list as upstream and does not retry", async () => {
    const fetchImpl = vi.fn<typeof fetch>(() =>
      Promise.resolve(jsonResponse({ success: false, errors: [`notify failed ${BEARER}`] }, 200)),
    );
    const runtime = runtimeFor(fetchImpl);
    try {
      await runtime.client.postJson(
        { path: "api/health/notify", query: undefined, body: undefined, headers: undefined },
        z.unknown(),
      );
      throw new Error("expected envelope");
    } catch (error) {
      expect(error).toBeInstanceOf(ConnectorError);
      if (!(error instanceof ConnectorError)) throw error;
      expect(error.code).toBe("upstream");
      expect(error.message).toContain("success=false");
      expect(error.message).not.toContain(BEARER);
    }
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});
