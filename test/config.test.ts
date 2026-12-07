import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { BASIC_PASSWORD, BASIC_USER, BEARER, basicEncoded } from "./harness.js";

const base = {
  BLOCKY_URL: "http://127.0.0.1:8080",
};

describe("loadConfig", () => {
  it("requires an origin and allows an instance with no auth header", () => {
    expect(() => loadConfig({}, [])).toThrow(/BLOCKY_URL/);
    const config = loadConfig(base, []);
    expect(config.authMode).toBe("none");
    expect(config.authorization).toBeUndefined();
    expect(config.redactSecrets).toEqual([]);
    expect(config.allowWrites).toBe(false);
  });

  it("rejects userinfo, an /api suffix, and non-literal write flags", () => {
    expect(() =>
      loadConfig({ ...base, BLOCKY_URL: "http://user:pass@127.0.0.1:8080" }, []),
    ).toThrow(/userinfo/);
    expect(() => loadConfig({ ...base, BLOCKY_URL: "http://127.0.0.1:8080/api" }, [])).toThrow(
      /api_prefix/,
    );
    expect(() =>
      loadConfig({ ...base, BLOCKY_URL: "http://127.0.0.1:8080/dns-query" }, []),
    ).toThrow(/api_prefix/);
    expect(loadConfig({ ...base, BLOCKY_ALLOW_WRITES: "TRUE" }, []).allowWrites).toBe(false);
    expect(loadConfig({ ...base, BLOCKY_ALLOW_WRITES: "1" }, []).allowWrites).toBe(false);
    expect(loadConfig({ ...base, BLOCKY_ALLOW_WRITES: "true" }, []).allowWrites).toBe(true);
  });

  it("keeps a basepath prefix", () => {
    const config = loadConfig({ ...base, BLOCKY_URL: "http://127.0.0.1:8080/proxy/" }, []);
    expect(config.baseUrl).toBe("http://127.0.0.1:8080/proxy");
  });

  it("prefers BLOCKY_BEARER_TOKEN_FILE and still redacts the unused inline token", () => {
    const dir = mkdtempSync(join(tmpdir(), "blocky-bearer-"));
    const file = join(dir, "token");
    writeFileSync(file, "file_bearer_token_0099\n", { mode: 0o600 });
    const config = loadConfig(
      {
        ...base,
        BLOCKY_BEARER_TOKEN: BEARER,
        BLOCKY_BEARER_TOKEN_FILE: file,
      },
      [],
    );
    expect(config.authMode).toBe("bearer");
    expect(config.authorization).toBe("Bearer file_bearer_token_0099");
    expect(config.redactSecrets).toContain("file_bearer_token_0099");
    expect(config.redactSecrets).toContain(BEARER);
  });

  it("builds a Basic header and rejects bearer plus basic together", () => {
    const config = loadConfig(
      {
        ...base,
        BLOCKY_BASIC_USER: BASIC_USER,
        BLOCKY_BASIC_PASSWORD: BASIC_PASSWORD,
      },
      [],
    );
    expect(config.authMode).toBe("basic");
    expect(config.authorization).toBe(`Basic ${basicEncoded()}`);
    expect(config.redactSecrets).toEqual(
      expect.arrayContaining([
        BASIC_USER,
        BASIC_PASSWORD,
        `${BASIC_USER}:${BASIC_PASSWORD}`,
        basicEncoded(),
      ]),
    );
    expect(() =>
      loadConfig(
        {
          ...base,
          BLOCKY_BEARER_TOKEN: BEARER,
          BLOCKY_BASIC_USER: BASIC_USER,
          BLOCKY_BASIC_PASSWORD: BASIC_PASSWORD,
        },
        [],
      ),
    ).toThrow(/conflict/);
    expect(() => loadConfig({ ...base, BLOCKY_BASIC_USER: BASIC_USER }, [])).toThrow(/incomplete/);
  });
});
