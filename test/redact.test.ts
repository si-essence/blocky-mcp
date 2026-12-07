import { describe, expect, it } from "vitest";
import { createSecretScope, redact, redactUnknown, REDACTED } from "../src/redact.js";
import { BASIC_PASSWORD, BASIC_USER, BEARER, basicEncoded } from "./harness.js";

describe("credential redaction", () => {
  it("masks bearer exact, percent-encoded, and JSON-escaped forms, plus URL userinfo", () => {
    const scope = createSecretScope([BEARER]);
    const escaped = JSON.stringify(BEARER).slice(1, -1);
    const text = `exact ${BEARER} enc ${encodeURIComponent(BEARER)} json ${escaped} user https://user:${encodeURIComponent(BEARER)}@blocky.example/api header authorization: Bearer ${BEARER}`;
    const shown = redact(text, scope.maskable);
    expect(shown).not.toContain(BEARER);
    expect(shown).not.toContain(encodeURIComponent(BEARER));
    expect(shown).not.toContain(escaped);
    expect(shown).toContain(`${REDACTED}@`);
    expect(shown).toContain("authorization: Bearer [redacted]");
  });

  it("masks basic user, password, user:password, and the base64 form", () => {
    const encoded = basicEncoded();
    const pair = `${BASIC_USER}:${BASIC_PASSWORD}`;
    const scope = createSecretScope([BASIC_USER, BASIC_PASSWORD, pair, encoded]);
    const payload = {
      authorization: `Basic ${encoded}`,
      note: `password ${BASIC_PASSWORD} user ${BASIC_USER}`,
      link: `https://${BASIC_USER}:${BASIC_PASSWORD}@127.0.0.1/api`,
      errors: [`proxy said ${encoded}`],
    };
    const shown = JSON.stringify(redactUnknown(payload, scope));
    expect(shown).not.toContain(BASIC_USER);
    expect(shown).not.toContain(BASIC_PASSWORD);
    expect(shown).not.toContain(encoded);
    expect(shown).not.toContain(encodeURIComponent(BASIC_PASSWORD));
    expect(shown).toContain(REDACTED);
  });
});
