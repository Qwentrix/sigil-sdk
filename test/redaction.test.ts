/**
 * Unit tests for the DLP redaction pipeline (src/redaction.ts).
 * Mirrors sigil-py tests/test_redaction.py.
 */
import { describe, it, expect } from "vitest";
import {
  redact,
  redactArgs,
  redactSafe,
  argsHash,
  canonicalJson,
} from "../src/redaction.js";

describe("redact", () => {
  it("redacts an SSN", () => {
    expect(redact("my SSN is 123-45-6789")).toBe("my SSN is <PII:SSN>");
  });

  it("redacts an email", () => {
    expect(redact("contact alice@example.com please")).toBe("contact <PII:EMAIL> please");
  });

  it("redacts a US phone number", () => {
    expect(redact("call +1 (555) 123-4567 now")).toBe("call <PII:PHONE> now");
  });

  it("redacts a credit card number", () => {
    expect(redact("card 4111 1111 1111 1111")).toBe("card <PII:CC>");
    expect(redact("card 4111111111111111")).toBe("card <PII:CC>");
  });

  it("redacts an IPv4 address", () => {
    expect(redact("from 192.168.1.100 today")).toBe("from <PII:IP_ADDRESS> today");
  });

  it("redacts secrets (AWS key, bearer token, api key)", () => {
    expect(redact("key AKIAIOSFODNN7EXAMPLE end")).toBe("key <PII:SECRET> end");
    expect(redact("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345")).toContain(
      "<PII:SECRET>",
    );
    // Value has no 10-digit run, so PHONE (which runs earlier in the pipeline)
    // does not pre-empt the API-key classifier — mirrors sigil-py precedence.
    expect(redact("api_key=sk-abcDEF123ghiJKL456mno")).toBe("<PII:SECRET>");
  });

  it("recurses into nested objects and arrays", () => {
    const input = {
      user: { email: "bob@test.io", note: "clean" },
      items: ["ssn 987-65-4321", 42, { ip: "10.0.0.1" }],
    };
    const out = redact(input) as Record<string, unknown>;
    expect(out).toEqual({
      user: { email: "<PII:EMAIL>", note: "clean" },
      items: ["ssn <PII:SSN>", 42, { ip: "<PII:IP_ADDRESS>" }],
    });
  });

  it("passes non-string leaves through unchanged", () => {
    expect(redact(42)).toBe(42);
    expect(redact(true)).toBe(true);
    expect(redact(null)).toBe(null);
  });
});

describe("argsHash / canonicalJson", () => {
  it("hashes over the ORIGINAL (unredacted) args, not the redacted copy", () => {
    const original = { ssn: "123-45-6789" };
    const { redacted, argsHash: hash } = redactArgs(original);
    expect(redacted).toEqual({ ssn: "<PII:SSN>" });
    // The hash must match the original, not the redacted copy.
    expect(hash).toBe(argsHash(original));
    expect(hash).not.toBe(argsHash(redacted));
  });

  it("is key-order independent (canonical, sorted keys)", () => {
    expect(argsHash({ a: 1, b: 2 })).toBe(argsHash({ b: 2, a: 1 }));
    expect(canonicalJson({ b: 2, a: 1 })).toBe('{"a":1,"b":2}');
  });

  it("sorts nested object keys but preserves array order", () => {
    expect(canonicalJson({ z: [3, 1, 2], a: { y: 1, x: 2 } })).toBe(
      '{"a":{"x":2,"y":1},"z":[3,1,2]}',
    );
  });

  it("produces a stable lowercase hex SHA-256", () => {
    const h = argsHash({ query: "hello" });
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });

  it("does NOT drop a __proto__-keyed value (audit-evasion guard)", () => {
    // JSON.parse produces __proto__ as an OWN enumerable property.
    const input = JSON.parse('{"__proto__":"secret@x.io","a":1}') as Record<string, unknown>;
    // Canonical JSON must include the key (sorted before "a"), so args_hash covers it.
    expect(canonicalJson(input)).toBe('{"__proto__":"secret@x.io","a":1}');
    const { redacted } = redactArgs(input);
    // The value survives (as an own property, DLP-scrubbed) — not silently dropped.
    expect(Object.prototype.hasOwnProperty.call(redacted, "__proto__")).toBe(true);
    expect((redacted as Record<string, unknown>)["__proto__"]).toBe("<PII:EMAIL>");
  });
});

describe("redactSafe", () => {
  it("redacts normally on the happy path", () => {
    expect(redactSafe({ email: "x@y.com", n: 1 })).toEqual({ email: "<PII:EMAIL>", n: 1 });
  });
});
