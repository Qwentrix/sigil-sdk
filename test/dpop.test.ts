import { describe, it, expect } from "vitest";
import { createPublicKey, verify } from "node:crypto";
import { DpopKey, athFor } from "../src/dpop.js";

function parts(jwt: string) {
  const [h, p, sig] = jwt.split(".");
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString()),
    payload: JSON.parse(Buffer.from(p, "base64url").toString()),
    sig: Buffer.from(sig, "base64url"),
    signingInput: `${h}.${p}`,
  };
}

describe("DpopKey", () => {
  it("builds a dpop+jwt proof with the right header and claims", () => {
    const key = new DpopKey();
    const { header, payload, sig } = parts(key.proof("https://sigil.example/oauth/token", "POST", undefined, 1000));
    expect(header.typ).toBe("dpop+jwt");
    expect(header.alg).toBe("ES256");
    expect(header.jwk.crv).toBe("P-256");
    expect(header.jwk.kty).toBe("EC");
    expect(payload.htu).toBe("https://sigil.example/oauth/token");
    expect(payload.htm).toBe("POST");
    expect(payload.iat).toBe(1000);
    expect(payload.jti).toBeTruthy();
    expect(payload.ath).toBeUndefined();
    expect(sig.length).toBe(64); // ES256 raw r||s
  });

  it("includes ath for resource-request proofs", () => {
    const key = new DpopKey();
    const { payload } = parts(key.proof("https://gw/mcp", "GET", athFor("the-token"), 1));
    expect(payload.htm).toBe("GET");
    expect(payload.ath).toBe(athFor("the-token"));
  });

  it("produces a signature that verifies against the embedded jwk", () => {
    const key = new DpopKey();
    const proof = key.proof("https://sigil.example/oauth/token", "POST", undefined, 5);
    const { header, sig, signingInput } = parts(proof);
    const pub = createPublicKey({ key: header.jwk, format: "jwk" });
    const ok = verify("sha256", Buffer.from(signingInput), { key: pub, dsaEncoding: "ieee-p1363" }, sig);
    expect(ok).toBe(true);
  });

  it("has a stable url-safe thumbprint", () => {
    const key = new DpopKey();
    expect(key.thumbprint).toBe(key.thumbprint);
    expect(key.thumbprint).not.toMatch(/[+/=]/);
  });
});
