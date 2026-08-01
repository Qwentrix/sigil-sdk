/**
 * DPoP (RFC 9449) proof generation for the MCP token-exchange helper.
 *
 * A per-client ES256 (P-256) keypair via node:crypto (no external dep). Its RFC 7638 JWK
 * thumbprint is the cnf.jkt the server binds; the same key signs the token-request proof and
 * every per-request proof, so all DPoP tokens from one client share a stable jkt. Signing is
 * synchronous (node:crypto), so proof() is sync. Keys are ephemeral per process.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";

function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

export interface DpopJwk {
  crv: "P-256";
  kty: "EC";
  x: string;
  y: string;
}

/** base64url(SHA-256(access_token)) — the DPoP 'ath' binding for resource requests. */
export function athFor(accessToken: string): string {
  return createHash("sha256").update(accessToken).digest().toString("base64url");
}

export class DpopKey {
  private readonly privateKey: KeyObject;
  readonly jwk: DpopJwk;
  readonly thumbprint: string;

  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = privateKey;
    const j = publicKey.export({ format: "jwk" }) as { crv: string; kty: string; x: string; y: string };
    this.jwk = { crv: "P-256", kty: "EC", x: j.x, y: j.y };
    // RFC 7638 thumbprint: SHA-256 over the required members in lexicographic order.
    const canon = JSON.stringify({ crv: "P-256", kty: "EC", x: j.x, y: j.y });
    this.thumbprint = b64url(createHash("sha256").update(canon).digest());
  }

  proof(htu: string, htm = "POST", ath?: string, nowSec?: number): string {
    const iat = Math.floor(nowSec ?? Date.now() / 1000);
    const header = { typ: "dpop+jwt", alg: "ES256", jwk: this.jwk };
    const payload: Record<string, unknown> = { htu, htm, iat, jti: b64url(randomBytes(16)) };
    if (ath !== undefined) payload["ath"] = ath;
    const signingInput = `${b64url(Buffer.from(JSON.stringify(header)))}.${b64url(
      Buffer.from(JSON.stringify(payload)),
    )}`;
    const sig = sign("sha256", Buffer.from(signingInput), {
      key: this.privateKey,
      dsaEncoding: "ieee-p1363", // raw r||s, the JWS ES256 encoding (not DER)
    });
    return `${signingInput}.${b64url(sig)}`;
  }
}
