// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// DPoP on the client's side (RFC 9449; `req1-iam-community.md` What a Plane checks): the proof a
// client signs with its attestation's key for every request to a TLS listener, and for the token
// endpoint when it asks a token bound to that key.
//
// | Member       | Value                                                                              |
// | ------------ | ---------------------------------------------------------------------------------- |
// | `typ`        | `dpop+jwt`                                                                         |
// | `alg`        | `ES256`, `ES384`, `EdDSA` or `PS256`, the key's                                    |
// | `jwk`        | The key's public half, the one its certificate carries                             |
// | `htm`        | The request's method; `POST` on gRPC                                               |
// | `htu`        | The URL called, without query; on gRPC `https://<host>:<port>/<service>/<method>`  |
// | `iat`, `jti` | Now, and 128 random bits                                                           |
// | `nonce`      | The one the connection was given, once it was given one                            |
// | `ath`        | The SHA-256 of the access token, beside a token; none at the token endpoint        |

import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  type JsonWebKey,
  type KeyObject,
  randomBytes,
  sign,
  constants,
} from "node:crypto";

/** The key a proof is signed with, and the thumbprint a token bound to it names (`cnf.jkt`). */
export class ProofKey {
  private constructor(
    private readonly key: KeyObject,
    readonly alg: "ES256" | "ES384" | "EdDSA" | "PS256",
    /** The public half, as JWK members, only those its thumbprint is computed on. */
    readonly jwk: JsonWebKey,
    /** Its RFC 7638 thumbprint: what `cnf.jkt` names. */
    readonly jkt: string,
  ) {}

  /** The proof key of `key`, an attestation's private key: EC P-256 or P-384, Ed25519 or RSA. */
  static of(key: KeyObject): ProofKey {
    const exported = createPublicKey(key).export({ format: "jwk" });
    switch (key.asymmetricKeyType) {
      case "ec": {
        const alg = exported.crv === "P-256" ? "ES256" : exported.crv === "P-384" ? "ES384" : undefined;
        if (alg === undefined) {
          throw new TypeError(`a proof is signed with EC P-256 or P-384, not ${exported.crv}`);
        }
        return ProofKey.with(key, alg, { crv: exported.crv, kty: "EC", x: exported.x, y: exported.y });
      }
      case "ed25519":
        return ProofKey.with(key, "EdDSA", { crv: "Ed25519", kty: "OKP", x: exported.x });
      case "rsa":
        return ProofKey.with(key, "PS256", { e: exported.e, kty: "RSA", n: exported.n });
      default:
        throw new TypeError(
          `a proof is signed with an EC P-256 or P-384, Ed25519 or RSA key, not ${key.asymmetricKeyType}`,
        );
    }
  }

  /** A new EC P-256 key, kept in memory only: the key an access key's tokens are bound to. */
  static generate(): ProofKey {
    return ProofKey.of(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
  }

  private static with(key: KeyObject, alg: ProofKey["alg"], jwk: JsonWebKey): ProofKey {
    return new ProofKey(key, alg, jwk, thumbprint(jwk));
  }

  /**
   * A proof for one request of `method` to `url`, with the `token` it travels beside, when there is
   * one, and the `nonce` the connection was given, once it was given one.
   */
  proof(method: string, url: string, token: string | undefined, nonce: string | undefined): string {
    const target = new URL(url);
    target.search = "";
    target.hash = "";
    const header = { typ: "dpop+jwt", alg: this.alg, jwk: this.jwk };
    const payload: Record<string, unknown> = {
      jti: randomBytes(16).toString("base64url"),
      htm: method.toUpperCase(),
      htu: target.toString(),
      iat: Math.floor(Date.now() / 1000),
    };
    if (nonce !== undefined) payload.nonce = nonce;
    if (token !== undefined) payload.ath = createHash("sha256").update(token).digest("base64url");
    const input = `${encode(header)}.${encode(payload)}`;
    return `${input}.${this.sign(Buffer.from(input)).toString("base64url")}`;
  }

  private sign(data: Buffer): Buffer {
    switch (this.alg) {
      case "ES256":
        return sign("sha256", data, { key: this.key, dsaEncoding: "ieee-p1363" });
      case "ES384":
        return sign("sha384", data, { key: this.key, dsaEncoding: "ieee-p1363" });
      case "EdDSA":
        return sign(null, data, this.key);
      case "PS256":
        return sign("sha256", data, {
          key: this.key,
          padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength: 32,
        });
    }
  }
}

/** The RFC 7638 thumbprint of `jwk`: its required members, in lexical order, with no spaces. */
export function thumbprint(jwk: JsonWebKey): string {
  const members = Object.keys(jwk)
    .sort()
    .map((name) => `${JSON.stringify(name)}:${JSON.stringify(jwk[name])}`);
  return createHash("sha256").update(`{${members.join(",")}}`).digest("base64url");
}

function encode(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}
