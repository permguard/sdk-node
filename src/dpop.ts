// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// DPoP on the client's side (RFC 9449; `req1-iam-community.md` What a Plane checks): the proof a
// client signs with its credential's proof key for every request to a TLS listener, and for the token
// endpoint when it asks a token bound to that key.
//
// | Member       | Value                                                                              |
// | ------------ | ---------------------------------------------------------------------------------- |
// | `typ`        | `dpop+jwt`                                                                         |
// | `alg`        | `ES256`, `ES384`, `EdDSA` or `PS256`, the key's                                    |
// | `jwk`        | The proof key's public half: a certificate's own, or a key the credential made     |
// | `htm`        | The request's method; `POST` on gRPC                                               |
// | `htu`        | The URL called, without query; on gRPC `https://<host>:<port>/<service>/<method>`  |
// | `iat`, `jti` | Now, and 128 random bits                                                           |
// | `nonce`      | The one the connection was given, once it was given one                            |
// | `ath`        | The SHA-256 of the access token, beside a token; none at the token endpoint        |
//
// The header and the claims are written in the order of the specification's example, the JWK's
// `kty` first, so an Ed25519 proof is the DPoP vectors' to the byte.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type JsonWebKey,
  type KeyObject,
  randomBytes,
  sign,
  constants,
} from "node:crypto";
import { Refusal } from "./errors";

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

  /** The proof key of `key`, a certificate's or a given token's private key: EC P-256 or P-384, Ed25519 or RSA. */
  static of(key: KeyObject): ProofKey {
    const exported = createPublicKey(key).export({ format: "jwk" });
    switch (key.asymmetricKeyType) {
      case "ec": {
        const alg = exported.crv === "P-256" ? "ES256" : exported.crv === "P-384" ? "ES384" : undefined;
        if (alg === undefined) {
          throw new TypeError(`a proof is signed with EC P-256 or P-384, not ${exported.crv}`);
        }
        return ProofKey.with(key, alg, { kty: "EC", crv: exported.crv, x: exported.x, y: exported.y });
      }
      case "ed25519":
        return ProofKey.with(key, "EdDSA", { kty: "OKP", crv: "Ed25519", x: exported.x });
      case "rsa":
        return ProofKey.with(key, "PS256", { kty: "RSA", n: exported.n, e: exported.e });
      default:
        throw new TypeError(
          `a proof is signed with an EC P-256 or P-384, Ed25519 or RSA key, not ${key.asymmetricKeyType}`,
        );
    }
  }

  /**
   * The proof key of `pem`, an unencrypted PEM private key: EC P-256 or P-384, Ed25519 or RSA, refused
   * `usage` otherwise. Where the PEM comes from, a file, a vault or a hardware module's export, is the caller's.
   */
  static fromPem(pem: string | Buffer): ProofKey {
    let key: KeyObject;
    try {
      key = createPrivateKey(pem);
    } catch (error) {
      throw new Refusal("validation", Refusal.USAGE, `the proof key: not an unencrypted PEM private key: ${error instanceof Error ? error.message : String(error)}`);
    }
    try {
      return ProofKey.of(key);
    } catch (error) {
      throw new Refusal("validation", Refusal.USAGE, `the proof key: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  /** A new EC P-256 key, kept in memory only: the key a JWT credential binds its tokens to, or a credential of a package's own. */
  static generate(): ProofKey {
    return ProofKey.of(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
  }

  private static with(key: KeyObject, alg: ProofKey["alg"], jwk: JsonWebKey): ProofKey {
    const jkt = thumbprint(jwk);
    if (jkt === undefined) throw new TypeError("the key has no thumbprint");
    return new ProofKey(key, alg, jwk, jkt);
  }

  /**
   * A proof for one request of `method` to `url`, with the `token` it travels beside, when there is
   * one, and the `nonce` the connection was given, once it was given one.
   */
  proof(method: string, url: string, token: string | undefined, nonce: string | undefined): string {
    return this.proofWith(randomBytes(16).toString("base64url"), Math.floor(Date.now() / 1000), method, url, token, nonce);
  }

  /** The proof of `proof` with its `jti` and `iat` given: what the DPoP vectors fix. */
  proofWith(
    jti: string,
    iat: number,
    method: string,
    url: string,
    token: string | undefined,
    nonce: string | undefined,
  ): string {
    const target = new URL(url);
    target.search = "";
    target.hash = "";
    const header = { typ: "dpop+jwt", alg: this.alg, jwk: this.jwk };
    const payload: Record<string, unknown> = {
      jti,
      htm: method.toUpperCase(),
      htu: target.toString(),
      iat,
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

/** The members RFC 7638 computes the thumbprint of a key type on, in lexical order. */
const REQUIRED: Record<string, readonly string[]> = {
  EC: ["crv", "kty", "x", "y"],
  OKP: ["crv", "kty", "x"],
  RSA: ["e", "kty", "n"],
};

/**
 * The RFC 7638 thumbprint of `jwk`: its required members, in lexical order, with no spaces, any
 * other member left out. A key no proof carries, a symmetric one among them, has none.
 */
export function thumbprint(jwk: JsonWebKey): string | undefined {
  const required = typeof jwk.kty === "string" && Object.hasOwn(REQUIRED, jwk.kty) ? REQUIRED[jwk.kty] : undefined;
  if (required === undefined || required.some((name) => typeof jwk[name] !== "string")) return undefined;
  const members = required.map((name) => `${JSON.stringify(name)}:${JSON.stringify(jwk[name])}`);
  return createHash("sha256").update(`{${members.join(",")}}`).digest("base64url");
}

function encode(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}
