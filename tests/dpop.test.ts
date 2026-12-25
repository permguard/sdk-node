// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import { ProofKey, thumbprint } from "../src/dpop";
import { checkProof } from "./support";

test("a key's thumbprint is RFC 7638's", () => {
  // RFC 7638, section 3.1.
  const jwk = {
    e: "AQAB",
    kty: "RSA",
    n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
  };
  assert.equal(thumbprint(jwk), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
});

test("a proof is signed with the certificate's own key, of every algorithm a Plane accepts", () => {
  const keys = [
    ["ES256", generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey],
    ["ES384", generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey],
    ["EdDSA", generateKeyPairSync("ed25519").privateKey],
    ["PS256", generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey],
  ] as const;
  const url = "https://dp-01.billing.acme.internal:7443/access/v1/evaluation";
  for (const [alg, key] of keys) {
    const proofKey = ProofKey.of(key);
    assert.equal(proofKey.alg, alg);
    const proof = proofKey.proof("post", `${url}?ignored=1#and-this`, "the-token", "the-nonce");
    assert.deepEqual(checkProof(proof, { method: "POST", url, token: "the-token", nonce: "the-nonce" }), { jkt: proofKey.jkt }, alg);
    // At the token endpoint: no token, so no `ath`, and no nonce until one is given.
    assert.deepEqual(checkProof(proofKey.proof("POST", url, undefined, undefined), { method: "POST", url }), { jkt: proofKey.jkt }, alg);
  }
  assert.throws(() => ProofKey.of(generateKeyPairSync("ec", { namedCurve: "secp256k1" }).privateKey), /P-256 or P-384/);
});
