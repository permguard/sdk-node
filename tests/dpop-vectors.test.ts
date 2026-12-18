// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The DPoP vectors of Permguard's contracts, `tests/vectors/dpop.json`, a copy of the one of the
// commit PERMGUARD_CONTRACT names (`scripts/check-contract.sh` checks it), run whole: the keys load
// as the client's proof keys with their RFC 7638 thumbprints, every thumbprint, `ath` and `htu` is
// computed exactly, and for every proof the client builds the proof of the same key, request,
// token, `jti`, `iat` and nonce. An accepted proof's header and claims are the vector's, and its
// signature verifies with the key's public JWK; an Ed25519 proof is the vector's to the byte. The
// client signs only what it offers: an RSA key signs `PS256`, so a vector signed `RS256` is one it
// never produces, and its proof is asserted `PS256`. A refused proof differs from the client's at
// the member its check names, where the client decides that member; `htu.compare` is the Planes'
// comparison, which the client never makes.

import assert from "node:assert/strict";
import { constants, createHash, createPrivateKey, createPublicKey, type JsonWebKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { ProofKey, thumbprint } from "../src/dpop";
import { grpcUrl } from "../src/grpc-transport";
import { callUrl } from "../src/http-transport";
import { authorityBase } from "../src/platform";
import { tokenUrl } from "../src/token-source";

type Json = Record<string, unknown>;

interface Key {
  name: string;
  alg: string;
  test_key: boolean;
  private_jwk: JsonWebKey;
  public_jwk: JsonWebKey;
  thumbprint: string;
}

interface Proof {
  name: string;
  plane: string;
  key: string;
  public_url: string;
  path: string;
  request: { method: string; url: string };
  access_token: string | null;
  jkt: string | null;
  header: Json;
  claims: Json;
  proof: string;
  outcomes: { accepted: boolean; jkt?: string; code?: string; check?: string }[];
}

const vectors = JSON.parse(readFileSync(join(__dirname, "vectors", "dpop.json"), "utf8")) as {
  version: number;
  now: number;
  nonce: string;
  keys: Key[];
  thumbprints: { name: string; jwk: JsonWebKey; thumbprint: string | null }[];
  ath: { access_token: string; ath: string }[];
  htu: { url_of: { public_url: string; path: string; htu: string }[] };
  proofs: Proof[];
};

/** The vector key as the client's proof key. */
function proofKey(key: Key): ProofKey {
  return ProofKey.of(createPrivateKey({ key: key.private_jwk, format: "jwk" }));
}

/** `proof`'s header and claims, its signature verified with `jwk`, the vector key's public JWK. */
function verified(proof: string, jwk: JsonWebKey): { header: Json; claims: Json } {
  const [head, body, signature] = proof.split(".");
  const header = JSON.parse(Buffer.from(head, "base64url").toString("utf8")) as Json;
  const claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Json;
  const key = createPublicKey({ key: jwk, format: "jwk" });
  const data = Buffer.from(`${head}.${body}`);
  const bytes = Buffer.from(signature, "base64url");
  const ok = (() => {
    switch (header.alg) {
      case "ES256":
        return verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, bytes);
      case "ES384":
        return verify("sha384", data, { key, dsaEncoding: "ieee-p1363" }, bytes);
      case "EdDSA":
        return verify(null, data, key, bytes);
      case "PS256":
        return verify("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, bytes);
      case "RS256":
        return verify("sha256", data, { key, padding: constants.RSA_PKCS1_PADDING }, bytes);
      default:
        throw new Error(`no verifier for ${String(header.alg)}`);
    }
  })();
  assert.ok(ok, `the proof verifies with its key: ${proof}`);
  return { header, claims };
}

/**
 * The URL the client calls for `path` at `publicUrl`: a gRPC method over `grpcs://`, the token
 * endpoint at the Authority Plane's address, any other path at the Data Plane's HTTPS endpoint.
 */
function urlOf(publicUrl: string, path: string): string {
  if (path.startsWith("/permguard.")) return grpcUrl(new URL(publicUrl.replace(/^https:/, "grpcs:")), path);
  if (path === "/authority/v1/token") return tokenUrl(authorityBase(publicUrl));
  return callUrl(new URL(publicUrl), path).toString();
}

function count(map: Map<string, number>, name: string): void {
  map.set(name, (map.get(name) ?? 0) + 1);
}

test("dpop vectors: the keys load as proof keys with their thumbprints", () => {
  assert.equal(vectors.version, 1);
  const algorithms = new Map<string, number>();
  for (const key of vectors.keys) {
    assert.equal(key.test_key, true);
    const loaded = proofKey(key);
    assert.equal(loaded.alg, key.alg, key.name);
    assert.equal(JSON.stringify(loaded.jwk), JSON.stringify(key.public_jwk), key.name);
    assert.equal(loaded.jkt, key.thumbprint, key.name);
    count(algorithms, loaded.alg);
  }
  assert.deepEqual(Object.fromEntries(algorithms), { ES256: 1, ES384: 1, EdDSA: 1, PS256: 1 });
});

test("dpop vectors: thumbprints, ath and htu are computed exactly", () => {
  assert.equal(vectors.thumbprints.length, 7);
  for (const entry of vectors.thumbprints) {
    assert.equal(thumbprint(entry.jwk) ?? null, entry.thumbprint, entry.name);
  }
  assert.equal(vectors.ath.length, 3);
  for (const entry of vectors.ath) {
    assert.equal(createHash("sha256").update(entry.access_token).digest("base64url"), entry.ath);
  }
  assert.equal(vectors.htu.url_of.length, 5);
  for (const entry of vectors.htu.url_of) {
    assert.equal(urlOf(entry.public_url, entry.path), entry.htu, JSON.stringify(entry));
  }
});

/** The member a refusal's check names; `undefined` for a check the builder does not decide. */
function checked(check: string, header: Json, claims: Json): { value: unknown } | undefined {
  switch (check) {
    case "htm":
    case "htu":
    case "ath":
    case "jti":
    case "nonce":
      return { value: claims[check] };
    case "nonce_type":
      return { value: claims.nonce };
    case "typ":
    case "alg":
    case "jwk":
      return { value: header[check] };
    case "private_key":
      return { value: header.jwk };
    default:
      return undefined;
  }
}

test("dpop vectors: the proofs are the ones the client builds", () => {
  const keys = new Map(vectors.keys.map((key) => [key.name, key]));
  let accepted = 0;
  let refused = 0;
  let asserted = 0;
  let bytesEqual = 0;
  let notProduced = 0;
  const byAlgorithm = new Map<string, number>();
  for (const vector of vectors.proofs) {
    const { name } = vector;
    const entry = keys.get(vector.key)!;
    const alg = String(vector.header.alg);
    const key = proofKey(entry);
    const url = urlOf(vector.public_url, vector.path);
    assert.equal(url, vector.request.url, name);
    const token = vector.access_token ?? undefined;
    assert.equal(token !== undefined, vector.plane === "data-plane", `${name}: a token with a Data Plane's request only`);
    const claims = vector.claims;
    const jti = typeof claims.jti === "string" ? claims.jti : "a-jti-of-the-client";
    const iat = typeof claims.iat === "number" ? claims.iat : vectors.now;
    const built = key.proofWith(jti, iat, vector.request.method, url, token, vectors.nonce);
    const { header, claims: written } = verified(built, entry.public_jwk);
    assert.equal(header.typ, "dpop+jwt", name);
    assert.deepEqual(header.jwk, entry.public_jwk, name);
    assert.equal(thumbprint(header.jwk as JsonWebKey), entry.thumbprint, name);
    assert.equal(written.htm, vector.request.method, name);
    assert.equal(written.htu, vector.request.url, name);
    assert.equal(written.nonce, vectors.nonce, name);
    assert.equal(written.ath, token === undefined ? undefined : createHash("sha256").update(token).digest("base64url"), name);
    const outcome = vector.outcomes[0];
    if (alg === "RS256") {
      // An algorithm the client does not offer: given the RSA key, it signs `PS256`, never `RS256`.
      assert.equal(header.alg, "PS256", name);
      assert.equal(key.alg, "PS256", name);
      assert.notEqual(built, vector.proof, name);
      assert.deepEqual(verified(vector.proof, entry.public_jwk).header, vector.header, name);
      notProduced += 1;
    } else if (outcome.accepted) {
      accepted += 1;
      count(byAlgorithm, alg);
      assert.equal(outcome.jkt, entry.thumbprint, name);
      if (vector.jkt !== null) assert.equal(vector.jkt, key.jkt, name);
      assert.deepEqual(header, vector.header, name);
      // The vector's own proof verifies with the key too, and decodes to its header.
      assert.deepEqual(verified(vector.proof, entry.public_jwk).header, vector.header, name);
      if (written.htu === claims.htu) {
        assert.deepEqual(written, claims, name);
        if (alg === "EdDSA") {
          assert.equal(built, vector.proof, `${name}: the same bytes`);
          bytesEqual += 1;
        }
      } else {
        // A client that sent the query, the fragment or another case: the client sends the URL it
        // calls, which the Planes compare the same.
        assert.deepEqual(written, { ...claims, htu: vector.request.url }, name);
      }
      // A replay: the client's next proof of the same request carries a new `jti`.
      if (vector.outcomes.length > 1) {
        const again = verified(key.proof(vector.request.method, url, token, vectors.nonce), entry.public_jwk).claims;
        const next = verified(key.proof(vector.request.method, url, token, vectors.nonce), entry.public_jwk).claims;
        assert.notEqual(again.jti, next.jti, name);
        assert.equal(vector.outcomes[1].check, "jti_replayed");
        asserted += 1;
      }
    } else {
      refused += 1;
      const check = String(outcome.check);
      const member = checked(check, header, written);
      if (check === "signature") {
        // Signed with another key type's algorithm, or altered after signing: the client's proof
        // is signed under its key's algorithm and verifies.
        assert.notEqual(vector.header.alg, "none", name);
        assert.equal(header.alg, key.alg, name);
        asserted += 1;
      } else if (check === "jkt") {
        // Proved with another key than the token's: the client proves the key it holds.
        assert.notEqual(vector.jkt, entry.thumbprint, name);
        assert.equal(key.jkt, entry.thumbprint, name);
        asserted += 1;
      } else if (member !== undefined) {
        const theirs = checked(check, vector.header, claims)!;
        assert.notDeepEqual(member.value, theirs.value, `${name}: the client writes ${check} otherwise`);
        assert.notEqual(member.value, undefined, `${name}: the client writes ${check}`);
        if (check === "private_key") assert.equal("d" in (member.value as Json), false, name);
        if (check === "nonce_type") assert.equal(typeof member.value, "string", name);
        asserted += 1;
      } else if (check === "iat" && typeof claims.iat !== "number") {
        // An `iat` that is not a number: the client writes the time as one.
        assert.ok(Number.isInteger(written.iat), name);
        asserted += 1;
      } else {
        // An `iat` outside the window: the client's clock decides it, not the builder.
        assert.equal(check, "iat", name);
      }
    }
  }
  assert.deepEqual([accepted, refused, notProduced], [10, 27, 1]);
  assert.equal(bytesEqual, 2);
  // The replay, and every refusal but the two of an `iat` outside the window.
  assert.equal(asserted, 1 + 25);
  assert.deepEqual(Object.fromEntries(byAlgorithm), { ES256: 6, ES384: 1, EdDSA: 2, PS256: 1 });
});
