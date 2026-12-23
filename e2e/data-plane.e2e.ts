// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// Against a real data plane: `scripts/e2e-server.sh` starts the Permguard PERMGUARD_CONTRACT pins,
// its data plane serving HTTP on TLS and gRPC on mutual TLS and deciding nothing without a token,
// with a ledger `e2e/policies` that permits `User:alice` to `read` (BUG-0077), and writes what
// these tests need to `e2e.json` in the directory it prints. Run with `E2E_DIR=<that directory>
// npm run test:e2e`.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Client, type ClientOptions, Credential, type EvaluateRequest, Refusal } from "../src";

interface Setup {
  http: string;
  grpc: string;
  platform: string;
  resource: string;
  ca: string;
  certificate: string;
  key: string;
}

function setup(): Setup {
  const dir = process.env.E2E_DIR;
  if (!dir) throw new Error("E2E_DIR names the directory scripts/e2e-server.sh printed");
  return JSON.parse(readFileSync(join(dir, "e2e.json"), "utf8")) as Setup;
}

function ask(id: string): EvaluateRequest {
  return {
    zone: "e2e",
    ledger: "policies",
    subject: { type: "User", id },
    resource: { type: "Document", id: "d" },
    action: { name: "read" },
  };
}

async function refusalCode(call: Promise<unknown>): Promise<string> {
  try {
    await call;
  } catch (error) {
    assert.ok(error instanceof Refusal, `expected a refusal, got ${error}`);
    return error.code;
  }
  assert.fail("expected a refusal, got an answer");
}

const world = setup();
const options = (credential?: Credential): ClientOptions => ({
  resource: world.resource,
  credential,
  caFile: world.ca,
  platformEndpoint: world.platform,
  expectIdentifier: true,
});
// The development volume's developer, `…/tenants/application/identity/developer`, whose certificate
// the Identity Source `local` vouches for, read from the environment as an application reads it.
const certificate = () => Credential.fromEnv({ PERMGUARD_CREDENTIAL_CERT: world.certificate, PERMGUARD_CREDENTIAL_KEY: world.key });

// With a certificate, over both listeners: a DPoP-bound token on the TLS one, a certificate-bound
// token on the mTLS one; a permit with its evidence, a deny, a batch, a refusal, a signed response
// and the discovery document (BUG-0077, BUG-0274).
for (const [name, endpoint] of [
  ["HTTP on TLS", world.http],
  ["gRPC on mutual TLS", world.grpc],
]) {
  test(`a certificate asks a real data plane over ${name}`, async () => {
    const client = new Client(endpoint, options(certificate()));
    try {
      const permit = await client.evaluate(ask("alice"));
      assert.equal(permit.decision, true, "alice reads");
      assert.ok(permit.context?.evidence?.status, "the decision's evidence");
      assert.equal((await client.evaluate(ask("bob"))).decision, false, "bob reads");

      const many = await client.evaluateMany({
        ...ask("alice"),
        evaluations: [{ subject: { type: "User", id: "alice" } }, { subject: { type: "User", id: "bob" } }],
      });
      assert.deepEqual(
        many.evaluations.map((item) => item.decision),
        [true, false],
        "the batch",
      );

      // A ledger named that the plane does not hold is refused as one the token does not reach:
      // the plane tells nothing of what exists outside a caller's scope.
      const missing = { ...ask("alice"), ledger: "nope" };
      assert.equal(await refusalCode(client.evaluate(missing)), "forbidden");

      // The tenant beside the zone: `application`, the zone's own, decides as when left out;
      // another tenant holds no such zone, so the request is refused, never decided.
      assert.ok((await client.evaluate({ ...ask("alice"), tenant: "application" })).decision);
      const elsewhere = { ...ask("alice"), tenant: "0198f2aa-0000-7000-8000-000000000077" };
      assert.equal(await refusalCode(client.evaluate(elsewhere)), "forbidden");

      // The caller is authenticated: a nonce asks for a signed response, and the plane signs it.
      const signed = await client.evaluate({ ...ask("alice"), requestNonce: "ZTJlLW5vbmNlLTE2LWJ5dGVz" });
      assert.ok(signed.attestation?.signature, "the plane's attestation");

      const configuration = await client.getConfiguration();
      assert.ok(configuration.version, "the version");
      assert.ok(configuration.stage, "the stage");
      assert.ok((configuration.limits.max_evaluations ?? 0) > 0, "the limits");
      assert.ok(configuration.responseSigning.state, "the response signing");
    } finally {
      client.close();
    }
  });
}

test("a JWT, which shows no certificate, never reaches the data plane's mutual-TLS listener", async () => {
  let asked = 0;
  const jwt = Credential.fromJwtProvider(() => {
    asked += 1;
    return "e30.e30.c2ln";
  });
  const overMtls = new Client(world.grpc, options(jwt));
  try {
    assert.equal(await refusalCode(overMtls.evaluate(ask("alice"))), Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED);
    assert.equal(asked, 0, "refused before a token is asked");
  } finally {
    overMtls.close();
  }
});

test("a real data plane decides nothing for a caller without a token", async () => {
  const client = new Client(world.http, options());
  try {
    assert.equal(await refusalCode(client.evaluate(ask("alice"))), "unauthenticated");
  } finally {
    client.close();
  }
});
