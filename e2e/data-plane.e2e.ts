// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// Against a real data plane: `scripts/e2e-server.sh` starts the Permguard PERMGUARD_CONTRACT pins
// twice, its Planes over TLS and over mutual TLS, each deciding nothing without a token and serving
// a ledger `e2e/policies` that permits `User:alice` to `read` (BUG-0077), and writes what these
// tests need to `e2e.json` in the directory it prints. Run with `E2E_DIR=<that directory>
// npm run test:e2e`.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Client, type ClientOptions, Credential, type EvaluateRequest, Refusal } from "../src";

interface Server {
  endpoint: string;
  platform: string;
  ca: string;
  certificate: string;
  key: string;
}

interface Setup {
  resource: string;
  tls: Server;
  mtls: Server;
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
const options = (server: Server, credential?: Credential): ClientOptions => ({
  resource: world.resource,
  credential,
  caFile: server.ca,
  platformEndpoint: server.platform,
  expectIdentifier: true,
});
// The server's development developer, `…/platform/identity-pool/default/identity/developer`, whose certificate
// the Identity Source `local` vouches for, read from the environment as an application reads it.
const certificate = (server: Server) =>
  Credential.fromEnv({ PERMGUARD_CREDENTIAL_CERT: server.certificate, PERMGUARD_CREDENTIAL_KEY: server.key });

// With a certificate, over both servers: a DPoP-bound token on the TLS one, a certificate-bound
// token on the mTLS one; a permit with its evidence, a deny, a batch, a refusal, a signed response
// and the discovery document (BUG-0077, BUG-0274).
for (const [name, server] of [
  ["HTTP on TLS", world.tls],
  ["gRPC on mutual TLS", world.mtls],
] as const) {
  test(`a certificate asks a real data plane over ${name}`, async () => {
    const client = new Client(server.endpoint, options(server, certificate(server)));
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

      // A ledger this plane does not mirror, asked with a token that covers the tenant, is not
      // found: `ledger_not_served`, never a `forbidden` that reads as a missing permission.
      const missing = { ...ask("alice"), ledger: "nope" };
      assert.equal(await refusalCode(client.evaluate(missing)), "ledger_not_served");

      // The tenant beside the zone: `platform`, the zone's own, decides as when left out;
      // another tenant, an Account ID, lies outside the token's selector, so the request is
      // refused, never decided.
      assert.ok((await client.evaluate({ ...ask("alice"), tenant: "platform" })).decision);
      const elsewhere = { ...ask("alice"), tenant: "2000000000000077" };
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
  const overMtls = new Client(world.mtls.endpoint, options(world.mtls, jwt));
  try {
    assert.equal(await refusalCode(overMtls.evaluate(ask("alice"))), Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED);
    assert.equal(asked, 0, "refused before a token is asked");
  } finally {
    overMtls.close();
  }
});

test("a real data plane decides nothing for a caller without a token", async () => {
  const client = new Client(world.tls.endpoint, options(world.tls));
  try {
    assert.equal(await refusalCode(client.evaluate(ask("alice"))), "unauthenticated");
  } finally {
    client.close();
  }
});
