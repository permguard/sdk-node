// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The client's credential, its tokens and the way they travel (`req1-iam-community.md` SDKs, Token
// profiles, Accept or refuse, Exchange a credential for a token, Present the JWT at `/token`,
// Platform Plane; D31): the client asks its credential the certificate it shows, the key its
// proofs are signed with and a token of the listener's profile, against the Platform, Authority and
// data planes of `support.ts`, which check what they receive as the real ones do.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { chmodSync, copyFileSync, symlinkSync, writeFileSync } from "node:fs";
import * as net from "node:net";
import { join } from "node:path";
import test, { mock } from "node:test";
import * as tls from "node:tls";
import { inspect, promisify } from "node:util";
import { Certificate, Client, Credential, type EvaluateRequest, ProofKey, Refusal, Token, type TokenRequest } from "../src";
import { defaultAuthorities } from "../src/client";
import { authorityOf } from "../src/platform";
import {
  type AuthorityQuirks,
  authorityPlane,
  BILLING,
  claims,
  DATA_PLANE,
  dataPlane,
  grpcDataPlane,
  json,
  jwtOf,
  ORDERS,
  Pki,
  platformDocument,
  serve,
  workloadApi,
} from "./support";

const pki = new Pki();
const orders = pki.issue("orders", `URI:${ORDERS}`);
const localhost = pki.issue("localhost", "DNS:localhost", { usage: "serverAuth" });
const ask: EvaluateRequest = { zone: "acme", ledger: "main", subject: { type: "User", id: "alice" }, action: { name: "read" } };
const encoded = (body: object) => Buffer.from(JSON.stringify(body)).toString("base64url");
/** An access token as the Authority Plane issues one; its signature is the Planes' to check. */
const accessToken = (body: object) => `${encoded({ alg: "EdDSA", typ: "at+jwt" })}.${encoded(body)}.c2ln`;

/** A Platform Plane naming an Authority Plane with `quirks`; both closed by `close`. */
async function platform(quirks: AuthorityQuirks = {}) {
  const authority = await authorityPlane(pki, quirks);
  const served = await serve(pki, localhost, "tls", (_request, _body, response) => json(response, 200, platformDocument(authority.url)));
  return {
    endpoint: served.url,
    authority,
    close: async () => {
      await served.close();
      await authority.close();
    },
  };
}

let files = 0;
/** A file of the test's, readable by its owner only. */
function privateFile(name: string, content: string, mode = 0o600): string {
  const path = pki.path(`${name}-${(files += 1)}`);
  writeFileSync(path, content, { mode });
  chmodSync(path, mode);
  return path;
}

/** A DPoP token given with its proof key, read from its PEM as a caller does, for the data plane unless `claims` say otherwise. */
function given(extra: object = {}) {
  const pem = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const key = ProofKey.fromPem(pem);
  const jkt = key.jkt;
  const token = accessToken({ aud: DATA_PLANE, exp: Math.floor(Date.now() / 1000) + 600, cnf: { jkt }, ...extra });
  return { token, key, pem, jkt, credential: Credential.fromToken(token, { key }) };
}

async function refusal(call: Promise<unknown>): Promise<Refusal> {
  try {
    await call;
  } catch (error) {
    assert.ok(error instanceof Refusal, `a refusal, not ${error}`);
    return error;
  }
  assert.fail("a refusal, not an answer");
}

function usage(make: () => unknown, ...says: string[]): void {
  assert.throws(make, (error: unknown) => {
    assert.ok(error instanceof Refusal, String(error));
    assert.equal(error.code, Refusal.USAGE);
    for (const said of says) assert.ok(error.message.includes(said), error.message);
    return true;
  });
}

test("sec_017_a_certificate_asks_the_token_of_the_listeners_profile: DPoP toward TLS, the certificate toward mTLS", async () => {
  const world = await platform();
  const credential = Credential.fromFiles({ cert: orders.cert, key: orders.key });
  const tlsPlane = await dataPlane(pki, "tls");
  const mtlsPlane = await dataPlane(pki, "mtls");
  const overTls = new Client(tlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  const overMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    assert.equal((await overTls.evaluate(ask)).decision, true);
    assert.equal((await overTls.evaluate(ask)).decision, true);
    assert.equal((await overMtls.evaluate(ask)).decision, true);

    const [dpop, bound] = world.authority.issued;
    assert.equal(dpop.clientId, ORDERS, "the SAN URI is the client_id");
    assert.equal(dpop.proof, true);
    assert.equal(dpop.tokenType, "DPoP");
    assert.ok((claims(dpop.token).cnf as Record<string, string>).jkt);
    assert.equal(bound.proof, false);
    assert.equal(bound.tokenType, "Bearer");
    assert.equal((claims(bound.token).cnf as Record<string, string>)["x5t#S256"], bound.certificate);

    assert.deepEqual(tlsPlane.admitted.map((call) => call.profile), ["dpop", "dpop"]);
    // The first proof of a connection carries no nonce: refused once, signed again with it, and
    // the connection's next call carries it from the first.
    assert.deepEqual(tlsPlane.refusals, ["nonce"]);
    assert.equal(tlsPlane.admitted[0].connection, tlsPlane.admitted[1].connection, "one connection, its nonce kept");
    assert.deepEqual(mtlsPlane.admitted.map((call) => [call.profile, call.certificate]), [["certificate", bound.certificate]]);
  } finally {
    overTls.close();
    overMtls.close();
    await tlsPlane.close();
    await mtlsPlane.close();
    await world.close();
  }
});

test("sec_017_over_grpc: DPoP metadata with the nonce retry toward TLS, the certificate's token toward mTLS", async () => {
  const world = await platform();
  const credential = Credential.fromFiles({ cert: orders.cert, key: orders.key });
  const tlsPlane = await grpcDataPlane(pki, "tls");
  const mtlsPlane = await grpcDataPlane(pki, "mtls");
  const overTls = new Client(tlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  const overMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    assert.equal((await overTls.evaluate(ask)).decision, true);
    assert.equal((await overTls.evaluate(ask)).decision, true);
    assert.equal((await overMtls.evaluate(ask)).decision, true);
    assert.deepEqual(tlsPlane.admitted.map((call) => call.profile), ["dpop", "dpop"]);
    assert.deepEqual(tlsPlane.refusals, ["nonce"], "one nonce retry, then the channel keeps it");
    assert.deepEqual(mtlsPlane.admitted.map((call) => call.profile), ["certificate"]);
  } finally {
    overTls.close();
    overMtls.close();
    await tlsPlane.close();
    await mtlsPlane.close();
    await world.close();
  }
});

test("from the environment: the one credential the variables name, none or more than one refused naming them", () => {
  const chain = privateFile("chain.pem", pki.ca, 0o644);
  const jwt = privateFile("billing.jwt", jwtOf({ sub: "pipeline/billing" }));
  assert.match(inspect(Credential.fromEnv({ PERMGUARD_CREDENTIAL_CERT: orders.cert, PERMGUARD_CREDENTIAL_KEY: orders.key })), /cert: .*orders\.pem/);
  assert.match(inspect(Credential.fromEnv({ PERMGUARD_CREDENTIAL_CERT: orders.cert, PERMGUARD_CREDENTIAL_KEY: orders.key, PERMGUARD_CREDENTIAL_CHAIN: chain })), /cert:/);
  assert.match(
    inspect(Credential.fromEnv({ PERMGUARD_CREDENTIAL_SPIFFE_SOCKET: "unix:///run/spire/agent.sock", PERMGUARD_CREDENTIAL_SPIFFE_ID: "spiffe://acme.com/ns/checkout/sa/checkout" })),
    /spiffe: unix:\/\/\/run\/spire\/agent\.sock/,
  );
  assert.equal(inspect(Credential.fromEnv({ PERMGUARD_CREDENTIAL_JWT_FILE: jwt })), `Credential { jwt: file ${jwt} }`);

  const every = [
    "PERMGUARD_CREDENTIAL_CERT",
    "PERMGUARD_CREDENTIAL_KEY",
    "PERMGUARD_CREDENTIAL_CHAIN",
    "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET",
    "PERMGUARD_CREDENTIAL_SPIFFE_ID",
    "PERMGUARD_CREDENTIAL_JWT_FILE",
    "SPIFFE_ENDPOINT_SOCKET alone names none",
  ];
  usage(() => Credential.fromEnv({}), ...every);
  // The Workload API's own variable never names the credential, nor do the variables of before.
  usage(() => Credential.fromEnv({ SPIFFE_ENDPOINT_SOCKET: "unix:///run/spire/agent.sock" }), ...every);
  usage(() => Credential.fromEnv({ PERMGUARD_TLS_CERT_FILE: orders.cert, PERMGUARD_TLS_KEY_FILE: orders.key }), "names no credential");
  usage(
    () => Credential.fromEnv({ PERMGUARD_CREDENTIAL_CERT: orders.cert, PERMGUARD_CREDENTIAL_KEY: orders.key, PERMGUARD_CREDENTIAL_JWT_FILE: jwt }),
    "more than one credential (PERMGUARD_CREDENTIAL_CERT, PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_JWT_FILE)",
  );
  usage(
    () => Credential.fromEnv({ PERMGUARD_CREDENTIAL_SPIFFE_SOCKET: "unix:///s", PERMGUARD_CREDENTIAL_JWT_FILE: jwt }),
    "more than one credential (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, PERMGUARD_CREDENTIAL_JWT_FILE)",
  );
  usage(() => Credential.fromEnv({ PERMGUARD_CREDENTIAL_CERT: orders.cert }), "both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY");
  usage(() => Credential.fromEnv({ PERMGUARD_CREDENTIAL_CHAIN: chain }), "both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY");
  usage(() => Credential.fromEnv({ PERMGUARD_CREDENTIAL_SPIFFE_ID: "spiffe://acme.com/x" }), "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET", "PERMGUARD_CREDENTIAL_SPIFFE_ID alone names none");
  usage(() => Credential.fromEnv({ PERMGUARD_CREDENTIAL_SPIFFE_SOCKET: "relative.sock" }), "unix:// or tcp://");
});

test("a client proves who it is with one credential, over TLS only, toward the data plane it names", () => {
  const credential = Credential.fromFiles({ cert: orders.cert, key: orders.key });
  usage(() => new Client("http://localhost:7443", { resource: DATA_PLANE, credential }), "TLS");
  usage(() => new Client("grpc://localhost:7443", { resource: DATA_PLANE, credential }), "TLS");
  usage(() => new Client("https://localhost:7443", { credential }), "resource");
  // The resource is a data plane's identifier, in its canonical form.
  usage(() => new Client("https://localhost:7443", { resource: "permguard://acme.com/global/eu-west-1/platform/control-plane/billing", credential }));
  assert.throws(() => new Client("https://localhost:7443", { resource: "permguard://ACME.com/global/eu-west-1/platform/data-plane/billing-dp-01", credential }), (error: unknown) => {
    assert.ok(error instanceof Refusal);
    assert.equal(error.code, "invalid_argument");
    return true;
  });
  // The Platform Plane is read over verified TLS only.
  usage(() => new Client("https://localhost:7443", { resource: DATA_PLANE, credential, platformEndpoint: "http://platform.acme.test:11443" }));
  // D-G6.s-10: the same words in the six SDKs.
  assert.throws(
    () => new Client("https://localhost:7443", { resource: DATA_PLANE, credential, platformEndpoint: "https://p.acme.com/platform" }),
    (error: unknown) => {
      assert.ok(error instanceof Refusal);
      assert.deepEqual(
        [error.errorClass, error.code, error.message],
        ["validation", "usage", `usage: the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not "https://p.acme.com/platform"`],
      );
      return true;
    },
  );
  // A credential answers the three questions.
  usage(() => new Client("https://localhost:7443", { resource: DATA_PLANE, credential: { token: "x" } as unknown as Credential }), "`Credential`");
});

test("a private key or a JWT others can read is refused, as the CLI refuses it (SEC-015)", { skip: process.platform === "win32" ? "owner and mode are POSIX" : false }, async () => {
  const open = privateFile("open.key", "", 0o600);
  copyFileSync(orders.key, open);
  chmodSync(open, 0o644);
  // The files are read when the credential is made: refused then.
  usage(() => Credential.fromFiles({ cert: orders.cert, key: open }), `the private key ${open}: may be read by others than its owner: chmod 600 it`);
  const jwt = privateFile("open.jwt", jwtOf({ sub: "pipeline/billing" }), 0o644);
  usage(() => Credential.fromJwtFile(jwt), `the JWT file ${jwt}: may be read by others than its owner: chmod 600 it`);
  const linked = pki.path(`linked-${(files += 1)}.jwt`);
  symlinkSync(privateFile("billing.jwt", jwtOf({ sub: "pipeline/billing" })), linked);
  usage(() => Credential.fromJwtFile(linked), "is a link: name the file itself");
});

test("no secret is ever printed: a credential, a token and a client holding one show none", async () => {
  const world = await platform();
  const plane = await dataPlane(pki, "tls");
  const jwt = jwtOf({ sub: "pipeline/billing", jti: "printed" });
  const credential = Credential.fromJwtFile(privateFile("billing.jwt", jwt));
  const client = new Client(plane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    await client.evaluate(ask);
    const issued = world.authority.issued[0].token;
    const held = new Token(issued, "DPoP", new Date(), "jkt");
    for (const shown of [inspect(credential, { depth: 20 }), JSON.stringify(credential), inspect(client, { depth: 20 }), inspect(held), JSON.stringify(held), String(held)]) {
      assert.ok(!shown.includes(jwt), "the JWT");
      assert.ok(!shown.includes(issued), "the token held");
    }
    assert.equal(held.value, issued, "its value, for the one place that sends it");
    const { token, credential: tokenGiven } = given();
    assert.ok(!inspect(tokenGiven, { depth: 20 }).includes(token) && !JSON.stringify(tokenGiven).includes(token), "a given token");
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("a token is asked again when a third of its lifetime is left", async () => {
  const world = await platform({ lifetime: 1 });
  const plane = await dataPlane(pki, "mtls");
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }), caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    await client.evaluate(ask);
    await client.evaluate(ask);
    assert.equal(world.authority.issued.length, 1);
    await new Promise((resolve) => setTimeout(resolve, 700));
    await client.evaluate(ask);
    assert.equal(world.authority.issued.length, 2, "renewed past two thirds of a second");
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("a JWT file is read again for each token and exchanged as a client assertion with a DPoP proof (D34)", async () => {
  const world = await platform({ lifetime: 1 });
  const plane = await dataPlane(pki, "tls");
  const path = privateFile("billing.jwt", jwtOf({ sub: "pipeline/billing", jti: "first" }));
  const credential = Credential.fromJwtFile(path);
  const client = new Client(plane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    assert.equal((await credential.certificate()), undefined, "a JWT shows no certificate");
    assert.equal((await client.evaluate(ask)).decision, true);
    writeFileSync(path, jwtOf({ sub: "pipeline/billing", jti: "second" }));
    await new Promise((resolve) => setTimeout(resolve, 700));
    assert.equal((await client.evaluate(ask)).decision, true);
    const jkt = (await credential.proofKey()).jkt;
    assert.deepEqual(world.authority.issued.map((issued) => claims(issued.assertion!).jti), ["first", "second"], "the file read again for the renewal");
    for (const issued of world.authority.issued) {
      assert.equal(issued.clientId, undefined, "a JWT alone authenticates the client");
      assert.equal(issued.certificate, undefined, "no certificate shown at /token");
      assert.equal(issued.proof, true);
      assert.equal(issued.tokenType, "DPoP");
      assert.deepEqual(claims(issued.token).cnf, { jkt }, "bound to the key the SDK made");
      assert.equal(claims(issued.token).sub, BILLING);
    }
    assert.deepEqual(plane.admitted.map((call) => call.profile), ["dpop", "dpop"]);
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("a JWT provider is asked for each token, and a JWT reaches no mTLS listener: tls_client_certificate_required", async () => {
  const world = await platform();
  const http = await dataPlane(pki, "mtls");
  const grpc = await grpcDataPlane(pki, "mtls");
  const tlsPlane = await grpcDataPlane(pki, "tls");
  const asked: string[] = [];
  const credential = Credential.fromJwtProvider(async () => {
    asked.push(jwtOf({ sub: "pipeline/billing", jti: `j-${asked.length}` }));
    return asked[asked.length - 1];
  });
  try {
    const overTls = new Client(tlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
    assert.equal((await overTls.evaluate(ask)).decision, true);
    assert.equal((await overTls.evaluate(ask)).decision, true);
    overTls.close();
    assert.deepEqual(world.authority.issued.map((issued) => issued.assertion), asked, "one JWT, its token held");
    assert.deepEqual(tlsPlane.admitted.map((call) => call.profile), ["dpop", "dpop"]);
    for (const url of [http.url, grpc.url]) {
      const client = new Client(url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
      const refused = await refusal(client.evaluate(ask));
      assert.equal(refused.code, Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, `${url}: ${refused.message}`);
      assert.ok(refused.message.includes("PERMGUARD_CREDENTIAL_CERT"), refused.message);
      client.close();
    }
    assert.equal(world.authority.issued.length, 1, "no token asked for a listener it cannot reach");
    assert.equal(http.admitted.length + http.refusals.length + grpc.admitted.length + grpc.refusals.length, 0, "nothing sent");
    usage(() => Credential.fromJwtProvider("not a function" as unknown as () => string));
    const garbled = new Client(tlsPlane.url, { resource: DATA_PLANE, credential: Credential.fromJwtProvider(() => "not a jwt"), caFile: pki.caFile, platformEndpoint: world.endpoint });
    const refused = await refusal(garbled.evaluate(ask));
    assert.ok(refused.code === Refusal.USAGE && refused.message.includes("not one compact JWT") && !refused.message.includes("not a jwt"), refused.message);
    garbled.close();
  } finally {
    await http.close();
    await grpc.close();
    await tlsPlane.close();
    await world.close();
  }
});

test("a JWT already spent at the token endpoint is refused invalid_client, a JWT to replace", async () => {
  const world = await platform();
  const plane = await dataPlane(pki, "tls");
  const credential = Credential.fromJwtFile(privateFile("billing.jwt", jwtOf({ sub: "pipeline/billing" })));
  const first = new Client(plane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  const second = new Client(plane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    assert.equal((await first.evaluate(ask)).decision, true);
    const seen = plane.admitted.length + plane.refusals.length;
    const refused = await refusal(second.evaluate(ask));
    assert.equal(refused.code, "invalid_client");
    assert.equal(refused.errorClass, "authorization");
    assert.ok(refused.message.includes("did not accept the JWT") && refused.message.includes("already used"), refused.message);
    assert.equal(plane.admitted.length + plane.refusals.length, seen, "nothing sent without a token");
  } finally {
    first.close();
    second.close();
    await plane.close();
    await world.close();
  }
});

test("a DPoP token given is sent with a proof of its key, never asked again nor renewed, and reaches no mTLS listener", async () => {
  const tlsPlane = await dataPlane(pki, "tls");
  const grpcPlane = await grpcDataPlane(pki, "tls");
  const mtlsPlane = await dataPlane(pki, "mtls");
  const { token, credential } = given();
  try {
    // No Platform Plane: a token given exchanges nothing.
    for (const url of [tlsPlane.url, grpcPlane.url]) {
      const client = new Client(url, { resource: DATA_PLANE, credential, caFile: pki.caFile });
      assert.equal((await client.evaluate(ask)).decision, true);
      assert.equal((await client.evaluate(ask)).decision, true);
      client.close();
    }
    for (const call of [...tlsPlane.admitted, ...grpcPlane.admitted]) assert.equal(call.token, token);
    assert.deepEqual(tlsPlane.admitted.map((call) => call.profile), ["dpop", "dpop"]);
    const toMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile });
    assert.equal((await refusal(toMtls.evaluate(ask))).code, Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED);
    toMtls.close();
    assert.equal(mtlsPlane.admitted.length + mtlsPlane.refusals.length, 0);
  } finally {
    await tlsPlane.close();
    await grpcPlane.close();
    await mtlsPlane.close();
  }
});

test("a certificate-bound token given is sent beside its certificate, to listeners that ask for one only", async () => {
  const shown = Certificate.fromPem(pki.read("orders.pem"), pki.read("orders.key"));
  const token = accessToken({ aud: DATA_PLANE, exp: Math.floor(Date.now() / 1000) + 600, cnf: { "x5t#S256": shown.x5t } });
  const credential = Credential.fromToken(token, { cert: shown });
  const mtlsPlane = await dataPlane(pki, "mtls");
  const tlsPlane = await dataPlane(pki, "tls");
  try {
    const toMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile });
    assert.equal((await toMtls.evaluate(ask)).decision, true);
    toMtls.close();
    assert.deepEqual(mtlsPlane.admitted.map((call) => [call.scheme, call.certificate, call.token]), [["Bearer", shown.x5t, token]]);
    const toTls = new Client(tlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile });
    const refused = await refusal(toTls.evaluate(ask));
    toTls.close();
    assert.deepEqual([refused.errorClass, refused.code], ["validation", Refusal.USAGE]);
    assert.equal(
      refused.message,
      "usage: the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to listeners with mutual TLS only: " +
        "this listener asks for no client certificate",
    );
    assert.equal(tlsPlane.admitted.length + tlsPlane.refusals.length, 0);
  } finally {
    await mtlsPlane.close();
    await tlsPlane.close();
  }
});

test("a token given takes its key or its certificate as objects, exactly one; reading a PEM is the caller's (D-G6-4)", async () => {
  const { token, key, pem } = given();
  const certificate = Certificate.fromPem(pki.read("orders.pem"), pki.read("orders.key"));
  const one = "a token given comes with the one key it is bound to: { key: ProofKey } for a DPoP token, or { cert: Certificate }";
  const loose = Credential.fromToken as (token: string, bound: unknown) => Credential;
  usage(() => loose(token, {}), one);
  usage(() => loose(token, undefined), one);
  usage(() => loose(token, { key, cert: certificate }), one);
  usage(() => loose(token, { key: pki.path("orders.key") }), "key is the ProofKey a DPoP token is bound to: ProofKey.fromPem reads one");
  usage(() => loose(token, { cert: orders.cert }), "cert is the Certificate a certificate-bound token is bound to: Certificate.fromPem reads one");
  usage(() => ProofKey.fromPem("-----BEGIN PRIVATE KEY-----\nnone\n-----END PRIVATE KEY-----\n"), "the proof key: not an unencrypted PEM private key");
  assert.equal(ProofKey.fromPem(pem).jkt, key.jkt);
  assert.equal(ProofKey.fromPem(pki.read("orders.key")).jkt, certificate.proofKey.jkt);
  const plane = await dataPlane(pki, "tls");
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromToken(token, { key }), caFile: pki.caFile });
  try {
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.deepEqual(plane.admitted.map((call) => [call.scheme, call.token]), [["DPoP", token]]);
  } finally {
    client.close();
    await plane.close();
  }
});

test("a token given is refused unless it is an access token bound to the key given, for the resource, not expired (SEC-004)", async () => {
  const { key, jkt } = given();
  const later = Math.floor(Date.now() / 1000) + 600;
  usage(() => Credential.fromToken("not a word", { key }), "one printable word");
  usage(() => Credential.fromToken(jwtOf({ aud: DATA_PLANE, exp: later }), { key }), "not an access token");
  usage(() => Credential.fromToken(accessToken({ aud: DATA_PLANE, cnf: { jkt } }), { key }), "names no `exp`");
  // A bearer is never given: every token is bound to a key.
  usage(() => Credential.fromToken(accessToken({ aud: DATA_PLANE, exp: later }), { key }), "not bound to the key given");
  usage(() => Credential.fromToken(accessToken({ aud: DATA_PLANE, exp: later, cnf: { jkt: "another" } }), { key }), "not bound to the key given");
  const certificate = Certificate.fromPem(pki.read("orders.pem"), pki.read("orders.key"));
  usage(() => Credential.fromToken(accessToken({ aud: DATA_PLANE, exp: later, cnf: { jkt } }), { cert: certificate }), "not bound");
  // RFC 7519: `aud` is a string or an array; a token given is for one Plane, named when it is given.
  const noAudience = "the token given names no `aud`, the one Plane it is for: a string, or an array of one";
  for (const aud of [undefined, [DATA_PLANE, BILLING], 7, ""]) {
    usage(() => Credential.fromToken(accessToken({ ...(aud === undefined ? {} : { aud }), exp: later, cnf: { jkt } }), { key }), noAudience);
  }
  // For another data plane `usage`, expired `unauthenticated`: refused before anything is sent.
  const plane = await dataPlane(pki, "tls");
  const endedAt = Math.floor(Date.now() / 1000) - 1;
  const expiredAt = new Date(endedAt * 1000).toISOString().replace(".000Z", "Z");
  try {
    for (const [extra, refusedAs, says] of [
      [{ aud: ["permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02"] }, ["validation", Refusal.USAGE], `the token given is not for ${DATA_PLANE}: its \`aud\` names another destination`],
      [{ exp: endedAt }, ["authorization", "unauthenticated"], `the token given expired at ${expiredAt}: a token given is never renewed`],
    ] as const) {
      const client = new Client(plane.url, { resource: DATA_PLANE, credential: given(extra).credential, caFile: pki.caFile });
      const refused = await refusal(client.evaluate(ask));
      client.close();
      assert.deepEqual([refused.errorClass, refused.code], refusedAs);
      assert.ok(refused.message.endsWith(says), refused.message);
    }
    assert.equal(plane.admitted.length + plane.refusals.length, 0);
    // An `aud` of one element is the Plane it names.
    const listed = given({ aud: [DATA_PLANE] });
    const client = new Client(plane.url, { resource: DATA_PLANE, credential: listed.credential, caFile: pki.caFile });
    assert.equal((await client.evaluate(ask)).decision, true);
    client.close();
    assert.deepEqual(plane.admitted.map((call) => call.token), [listed.token]);
  } finally {
    await plane.close();
  }
});

test("a held token serves while the Authority Plane is unavailable, and a refusal drops it (D-G6-3)", async () => {
  const quirks: AuthorityQuirks = { lifetime: 1 };
  const world = await platform(quirks);
  const plane = await dataPlane(pki, "mtls");
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }), caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    await client.evaluate(ask);
    await new Promise((resolve) => setTimeout(resolve, 700));
    for (const status of [500, 503]) {
      quirks.refuse = { status, error: "temporarily_unavailable" };
      assert.equal((await client.evaluate(ask)).decision, true, `${status}, the Authority Plane unavailable: the token held serves`);
    }
    assert.equal(plane.admitted[2].token, plane.admitted[0].token);
    quirks.refuse = { status: 401, error: "invalid_client" };
    const refused = await refusal(client.evaluate(ask));
    assert.deepEqual([refused.errorClass, refused.code], ["authorization", "invalid_client"]);
    quirks.refuse = { status: 503, error: "temporarily_unavailable" };
    const after = await refusal(client.evaluate(ask));
    assert.equal(after.errorClass, Refusal.UNAVAILABLE, "the refusal dropped the token held: none serves");
    assert.equal(plane.admitted.length, 3);
    assert.equal(world.authority.issued.length, 1);
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("certificate files are read when the credential is made and again when they change; a half-written one leaves the held (D-G6-3)", async () => {
  const missing = pki.path("missing.pem");
  usage(() => Credential.fromFiles({ cert: missing, key: orders.key }), missing);
  const rotating = { cert: pki.path("half.pem"), key: pki.path("half.key") };
  copyFileSync(orders.cert, rotating.cert);
  copyFileSync(orders.key, rotating.key);
  chmodSync(rotating.key, 0o600);
  const credential = Credential.fromFiles(rotating);
  const held = await credential.certificate();
  assert.ok(held !== undefined);
  writeFileSync(rotating.cert, "-----BEGIN CERTIFICATE-----\nMII");
  assert.equal(await credential.certificate(), held, "halfway through a replacement: the certificate held serves");
  const renewed = pki.issue("half-renewed", `URI:${ORDERS}`);
  copyFileSync(renewed.cert, rotating.cert);
  copyFileSync(renewed.key, rotating.key);
  const again = await credential.certificate();
  assert.ok(again !== undefined && again.x5t !== held.x5t, "a replacement read whole is the new certificate");
  // Once the certificate held has expired, a file that does not read is refused.
  writeFileSync(rotating.cert, "-----BEGIN CERTIFICATE-----\nMIIB");
  const now = mock.method(Date, "now", () => again.notAfter.getTime() + 1000);
  try {
    const refused = await refusal(credential.certificate());
    assert.ok(refused.code === Refusal.USAGE && refused.message.includes(rotating.cert), refused.message);
  } finally {
    now.mock.restore();
  }
});

test("no token is asked with an expired certificate: usage, renew the certificate", async () => {
  const plane = await dataPlane(pki, "mtls");
  const credential = Credential.fromFiles({ cert: orders.cert, key: orders.key });
  const shown = (await credential.certificate())!;
  const client = new Client(plane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: "https://localhost:1" });
  const now = mock.method(Date, "now", () => shown.notAfter.getTime() + 1000);
  try {
    const refused = await refusal(client.evaluate(ask));
    assert.deepEqual([refused.errorClass, refused.code], ["validation", Refusal.USAGE]);
    const expiredAt = shown.notAfter.toISOString().replace(".000Z", "Z");
    assert.ok(refused.message.endsWith(`the certificate of ${ORDERS} expired at ${expiredAt}: no new token is asked with it; renew the certificate`), refused.message);
    assert.equal(plane.admitted.length, 0);
  } finally {
    now.mock.restore();
    client.close();
    await plane.close();
  }
});

test("a credential that exchanges at the token endpoint needs the Platform Plane, named or in PERMGUARD_PLATFORM_ENDPOINT", async () => {
  const plane = await dataPlane(pki, "tls");
  const held = process.env.PERMGUARD_PLATFORM_ENDPOINT;
  delete process.env.PERMGUARD_PLATFORM_ENDPOINT;
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }), caFile: pki.caFile });
  try {
    const refused = await refusal(client.evaluate(ask));
    assert.ok(refused.code === Refusal.USAGE && refused.message.includes("`platformEndpoint` or PERMGUARD_PLATFORM_ENDPOINT"), refused.message);
    assert.equal(plane.admitted.length + plane.refusals.length, 0);
  } finally {
    if (held !== undefined) process.env.PERMGUARD_PLATFORM_ENDPOINT = held;
    client.close();
    await plane.close();
  }
});

/** A credential of its own, as an Authority Plane of another product gives one: no certificate, a key it made, tokens it gets itself. */
class OwnTokens implements Credential {
  readonly asked: TokenRequest[] = [];
  private readonly key = ProofKey.generate();

  constructor(private readonly boundTo?: string) {}

  async certificate(): Promise<undefined> {
    return undefined;
  }

  async proofKey(): Promise<ProofKey> {
    return this.key;
  }

  async token(request: TokenRequest): Promise<Token> {
    this.asked.push(request);
    const jkt = this.boundTo ?? this.key.jkt;
    const expires = Math.floor(Date.now() / 1000) + 600;
    return new Token(accessToken({ aud: request.resource, exp: expires, cnf: { jkt } }), "DPoP", new Date(expires * 1000), jkt);
  }
}

/** A credential of its own that exchanges a JWT it fetched at the Authority Plane the Platform Plane names, through `request.endpoint`. */
class ExchangedJwt implements Credential {
  private readonly key = ProofKey.generate();

  constructor(private readonly shown?: Certificate) {}

  async certificate(): Promise<Certificate | undefined> {
    return this.shown;
  }

  async proofKey(): Promise<ProofKey> {
    return this.key;
  }

  token(request: TokenRequest): Promise<Token> {
    return request.endpoint.exchangeAssertion(jwtOf({ sub: "pipeline/billing", jti: String(Math.random()) }));
  }
}

test("an extension implements Credential, and the client asks it the three questions (D31)", async () => {
  const world = await platform();
  const plane = await dataPlane(pki, "tls");
  const own = new OwnTokens();
  const exchanged = new ExchangedJwt();
  try {
    const client = new Client(plane.url, { resource: DATA_PLANE, credential: own, caFile: pki.caFile });
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal((await client.evaluate(ask)).decision, true);
    client.close();
    assert.equal(own.asked.length, 1, "held while it serves");
    assert.deepEqual([own.asked[0].resource, own.asked[0].binding], [DATA_PLANE, "dpop"]);
    assert.equal(world.authority.issued.length, 0, "it gets its tokens itself");
    assert.deepEqual(plane.admitted.map((call) => call.profile), ["dpop", "dpop"]);

    const viaEndpoint = new Client(plane.url, { resource: DATA_PLANE, credential: exchanged, caFile: pki.caFile, platformEndpoint: world.endpoint });
    assert.equal((await viaEndpoint.evaluate(ask)).decision, true);
    viaEndpoint.close();
    const [issued] = world.authority.issued;
    assert.ok(issued.assertion !== undefined && issued.proof);
    assert.deepEqual(claims(issued.token).cnf, { jkt: (await exchanged.proofKey()).jkt });
  } finally {
    await plane.close();
    await world.close();
  }
});

test("a token an extension gives of another binding or key is never sent; a JWT's token is bound by DPoP only", async () => {
  const world = await platform();
  const tlsPlane = await dataPlane(pki, "tls");
  const mtlsPlane = await dataPlane(pki, "mtls");
  try {
    const wrong = new Client(tlsPlane.url, { resource: DATA_PLANE, credential: new OwnTokens(ProofKey.generate().jkt), caFile: pki.caFile });
    const refused = await refusal(wrong.evaluate(ask));
    wrong.close();
    assert.equal(refused.code, "unauthenticated");
    assert.ok(refused.message.includes("bound to another key"), refused.message);
    assert.equal(tlsPlane.admitted.length + tlsPlane.refusals.length, 0);
    // An extension that shows a certificate toward an mTLS listener and exchanges a JWT.
    const shown = Certificate.fromPem(pki.read("orders.pem"), pki.read("orders.key"));
    const toMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credential: new ExchangedJwt(shown), caFile: pki.caFile, platformEndpoint: world.endpoint });
    const bound = await refusal(toMtls.evaluate(ask));
    toMtls.close();
    assert.ok(bound.code === Refusal.USAGE && bound.message.includes("bound by DPoP"), bound.message);
    assert.equal(world.authority.issued.length, 0);
    assert.equal(mtlsPlane.admitted.length + mtlsPlane.refusals.length, 0);
  } finally {
    await tlsPlane.close();
    await mtlsPlane.close();
    await world.close();
  }
});

test("a certificate's proof key is its own key, and one that is not its certificate's is refused", () => {
  const shown = Certificate.fromPem(pki.read("orders.pem"), pki.read("orders.key"));
  assert.equal(shown.proofKey.jkt, ProofKey.of(createPrivateKey(pki.read("orders.key"))).jkt);
  assert.equal(shown.clientId, ORDERS);
  assert.ok(!inspect(shown, { depth: 20 }).includes("PRIVATE KEY"), "its key never shown");
  pki.issue("not-orders", `URI:${ORDERS}`);
  usage(() => Certificate.fromPem(pki.read("orders.pem"), pki.read("not-orders.key")), "not the key of the certificate");
});

test("a CA file whose authority constrains URI names is refused; one constrained to DNS names is trusted (D-1141)", async () => {
  for (const constraints of ["permitted;URI:acme.com", "excluded;URI:evil.example"]) {
    const constrained = new Pki(constraints);
    assert.throws(() => new Client("https://localhost:7443", { caFile: constrained.caFile }), (error: unknown) => {
      assert.ok(error instanceof Refusal, String(error));
      assert.equal(error.code, Refusal.USAGE);
      for (const says of [constrained.caFile, "constrains URI names", "DNS:<domain>"]) assert.ok(error.message.includes(says), error.message);
      return true;
    }, constraints);
  }
  // The listener's certificate names `localhost`, inside the DNS subtree, and the data plane's
  // identifier as its URI SAN, which a DNS subtree leaves alone: proved with expectIdentifier.
  const dns = new Pki("permitted;DNS:localhost");
  const token = given().credential;
  for (const serve of [dataPlane, grpcDataPlane]) {
    const plane = await serve(dns, "tls");
    const client = new Client(plane.url, { resource: DATA_PLANE, credential: token, caFile: dns.caFile, expectIdentifier: true });
    try {
      assert.equal((await client.evaluate(ask)).decision, true);
    } finally {
      client.close();
      await plane.close();
    }
  }
});

test("without a CA file the client trusts Node's bundled roots and the operating system's store, each once (D-WP81S-3)", async () => {
  const der = (pem: string) => pem.replace(/-----[^-]+-----|\s/g, "");
  const trusted = defaultAuthorities().split(/(?<=-----END CERTIFICATE-----)\n/).map(der).filter((one) => one !== "");
  const bundled = tls.getCACertificates("bundled").map(der);
  const system = tls.getCACertificates("system").map(der);
  assert.ok(bundled.length > 0, "Node bundles its roots");
  for (const root of bundled) assert.ok(trusted.includes(root), "every bundled root is trusted");
  for (const root of system) assert.ok(trusted.includes(root), "every root of the system's store is trusted");
  assert.equal(trusted.length, new Set([...bundled, ...system]).size, "each certificate once, and nothing else");
  // A server under an authority in neither store is refused before anything is sent.
  assert.ok(!trusted.includes(der(pki.ca)));
  const plane = await dataPlane(pki, "tls");
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: given().credential });
  try {
    await assert.rejects(client.evaluate(ask), (error: unknown) => error instanceof Refusal);
    assert.equal(plane.admitted.length, 0);
  } finally {
    client.close();
    await plane.close();
  }
});

test("without a CA file, an authority the operating system's store holds is trusted (SSL_CERT_FILE, the store OpenSSL reads)", {
  skip: process.platform === "darwin" || process.platform === "win32" ? "the system store is the keychain or the certificate store here, which a test does not change" : false,
}, async () => {
  const plane = await dataPlane(pki, "tls");
  const { token, pem } = given();
  // A process of its own: Node reads the system store once, from the paths the environment gives.
  const script = `const { Client, Credential, ProofKey } = require(${JSON.stringify(join(__dirname, "..", "src"))});
    const client = new Client(${JSON.stringify(plane.url)}, { resource: ${JSON.stringify(DATA_PLANE)}, credential: Credential.fromToken(${JSON.stringify(token)}, { key: ProofKey.fromPem(${JSON.stringify(pem)}) }) });
    client.evaluate(${JSON.stringify(ask)}).then((answer) => { console.log(String(answer.decision)); client.close(); }, (error) => { console.error(error); process.exit(1); });`;
  try {
    const { stdout } = await promisify(execFile)(process.execPath, ["--require", "ts-node/register", "-e", script], {
      env: { ...process.env, SSL_CERT_FILE: pki.caFile },
    });
    assert.equal(stdout.trim(), "true");
    assert.equal(plane.admitted.length, 1);
  } finally {
    await plane.close();
  }
});

test("sec_020_a_rotated_certificate_gets_its_own_token_and_its_own_connection", async () => {
  const world = await platform();
  const rotating = { cert: pki.path("rotating.pem"), key: pki.path("rotating.key") };
  copyFileSync(orders.cert, rotating.cert);
  copyFileSync(orders.key, rotating.key);
  chmodSync(rotating.key, 0o600);
  const plane = await dataPlane(pki, "mtls");
  const client = new Client(plane.url, {
    resource: DATA_PLANE,
    credential: Credential.fromFiles({ ...rotating }),
    caFile: pki.caFile, platformEndpoint: world.endpoint,
  });
  try {
    await client.evaluate(ask);
    // The same identifier, a new key: an Ed25519 one, whose proofs are EdDSA.
    const renewed = pki.issue("orders-renewed", `URI:${ORDERS}`, { key: "ed25519" });
    copyFileSync(renewed.cert, rotating.cert);
    copyFileSync(renewed.key, rotating.key);
    await client.evaluate(ask);
    const [before, after] = plane.admitted;
    assert.notEqual(before.certificate, after.certificate, "the connection shows the new certificate");
    assert.notEqual(before.connection, after.connection, "on a new connection");
    assert.equal(world.authority.issued.length, 2);
    assert.equal(world.authority.issued[1].certificate, after.certificate, "its token is bound to it");
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("a token the client did not ask is never sent: another destination, issuer or confirmation", async () => {
  for (const quirks of [{ aud: "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02" }, { iss: "https://another.test" }, { wrongConfirmation: true }]) {
    const world = await platform(quirks);
    const plane = await dataPlane(pki, "mtls");
    const client = new Client(plane.url, {
      resource: DATA_PLANE,
      credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }),
      caFile: pki.caFile, platformEndpoint: world.endpoint,
    });
    try {
      const refused = await refusal(client.evaluate(ask));
      assert.equal(refused.code, "unauthenticated", JSON.stringify(quirks));
      assert.equal(plane.admitted.length + plane.refusals.length, 0, "nothing reached the data plane");
    } finally {
      client.close();
      await plane.close();
      await world.close();
    }
  }
});

test("expectIdentifier: the data plane's certificate names the resource, or nothing is sent", async () => {
  const world = await platform();
  const named = await dataPlane(pki, "tls");
  const other = await dataPlane(pki, "tls", pki.issue("dp-other", "DNS:localhost,URI:permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02", { usage: "serverAuth" }));
  const credential = Credential.fromFiles({ cert: orders.cert, key: orders.key });
  const good = new Client(named.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint, expectIdentifier: true });
  const wrong = new Client(other.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint, expectIdentifier: true });
  try {
    assert.equal((await good.evaluate(ask)).decision, true);
    const refused = await refusal(wrong.evaluate(ask));
    assert.equal(refused.errorClass, Refusal.CONFLICT);
    assert.equal(refused.code, Refusal.IDENTITY_MISMATCH);
    assert.match(refused.message, /is not permguard:\/\/acme.com\/global\/eu-west-1\/platform\/data-plane\/billing-dp-01/);
    assert.equal(other.admitted.length + other.refusals.length, 0);
  } finally {
    good.close();
    wrong.close();
    await named.close();
    await other.close();
    await world.close();
  }
});

test("expectIdentifier over gRPC: a data plane that is not the resource is refused identity_mismatch", async () => {
  const world = await platform();
  const other = await grpcDataPlane(pki, "tls", pki.issue("gdp-other", "DNS:localhost,URI:permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02", { usage: "serverAuth" }));
  // With a credential, whose own handshake tells the listener's profile, and without one.
  const clients = [
    new Client(other.url, { resource: DATA_PLANE, credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }), caFile: pki.caFile, platformEndpoint: world.endpoint, expectIdentifier: true }),
    new Client(other.url, { resource: DATA_PLANE, caFile: pki.caFile, expectIdentifier: true }),
  ];
  try {
    for (const client of clients) {
      const refused = await refusal(client.evaluate(ask));
      assert.equal(refused.errorClass, Refusal.CONFLICT);
      assert.equal(refused.code, Refusal.IDENTITY_MISMATCH);
    }
    assert.equal(other.admitted.length + other.refusals.length, 0);
  } finally {
    for (const client of clients) client.close();
    await other.close();
    await world.close();
  }
});

test("a certificate names at most one Permguard ID, and holds the key of its certificate", async () => {
  const twice = pki.issue("twice", `URI:${ORDERS},URI:permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/other`);
  // Refused when the credential is made: its files are read then; and given with a token alike.
  usage(() => Credential.fromFiles({ cert: twice.cert, key: twice.key }), "the certificate names 2 Permguard IDs");
  usage(() => Certificate.fromPem(pki.read("twice.pem"), pki.read("twice.key")), "the certificate names 2 Permguard IDs");
  usage(() => Credential.fromFiles({ cert: orders.cert, key: twice.key }), "the key is not the key of the certificate");
});

test("a certificate an external PKI names by its own names asks its token with no client_id; a Permguard ID among them is sent (An external PKI, step 4)", async () => {
  const world = await platform();
  const mtlsPlane = await dataPlane(pki, "mtls");
  const cases: [string, string | undefined][] = [
    ["DNS:orders.apps.acme.internal", undefined],
    ["URI:https://id.acme.internal/app/orders", undefined],
    [`DNS:orders.acme.com,URI:https://id.acme.internal/app/orders,URI:${ORDERS}`, ORDERS],
    [`URI:${ORDERS}`, ORDERS],
  ];
  const clients: Client[] = [];
  try {
    for (const [index, [san, clientId]] of cases.entries()) {
      const issued = pki.issue(`external-${index}`, san);
      const credential = Credential.fromFiles({ cert: issued.cert, key: issued.key });
      const shown = await credential.certificate();
      assert.equal(shown?.clientId, clientId, san);
      const client = new Client(mtlsPlane.url, { resource: DATA_PLANE, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
      clients.push(client);
      assert.equal((await client.evaluate(ask)).decision, true, san);
      const asked = world.authority.issued.at(-1)!;
      assert.equal(asked.clientId, clientId, san);
      assert.ok(asked.certificate, "the certificate is shown at the token endpoint");
    }
    assert.equal(world.authority.issued.length, cases.length);
  } finally {
    for (const client of clients) client.close();
    await mtlsPlane.close();
    await world.close();
  }
});

test("the Platform Plane's document names the Authority Plane of its own org and partition", () => {
  const url = "https://ap.acme.test:8443";
  assert.deepEqual(authorityOf(platformDocument(url)), {
    identifier: "permguard://acme.com/global/eu-west-1/platform/authority-plane",
    org: "acme.com",
    partition: "global",
    url,
    issuer: "https://issuer.acme.test",
  });
  for (const document of [
    { ...(platformDocument(url) as object), version: 2 },
    platformDocument("http://ap.acme.test:8443"),
    platformDocument(url, "permguard://acme.org/global/eu-west-1/platform/authority-plane"),
    platformDocument(url, "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"),
  ]) {
    assert.throws(() => authorityOf(document), (error: unknown) => error instanceof Refusal && error.code === "malformed_response");
  }
});

test("the Platform Plane's document is checked as the specification asks a client: its version, org and partition, the Authority Plane's identifier, url and issuer", () => {
  const url = "https://ap.acme.test:8443";
  const identifier = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
  const authority = { identifier, url, issuer: "https://issuer.acme.test" };
  const read = { identifier, org: "acme.com", partition: "global", url, issuer: "https://issuer.acme.test" };
  const checked = { version: 1, org: "acme.com", partition: "global", authority };
  // Every other member is a Host's, or unknown, and is ignored: the Platform Plane's identifier, the
  // Audit and Inventory Planes, the infrastructure's sources and the digest.
  for (const document of [
    platformDocument(url),
    checked,
    {
      ...checked,
      platform: "permguard://acme.org/global/eu-west-1/platform/audit-plane/default",
      infrastructure: { sources: "none" },
      audit: { identifier: 7, url: "http://audit", history: "none" },
      inventory: { identifier: "not an identifier", peer: "http://inventory" },
      digest: "sha256:not-the-digest",
      later: { added: "by a later minor version" },
    },
  ]) {
    assert.deepEqual(authorityOf(document), read);
  }
  const { version: _version, ...noVersion } = checked;
  const { org: _org, ...noOrg } = checked;
  const { partition: _partition, ...noPartition } = checked;
  const { authority: _authority, ...noAuthority } = checked;
  const { identifier: _identifier, ...noIdentifier } = authority;
  for (const [document, says] of [
    [noVersion, "not a document of version 1"],
    [{ ...checked, version: 2 }, "not a document of version 1"],
    [{ ...checked, version: "1" }, "not a document of version 1"],
    [noOrg, "it names no org and partition"],
    [{ ...checked, org: "" }, "it names no org and partition"],
    [noPartition, "it names no org and partition"],
    [{ ...checked, partition: 7 }, "it names no org and partition"],
    [noAuthority, "it names no Authority Plane"],
    [{ ...checked, authority: "https://ap.acme.test:8443" }, "it names no Authority Plane"],
    [{ ...checked, authority: noIdentifier }, "the Authority Plane's identifier is not an identifier"],
    [{ ...checked, authority: { ...authority, identifier: "not an identifier" } }, "the Authority Plane's identifier is not an identifier"],
    [{ ...checked, authority: { ...authority, identifier: "permguard://acme.com/global/eu-west-1/platform/audit-plane/default" } }, "is not an Authority Plane's"],
    [{ ...checked, authority: { ...authority, identifier: BILLING } }, "is not an Authority Plane's"],
    [{ ...checked, org: "acme.org" }, "an Authority Plane of another org or partition"],
    [{ ...checked, partition: "0198f2aa-0000-7000-8000-000000000010" }, "an Authority Plane of another org or partition"],
    [{ ...checked, authority: { ...authority, identifier: "permguard://acme.org/global/eu-west-1/platform/authority-plane" } }, "an Authority Plane of another org or partition"],
    [{ ...checked, authority: { ...authority, url: "http://ap.acme.test:8443" } }, "is not https://"],
    [{ ...checked, authority: { ...authority, url: "https://" } }, "is not https://"],
    [{ ...checked, authority: { ...authority, url: "not a url" } }, "is not https://"],
    [{ ...checked, authority: { identifier, url } }, "issuer is missing"],
    [{ ...checked, authority: { ...authority, issuer: "" } }, "issuer is missing"],
  ] as const) {
    assert.throws(
      () => authorityOf(document),
      (error: unknown) =>
        error instanceof Refusal && error.errorClass === "unavailable" && error.code === "malformed_response" && error.message.includes(says),
      JSON.stringify(document),
    );
  }
});

test("a refresh naming another Authority Plane is another installation, never followed: nothing is sent toward it (Platform Plane, Refresh)", async () => {
  const held = await authorityPlane(pki);
  const moved = await authorityPlane(pki);
  // Another installation's Authority Plane: every connection it is offered is counted, and closed.
  const reached: string[] = [];
  const other = net.createServer((socket) => {
    reached.push(String(socket.remoteAddress));
    socket.destroy();
  });
  await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
  const otherUrl = `https://localhost:${(other.address() as net.AddressInfo).port}`;
  let document = platformDocument(held.url);
  const served = await serve(pki, localhost, "tls", (_request, _body, response) => json(response, 200, document));
  const plane = await dataPlane(pki, "mtls");
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }), caFile: pki.caFile, platformEndpoint: served.url });
  const start = Date.now();
  // Past `platform.refresh` and the token's lifetime: the document is read again, a new token asked.
  const later = (minutes: number) => mock.method(Date, "now", () => start + minutes * 60_000);
  let now: ReturnType<typeof later> | undefined;
  try {
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal(held.issued.length, 1);
    document = platformDocument(otherUrl, "permguard://acme.com/global/us-east-1/platform/authority-plane");
    now = later(11);
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal(held.issued.length, 2, "the token asked of the Authority Plane held");
    assert.deepEqual(reached, [], "nothing sent toward another installation's Authority Plane");
    now.mock.restore();
    // A new address of the Authority Plane held applies at once.
    document = platformDocument(moved.url);
    now = later(22);
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal(moved.issued.length, 1, "the new address of the Authority Plane held is followed");
    assert.equal(held.issued.length, 2);
    assert.deepEqual(reached, []);
  } finally {
    now?.mock.restore();
    client.close();
    await plane.close();
    await served.close();
    await held.close();
    await moved.close();
    await new Promise<void>((resolve) => other.close(() => resolve()));
  }
});

test("a resource outside the Authority Plane's org and partition is refused usage before any token is asked", async () => {
  const world = await platform();
  const plane = await dataPlane(pki, "tls");
  try {
    for (const resource of [
      "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/data-plane/billing-dp-01",
      "permguard://acme.org/global/eu-west-1/platform/data-plane/billing-dp-01",
    ]) {
      for (const credential of [Credential.fromFiles({ cert: orders.cert, key: orders.key }), Credential.fromJwtProvider(() => jwtOf({ sub: "pipeline/billing" }))]) {
        const client = new Client(plane.url, { resource, credential, caFile: pki.caFile, platformEndpoint: world.endpoint });
        try {
          const refused = await refusal(client.evaluate(ask));
          const says = `the resource ${resource} is not of the Platform Plane's partition, acme.com/global: its tokens would be asked of another installation`;
          assert.deepEqual([refused.errorClass, refused.code], ["validation", Refusal.USAGE]);
          assert.ok(refused.message.endsWith(says), refused.message);
        } finally {
          client.close();
        }
      }
    }
    assert.equal(world.authority.issued.length, 0, "no token asked");
    assert.deepEqual([plane.admitted.length, plane.refusals.length], [0, 0], "no call reached the data plane");
  } finally {
    await plane.close();
    await world.close();
  }
});

test("the Platform Plane's document carries its infrastructure's sources, which the client reads past, and a member it does not know is ignored", async () => {
  const url = "https://ap.acme.test:8443";
  // The Platform Plane of the tests serves `infrastructure.sources`, as Permguard's does: a token is asked and the call made.
  assert.deepEqual((platformDocument(url) as { infrastructure: unknown }).infrastructure, { sources: [{ name: "local", kind: "x509" }] });
  const world = await platform();
  const plane = await dataPlane(pki, "mtls");
  const client = new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromFiles({ cert: orders.cert, key: orders.key }), caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal(world.authority.issued.length, 1);
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("an X.509-SVID of the SPIFFE Workload API is the credential: its SPIFFE ID the client_id, its certificate shown", async () => {
  const checkout = pki.issue("checkout", "URI:spiffe://acme.com/ns/checkout/sa/checkout");
  const other = pki.issue("other", "URI:spiffe://acme.com/ns/checkout/sa/other");
  const socket = `unix://${pki.path("agent.sock")}`;
  const api = await workloadApi(socket, [
    { id: "spiffe://acme.com/ns/checkout/sa/checkout", ...checkout },
    { id: "spiffe://acme.com/ns/checkout/sa/other", ...other },
  ]);
  const world = await platform();
  const plane = await dataPlane(pki, "mtls");
  const client = (id?: string) =>
    new Client(plane.url, { resource: DATA_PLANE, credential: Credential.fromSpiffe({ socket, spiffeId: id }), caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    // Two SVIDs and none named: which one is the client's is the caller's to say.
    const unnamed = client();
    assert.equal((await refusal(unnamed.evaluate(ask))).code, Refusal.USAGE);
    unnamed.close();
    const named = client("spiffe://acme.com/ns/checkout/sa/checkout");
    assert.equal((await named.evaluate(ask)).decision, true);
    named.close();
    assert.equal(world.authority.issued[0].clientId, "spiffe://acme.com/ns/checkout/sa/checkout");
    assert.equal(plane.admitted[0].certificate, world.authority.issued[0].certificate, "the token bound to the SVID shown");
    assert.ok(api.asked.every((flag) => flag === "true"), "every fetch carries workload.spiffe.io: true");
  } finally {
    await plane.close();
    await world.close();
    await api.close();
  }
});
