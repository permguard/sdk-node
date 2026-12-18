// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The SDK's credential, its tokens and the way they travel (`req1-iam-community.md` SDKs, Token
// profiles, Accept or refuse, Exchange it for a token, Platform Plane), against the Platform,
// Authority and data planes of `support.ts`, which check what they receive as the real ones do.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { copyFileSync, chmodSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import * as tls from "node:tls";
import { inspect, promisify } from "node:util";
import { Client, Credentials, type EvaluateRequest, Refusal } from "../src";
import { defaultAuthorities } from "../src/client";
import { authorityOf } from "../src/platform";
import {
  ACCESS_KEY,
  type AuthorityQuirks,
  authorityPlane,
  claims,
  DATA_PLANE,
  dataPlane,
  grpcDataPlane,
  json,
  ORDERS,
  Pki,
  platformDocument,
  SECRET_KEY,
  serve,
  workloadApi,
} from "./support";

const pki = new Pki();
const orders = pki.issue("orders", `URI:${ORDERS}`);
const localhost = pki.issue("localhost", "DNS:localhost", { usage: "serverAuth" });
const ask: EvaluateRequest = { zone: "acme", ledger: "main", subject: { type: "User", id: "alice" }, action: { name: "read" } };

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

function secretKeyFile(): string {
  const path = pki.path("billing.key");
  writeFileSync(path, `access_key: ${ACCESS_KEY}\nsecret_key: ${SECRET_KEY}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
  return path;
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

test("an access key gets a bearer for the data plane it names and holds it while it serves", async () => {
  const world = await platform();
  const plane = await dataPlane(pki, "tls");
  const client = new Client(plane.url, {
    resource: DATA_PLANE,
    credentials: Credentials.fromSecretKeyFile(secretKeyFile()),
    caFile: pki.caFile, platformEndpoint: world.endpoint,
  });
  try {
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.equal(world.authority.issued.length, 1, "one token, held");
    const [issued] = world.authority.issued;
    assert.equal(issued.accessKey, ACCESS_KEY);
    assert.equal(issued.tokenType, "Bearer");
    assert.equal(claims(issued.token).aud, DATA_PLANE, "its destination");
    assert.deepEqual(
      plane.admitted.map((call) => call.profile),
      ["bearer", "bearer"],
    );
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("no secret is ever printed: a credential and a client holding a token show none", async () => {
  const world = await platform();
  const plane = await dataPlane(pki, "tls");
  const credentials = Credentials.fromSecretKeyFile(secretKeyFile());
  const given = "e30.eyJzdWIiOiJ4In0.dGhlLWdpdmVuLXNpZ25hdHVyZQ";
  const client = new Client(plane.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint });
  try {
    await client.evaluate(ask);
    const issued = world.authority.issued[0].token;
    for (const shown of [inspect(credentials, { depth: 20 }), JSON.stringify(credentials), inspect(client, { depth: 20 })]) {
      assert.ok(!shown.includes(SECRET_KEY), "the secret key");
      assert.ok(!shown.includes(issued), "the token held");
    }
    const token = Credentials.fromToken(given);
    assert.ok(!inspect(token, { depth: 20 }).includes(given) && !JSON.stringify(token).includes(given), "a given token");
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("a token is obtained again when a third of its lifetime is left", async () => {
  const world = await platform({ lifetime: 1 });
  const plane = await dataPlane(pki, "tls");
  const client = new Client(plane.url, {
    resource: DATA_PLANE,
    credentials: Credentials.fromSecretKeyFile(secretKeyFile()),
    caFile: pki.caFile, platformEndpoint: world.endpoint,
  });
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

test("sec_017_a_certificate_asks_the_token_of_the_listeners_profile: DPoP toward TLS, the certificate toward mTLS", async () => {
  const world = await platform();
  const credentials = Credentials.fromFiles({ cert: orders.cert, key: orders.key });
  const tlsPlane = await dataPlane(pki, "tls");
  const mtlsPlane = await dataPlane(pki, "mtls");
  const overTls = new Client(tlsPlane.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint });
  const overMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint });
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
  const credentials = Credentials.fromFiles({ cert: orders.cert, key: orders.key });
  const tlsPlane = await grpcDataPlane(pki, "tls");
  const mtlsPlane = await grpcDataPlane(pki, "mtls");
  const overTls = new Client(tlsPlane.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint });
  const overMtls = new Client(mtlsPlane.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint });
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

test("an access key or a given token never reaches an mTLS listener: tls_client_certificate_required", async () => {
  const world = await platform();
  const http = await dataPlane(pki, "mtls");
  const grpc = await grpcDataPlane(pki, "mtls");
  const typed = Buffer.from(JSON.stringify({ typ: "at+jwt" })).toString("base64url");
  const token = Credentials.fromToken(`${typed}.${Buffer.from(JSON.stringify({ aud: DATA_PLANE })).toString("base64url")}.c2ln`);
  const key = Credentials.fromSecretKeyFile(secretKeyFile());
  try {
    for (const url of [http.url, grpc.url]) {
      for (const credentials of [key, token]) {
        const client = new Client(url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint });
        const refused = await refusal(client.evaluate(ask));
        assert.equal(refused.code, Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, `${url}: ${refused.message}`);
        client.close();
      }
    }
    assert.equal(world.authority.issued.length, 0, "no token asked for a listener it cannot reach");
  } finally {
    await http.close();
    await grpc.close();
    await world.close();
  }
});

test("a given token is a bearer on TLS listeners, and a token bound to a key is refused (SEC-004)", async () => {
  const plane = await dataPlane(pki, "tls");
  const encoded = (body: object) => Buffer.from(JSON.stringify(body)).toString("base64url");
  const payload = (body: object, header: object = { typ: "at+jwt" }) => `${encoded(header)}.${encoded(body)}.c2ln`;
  const client = new Client(plane.url, { resource: DATA_PLANE, credentials: Credentials.fromToken(payload({ aud: DATA_PLANE })), caFile: pki.caFile });
  try {
    assert.equal((await client.evaluate(ask)).decision, true);
    assert.deepEqual(plane.admitted.map((call) => [call.scheme, call.profile]), [["Bearer", "bearer"]]);
    assert.throws(() => Credentials.fromToken(payload({ aud: DATA_PLANE, cnf: { jkt: "x" } })), (error: unknown) => {
      assert.ok(error instanceof Refusal);
      assert.equal(error.code, Refusal.USAGE);
      return true;
    });
    // A bearer for one data plane: an access token whose audience is the resource, which is required.
    const refusedAsUsage = (error: unknown) => error instanceof Refusal && error.code === Refusal.USAGE;
    for (const given of [payload({ aud: "permguard://acme.com/global/eu-west-1/data-plane/other" }), payload({ aud: DATA_PLANE }, { typ: "JWT" }), "opaque-token"]) {
      assert.throws(() => new Client(plane.url, { resource: DATA_PLANE, credentials: Credentials.fromToken(given), caFile: pki.caFile }), refusedAsUsage, given);
    }
    assert.throws(() => new Client(plane.url, { credentials: Credentials.fromToken(payload({ aud: DATA_PLANE })), caFile: pki.caFile }), refusedAsUsage);
  } finally {
    client.close();
    await plane.close();
  }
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
  const token = Credentials.fromToken(`${Buffer.from(JSON.stringify({ typ: "at+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ aud: DATA_PLANE })).toString("base64url")}.c2ln`);
  for (const serve of [dataPlane, grpcDataPlane]) {
    const plane = await serve(dns, "tls");
    const client = new Client(plane.url, { resource: DATA_PLANE, credentials: token, caFile: dns.caFile, expectIdentifier: true });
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
  const client = new Client(plane.url, { resource: DATA_PLANE, credentials: Credentials.fromToken(`${Buffer.from(JSON.stringify({ typ: "at+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ aud: DATA_PLANE })).toString("base64url")}.c2ln`) });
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
  const token = `${Buffer.from(JSON.stringify({ typ: "at+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ aud: DATA_PLANE })).toString("base64url")}.c2ln`;
  // A process of its own: Node reads the system store once, from the paths the environment gives.
  const script = `const { Client, Credentials } = require(${JSON.stringify(join(__dirname, "..", "src"))});
    const client = new Client(${JSON.stringify(plane.url)}, { resource: ${JSON.stringify(DATA_PLANE)}, credentials: Credentials.fromToken(${JSON.stringify(token)}) });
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
    credentials: Credentials.fromFiles({ ...rotating }),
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
  for (const quirks of [{ aud: "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02" }, { iss: "https://another.test" }, { wrongConfirmation: true }]) {
    const world = await platform(quirks);
    const plane = await dataPlane(pki, "mtls");
    const client = new Client(plane.url, {
      resource: DATA_PLANE,
      credentials: Credentials.fromFiles({ cert: orders.cert, key: orders.key }),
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

test("an Authority Plane that binds every token gets an access key's token bound to a key of the client's", async () => {
  const world = await platform({ bindsEveryToken: true });
  const plane = await dataPlane(pki, "tls");
  const client = new Client(plane.url, {
    resource: DATA_PLANE,
    credentials: Credentials.fromSecretKeyFile(secretKeyFile()),
    caFile: pki.caFile, platformEndpoint: world.endpoint,
  });
  try {
    assert.equal((await client.evaluate(ask)).decision, true);
    const [issued] = world.authority.issued;
    assert.equal(issued.accessKey, ACCESS_KEY);
    assert.equal(issued.tokenType, "DPoP");
    assert.deepEqual(plane.admitted.map((call) => call.profile), ["dpop"]);
  } finally {
    client.close();
    await plane.close();
    await world.close();
  }
});

test("expectIdentifier: the data plane's certificate names the resource, or nothing is sent", async () => {
  const world = await platform();
  const named = await dataPlane(pki, "tls");
  const other = await dataPlane(pki, "tls", pki.issue("dp-other", "DNS:localhost,URI:permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02", { usage: "serverAuth" }));
  const credentials = Credentials.fromSecretKeyFile(secretKeyFile());
  const good = new Client(named.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint, expectIdentifier: true });
  const wrong = new Client(other.url, { resource: DATA_PLANE, credentials, caFile: pki.caFile, platformEndpoint: world.endpoint, expectIdentifier: true });
  try {
    assert.equal((await good.evaluate(ask)).decision, true);
    const refused = await refusal(wrong.evaluate(ask));
    assert.equal(refused.errorClass, Refusal.CONFLICT);
    assert.equal(refused.code, Refusal.IDENTITY_MISMATCH);
    assert.match(refused.message, /is not permguard:\/\/acme.com\/global\/eu-west-1\/data-plane\/billing-dp-01/);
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
  const other = await grpcDataPlane(pki, "tls", pki.issue("gdp-other", "DNS:localhost,URI:permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02", { usage: "serverAuth" }));
  // With a credential, whose own handshake tells the listener's profile, and without one.
  const clients = [
    new Client(other.url, { resource: DATA_PLANE, credentials: Credentials.fromSecretKeyFile(secretKeyFile()), caFile: pki.caFile, platformEndpoint: world.endpoint, expectIdentifier: true }),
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

test("a client signs in with one credential, from the environment or named, over TLS only", () => {
  const usage = (make: () => unknown) =>
    assert.throws(make, (error: unknown) => {
      assert.ok(error instanceof Refusal, String(error));
      assert.equal(error.code, Refusal.USAGE);
      return true;
    });
  const platformEndpoint = "https://platform.acme.test:11443";
  usage(() => Credentials.fromEnv({ PERMGUARD_PLATFORM_ENDPOINT: platformEndpoint }));
  usage(() => Credentials.fromEnv({ PERMGUARD_PLATFORM_ENDPOINT: platformEndpoint, PERMGUARD_SECRET_KEY_FILE: secretKeyFile(), SPIFFE_ENDPOINT_SOCKET: "unix:///tmp/agent.sock" }));
  usage(() => Credentials.fromEnv({ PERMGUARD_PLATFORM_ENDPOINT: platformEndpoint, PERMGUARD_TLS_CERT_FILE: orders.cert }));
  // A credential that gets its tokens needs the Platform Plane: `platformEndpoint` or PERMGUARD_PLATFORM_ENDPOINT.
  if (!process.env.PERMGUARD_PLATFORM_ENDPOINT) {
    usage(() => new Client("https://localhost:7443", { resource: DATA_PLANE, credentials: Credentials.fromEnv({ PERMGUARD_SECRET_KEY_FILE: secretKeyFile() }) }));
  }
  assert.ok(Credentials.fromEnv({ PERMGUARD_PLATFORM_ENDPOINT: platformEndpoint, PERMGUARD_SECRET_KEY_FILE: secretKeyFile() }));
  assert.ok(Credentials.fromEnv({ PERMGUARD_PLATFORM_ENDPOINT: platformEndpoint, PERMGUARD_TLS_CERT_FILE: orders.cert, PERMGUARD_TLS_KEY_FILE: orders.key }));

  // A secret key others may read is refused (SEC-015).
  const open = pki.path("open.key");
  writeFileSync(open, `access_key: ${ACCESS_KEY}\nsecret_key: ${SECRET_KEY}\n`);
  chmodSync(open, 0o644);
  if (process.platform !== "win32") {
    assert.throws(() => Credentials.fromSecretKeyFile(open), (error: unknown) =>
      error instanceof Refusal && error.code === Refusal.USAGE && error.message.includes(`the secret key file ${open}: may be read by others than its owner: chmod 600 it`));
    // The CLI's rule: the reader's own file is named, not linked to.
    chmodSync(open, 0o600);
    const linked = pki.path("linked.key");
    symlinkSync(open, linked);
    assert.throws(() => Credentials.fromSecretKeyFile(linked), (error: unknown) =>
      error instanceof Refusal && error.code === Refusal.USAGE && error.message.includes("is a link: name the file itself"));
  }

  const credentials = Credentials.fromSecretKeyFile(secretKeyFile());
  usage(() => new Client("http://localhost:7443", { resource: DATA_PLANE, credentials }));
  usage(() => new Client("grpc://localhost:7443", { resource: DATA_PLANE, credentials }));
  usage(() => new Client("https://localhost:7443", { credentials }));
  // The resource is a data plane's identifier, in its canonical form.
  usage(() => new Client("https://localhost:7443", { resource: "permguard://acme.com/global/eu-west-1/control-plane/billing", credentials }));
  assert.throws(() => new Client("https://localhost:7443", { resource: "permguard://ACME.com/global/eu-west-1/data-plane/billing-dp-01", credentials }), (error: unknown) => {
    assert.ok(error instanceof Refusal);
    assert.equal(error.code, "invalid_argument");
    return true;
  });
  // The Platform Plane is read over verified TLS only.
  usage(() => new Client("https://localhost:7443", { resource: DATA_PLANE, credentials, platformEndpoint: "http://platform.acme.test:11443" }));
});

test("an attestation holds exactly one URI SAN, and the key of its certificate", async () => {
  const twice = pki.issue("twice", `URI:${ORDERS},URI:permguard://acme.com/global/eu-west-1/application/other`);
  const plane = await dataPlane(pki, "tls");
  try {
    for (const files of [{ cert: twice.cert, key: twice.key }, { cert: orders.cert, key: twice.key }]) {
      const client = new Client(plane.url, {
        resource: DATA_PLANE,
        credentials: Credentials.fromFiles({ ...files }),
        caFile: pki.caFile,
        platformEndpoint: "https://localhost:1",
      });
      assert.equal((await refusal(client.evaluate(ask))).code, Refusal.USAGE);
      client.close();
    }
  } finally {
    await plane.close();
  }
});

test("the Platform Plane's document names the Authority Plane of its own org and partition", () => {
  const url = "https://ap.acme.test:8443";
  assert.deepEqual(authorityOf(platformDocument(url)), {
    identifier: "permguard://acme.com/global/eu-west-1/authority-plane",
    url,
    issuer: "https://issuer.acme.test",
  });
  for (const document of [
    { ...(platformDocument(url) as object), version: 2 },
    platformDocument("http://ap.acme.test:8443"),
    platformDocument(url, "permguard://acme.org/global/eu-west-1/authority-plane"),
    platformDocument(url, "permguard://acme.com/global/eu-west-1/control-plane/billing"),
  ]) {
    assert.throws(() => authorityOf(document), (error: unknown) => error instanceof Refusal && error.code === "malformed_response");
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
    new Client(plane.url, { resource: DATA_PLANE, credentials: Credentials.fromSpiffe({ socket, id }), caFile: pki.caFile, platformEndpoint: world.endpoint });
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
