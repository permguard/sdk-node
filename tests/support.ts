// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// What the credential tests run against: a CA of their own and its certificates, written by
// `openssl` into a directory of the test's, and a Platform Plane, an Authority Plane and a data
// plane that check what the SDK sends as `req1-iam-community.md` says the real ones do: the token
// endpoint binds a token to the certificate or to the DPoP proof's key, a TLS listener asks a DPoP
// proof with its replica's nonce, an mTLS listener the certificate a token is bound to.

import {
  Metadata,
  Server as GrpcServer,
  ServerCredentials,
  type ServerUnaryCall,
  type ServerWritableStream,
  type ServiceDefinition,
  type sendUnaryData,
  status,
} from "@grpc/grpc-js";
import { BinaryWriter, WireType } from "@protobuf-ts/runtime";
import { execFileSync } from "node:child_process";
import {
  constants,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type JsonWebKey,
  randomBytes,
  sign,
  verify,
  X509Certificate,
} from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import * as https from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import * as pb from "../src/internal/grpc/v1/generated/permguard/data/v1/pdp";

export const DATA_PLANE = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
export const ORDERS = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";
export const ISSUER = "https://issuer.acme.test";
/** The Permguard ID a JWT of the test issuer maps to: a workload of the tenant `platform`'s pool `default`. */
export const BILLING = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** A JWT as an issuer of an `oidc` source writes one; its signature is the Authority Plane's to check. */
export function jwtOf(payload: object): string {
  const encoded = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${encoded({ alg: "ES256", typ: "JWT", kid: "k1" })}.${encoded(payload)}.c2lnbmF0dXJl`;
}

/** A directory of the test's, with a CA and the certificates the tests use, each with its key (mode 600). */
export class Pki {
  readonly dir = mkdtempSync(join(tmpdir(), "permguard-sdk-node-"));
  readonly ca: string;
  /** The CA's certificate file, as `caFile` names it. */
  readonly caFile: string;

  /** A CA of its own; `nameConstraints`, in OpenSSL's form (`permitted;DNS:localhost`), its critical name constraints when given. */
  constructor(nameConstraints?: string) {
    this.openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
      "-keyout", this.path("ca.key"), "-out", this.path("ca.pem"), "-subj", "/CN=acme test CA",
      "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
      ...(nameConstraints === undefined ? [] : ["-addext", `nameConstraints=critical,${nameConstraints}`]));
    this.ca = this.read("ca.pem");
    this.caFile = this.path("ca.pem");
  }

  path(name: string): string {
    return join(this.dir, name);
  }

  read(name: string): string {
    return readFileSync(this.path(name), "utf8");
  }

  /** A certificate `name.pem` and its key `name.key`, signed by the CA, with the SAN given. */
  issue(name: string, san: string, options: { key?: "ec" | "ed25519" | "rsa"; usage?: "serverAuth" | "clientAuth" } = {}): { cert: string; key: string } {
    const key = options.key ?? "ec";
    const newkey = key === "ec" ? ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"] : key === "rsa" ? ["-newkey", "rsa:2048"] : ["-newkey", "ed25519"];
    this.openssl("req", "-new", ...newkey, "-nodes", "-keyout", this.path(`${name}.key`), "-out", this.path(`${name}.csr`), "-subj", `/CN=${name}`);
    writeFileSync(this.path(`${name}.ext`), `subjectAltName=${san}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=${options.usage ?? "clientAuth"}\n`);
    this.openssl("x509", "-req", "-in", this.path(`${name}.csr`), "-CA", this.path("ca.pem"), "-CAkey", this.path("ca.key"),
      "-CAcreateserial", "-days", "2", "-extfile", this.path(`${name}.ext`), "-out", this.path(`${name}.pem`));
    chmodSync(this.path(`${name}.key`), 0o600);
    return { cert: this.path(`${name}.pem`), key: this.path(`${name}.key`) };
  }

  private openssl(...args: string[]): void {
    execFileSync("openssl", args, { stdio: "ignore" });
  }
}

/** The claims of a JWT, read as the mocks read them. */
export function claims(token: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8")) as Record<string, unknown>;
}

function thumbprint(jwk: JsonWebKey): string {
  const members = Object.keys(jwk).sort().map((name) => `${JSON.stringify(name)}:${JSON.stringify(jwk[name])}`);
  return createHash("sha256").update(`{${members.join(",")}}`).digest("base64url");
}

/** The SHA-256 of a peer certificate in DER, base64url: what `cnf.x5t#S256` names. */
export function x5tOf(raw: Buffer): string {
  return createHash("sha256").update(raw).digest("base64url");
}

/**
 * A DPoP proof checked as a Plane checks it (What a Plane checks): its header, signature, `htm`,
 * `htu`, `ath` beside a token and none without, and its `nonce`. The thumbprint of its key, or why
 * it is refused.
 */
export function checkProof(proof: string, expected: { method: string; url: string; token?: string; nonce?: string }): { jkt: string } | { refused: string } {
  const [head, body, signature] = proof.split(".");
  const header = JSON.parse(Buffer.from(head, "base64url").toString("utf8")) as { typ: string; alg: string; jwk: JsonWebKey };
  const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Record<string, unknown>;
  if (header.typ !== "dpop+jwt") return { refused: "typ" };
  const key = createPublicKey({ key: header.jwk, format: "jwk" });
  const data = Buffer.from(`${head}.${body}`);
  const bytes = Buffer.from(signature, "base64url");
  const valid =
    header.alg === "ES256"
      ? verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, bytes)
      : header.alg === "ES384"
        ? verify("sha384", data, { key, dsaEncoding: "ieee-p1363" }, bytes)
        : header.alg === "EdDSA"
          ? verify(null, data, key, bytes)
          : header.alg === "PS256" && verify("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, bytes);
  if (!valid) return { refused: "signature" };
  if (payload.htm !== expected.method || payload.htu !== expected.url) return { refused: `htm/htu ${payload.htm} ${payload.htu}` };
  const ath = expected.token === undefined ? undefined : createHash("sha256").update(expected.token).digest("base64url");
  if (payload.ath !== ath) return { refused: "ath" };
  if (typeof payload.jti !== "string" || typeof payload.iat !== "number") return { refused: "jti/iat" };
  if (payload.nonce !== expected.nonce) return { refused: "nonce" };
  return { jkt: thumbprint(header.jwk) };
}

/** An HTTPS server on loopback, its certificate `localhost`'s, asking a client certificate or not. */
export async function serve(
  pki: Pki,
  certificate: { cert: string; key: string },
  mode: "tls" | "ask" | "mtls",
  handle: (request: IncomingMessage, body: string, response: ServerResponse) => void,
): Promise<{ url: string; close: () => Promise<void> }> {
  const server = https.createServer(
    {
      cert: readFileSync(certificate.cert),
      key: readFileSync(certificate.key),
      ca: pki.ca,
      requestCert: mode !== "tls",
      rejectUnauthorized: mode === "mtls",
    },
    (request, response) => {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => handle(request, Buffer.concat(chunks).toString("utf8"), response));
    },
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `https://localhost:${port}`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

export function json(response: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  response.writeHead(status, { "content-type": "application/json", ...headers });
  response.end(JSON.stringify(body));
}

/** The Platform Plane's document, naming the Authority Plane at `url`. */
export function platformDocument(url: string, authority = "permguard://acme.com/global/eu-west-1/platform/authority-plane"): unknown {
  return {
    version: 1,
    platform: "permguard://acme.com/global/eu-west-1/platform/platform-plane",
    org: "acme.com",
    partition: "global",
    infrastructure: { sources: [{ name: "local", kind: "x509" }] },
    authority: { identifier: authority, url, issuer: ISSUER },
    audit: { identifier: "permguard://acme.com/global/eu-west-1/platform/audit-plane/default", peer: url, url, history: [] },
    inventory: { identifier: "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default", peer: url, url, history: [] },
    digest: "sha256:0",
  };
}

/** What the mock Authority Plane does differently from the real one, to see the SDK refuse it. */
export interface AuthorityQuirks {
  lifetime?: number;
  aud?: string;
  iss?: string;
  /** Binds a token to another certificate than the one shown. */
  wrongConfirmation?: boolean;
  /** Answers every ask with this status and OAuth error, read on each ask: set it to refuse from then on. */
  refuse?: { status: number; error: string };
}

/** One token the Authority Plane issued: what it was asked with and what it carries. */
export interface IssuedToken {
  clientId?: string;
  /** The JWT presented as a client assertion, when one was. */
  assertion?: string;
  certificate?: string;
  proof: boolean;
  tokenType: string;
  token: string;
}

/**
 * The token endpoint, as `req1-iam-community.md` Exchange a credential for a token and Present the
 * JWT at `/token` say: the certificate the handshake proved with its identifier as `client_id`, or
 * a JWT as a client assertion alone, which needs a DPoP proof and is admitted once; with a DPoP
 * proof, signed again with its nonce, a `DPoP` token bound to the proof's key, else a certificate's
 * `Bearer` token bound to the certificate.
 */
export async function authorityPlane(pki: Pki, quirks: AuthorityQuirks = {}): Promise<{ url: string; issued: IssuedToken[]; close: () => Promise<void> }> {
  const issued: IssuedToken[] = [];
  // The JWTs admitted: one presented again is refused, as a spent JWT is.
  const spent = new Set<string>();
  const signer = generateKeyPairSync("ed25519").privateKey;
  const nonce = randomBytes(8).toString("hex");
  const server = await serve(pki, pki.issue(`authority-${randomBytes(4).toString("hex")}`, "DNS:localhost", { usage: "serverAuth" }), "ask", (request, body, response) => {
    const form = new URLSearchParams(body);
    const url = `${server.url}/authority/v1/token`;
    if (quirks.refuse !== undefined) return json(response, quirks.refuse.status, { error: quirks.refuse.error });
    const peer = (request.socket as TLSSocket).getPeerCertificate();
    const shown = peer && peer.raw ? peer : undefined;
    const assertion = form.get("client_assertion") ?? undefined;
    let sub: string;
    if (assertion !== undefined) {
      // A client assertion alone authenticates the client: no certificate, no client_id, no other credential.
      if (form.get("client_assertion_type") !== JWT_BEARER || shown !== undefined || form.has("client_id") || request.headers.authorization) {
        return json(response, 400, { error: "invalid_request" });
      }
      if (request.headers.dpop === undefined) return json(response, 400, { error: "invalid_dpop_proof", error_description: "a JWT's token is bound to the caller's key" });
      if (spent.has(assertion)) return json(response, 401, { error: "invalid_client" });
      sub = BILLING;
    } else if (shown !== undefined && form.has("client_id")) {
      // Step 4: a `client_id`, when sent, is a SAN URI of the certificate, and becomes `sub`.
      if (!(shown.subjectaltname ?? "").split(", ").includes(`URI:${form.get("client_id")}`)) return json(response, 401, { error: "invalid_client" });
      sub = form.get("client_id")!;
    } else if (shown !== undefined) {
      // Step 4, an external PKI: no `client_id`; the lab's source maps the PKI's own names to `orders`.
      sub = ORDERS;
    } else {
      return json(response, 401, { error: "invalid_client" });
    }
    const proof = request.headers.dpop as string | undefined;
    let cnf: Record<string, string> | undefined;
    if (proof !== undefined) {
      const checked = checkProof(proof, { method: "POST", url, nonce });
      if ("refused" in checked) {
        if (checked.refused === "nonce") return json(response, 400, { error: "use_dpop_nonce" }, { "DPoP-Nonce": nonce });
        return json(response, 400, { error: "invalid_dpop_proof", error_description: checked.refused });
      }
      cnf = { jkt: checked.jkt };
    } else if (shown !== undefined) {
      cnf = { "x5t#S256": quirks.wrongConfirmation ? "not-the-certificate" : x5tOf(shown.raw) };
    }
    if (assertion !== undefined) spent.add(assertion);
    const now = Math.floor(Date.now() / 1000);
    const lifetime = quirks.lifetime ?? 600;
    const payload = {
      iss: quirks.iss ?? ISSUER,
      sub,
      client_id: sub,
      aud: quirks.aud ?? form.get("resource"),
      iat: now,
      exp: now + lifetime,
      jti: randomBytes(16).toString("hex"),
      authorization_details: [{ type: "https://permguard.com/authorization-details/scope", selector: "plane/data/tenant/platform/profile/native/*", actions: ["decision.evaluate"] }],
      ...(cnf === undefined ? {} : { cnf }),
    };
    const head = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "at+jwt", kid: "authority.tokens:test" })).toString("base64url");
    const input = `${head}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
    const token = `${input}.${sign(null, Buffer.from(input), signer).toString("base64url")}`;
    const tokenType = cnf?.jkt !== undefined ? "DPoP" : "Bearer";
    issued.push({ clientId: form.get("client_id") ?? undefined, assertion, certificate: shown && x5tOf(shown.raw), proof: proof !== undefined, tokenType, token });
    json(response, 200, { access_token: token, token_type: tokenType, expires_in: lifetime, scope: "decision.evaluate", authorization_details: payload.authorization_details }, proof === undefined ? {} : { "DPoP-Nonce": nonce });
  });
  return { url: server.url, issued, close: server.close };
}

/** One call a data plane admitted: how its token travelled, and the certificate the connection showed. */
export interface Admitted {
  scheme: string;
  profile: "dpop" | "certificate";
  certificate?: string;
  token: string;
  /** Whether it took a nonce retry. */
  connection: unknown;
}

/**
 * A data plane's HTTP listener, TLS or mTLS, checking a call's token as What a Plane checks and
 * Accept or refuse say: on TLS a `DPoP` token with its proof and the replica's nonce; on mTLS a
 * `Bearer` token bound to the certificate the connection shows.
 */
export async function dataPlane(pki: Pki, mode: "tls" | "mtls", certificate = pki.issue(`dp-${randomBytes(4).toString("hex")}`, `DNS:localhost,URI:${DATA_PLANE}`, { usage: "serverAuth" })) {
  const admitted: Admitted[] = [];
  const refusals: string[] = [];
  const nonce = randomBytes(8).toString("hex");
  const server = await serve(pki, certificate, mode, (request, _body, response) => {
    const verdict = checkCall({
      mode,
      authorization: request.headers.authorization ?? "",
      proof: request.headers.dpop as string | undefined,
      url: `${server.url}${request.url}`,
      method: request.method ?? "",
      nonce,
      peer: (request.socket as TLSSocket).getPeerCertificate()?.raw,
    });
    if ("refused" in verdict) {
      refusals.push(verdict.refused);
      const challenge = verdict.refused === "nonce" ? 'DPoP error="use_dpop_nonce"' : 'DPoP error="invalid_token"';
      return json(response, 401, { code: "unauthenticated", message: verdict.refused }, { "WWW-Authenticate": challenge, "DPoP-Nonce": nonce });
    }
    admitted.push({ ...verdict, connection: request.socket });
    json(response, 200, { decision: true }, { "DPoP-Nonce": nonce });
  });
  return { url: server.url, admitted, refusals, close: server.close };
}

/** The checks of What a Plane checks, steps 1 to 5, as far as a mock can make them. */
export function checkCall(call: {
  mode: "tls" | "mtls";
  authorization: string;
  proof: string | undefined;
  url: string;
  method: string;
  nonce: string;
  peer: Buffer | undefined;
}): Omit<Admitted, "connection"> | { refused: string } {
  const [scheme, token] = call.authorization.split(" ");
  if (!token) return { refused: "no token" };
  const carried = claims(token);
  // RFC 7519: `aud` is a string, or an array of them.
  const audiences = Array.isArray(carried.aud) ? carried.aud : [carried.aud];
  if (!audiences.includes(DATA_PLANE)) return { refused: "aud" };
  const cnf = carried.cnf as Record<string, string> | undefined;
  if (call.mode === "mtls") {
    if (scheme !== "Bearer" || call.proof !== undefined || cnf?.["x5t#S256"] === undefined) return { refused: "an mTLS listener takes a certificate's token" };
    if (call.peer === undefined || cnf["x5t#S256"] !== x5tOf(call.peer)) return { refused: "x5t" };
    return { scheme, profile: "certificate", certificate: x5tOf(call.peer), token };
  }
  if (scheme !== "DPoP" || cnf?.jkt === undefined || call.proof === undefined) return { refused: "a DPoP token travels with its proof" };
  const checked = checkProof(call.proof, { method: call.method, url: call.url, token, nonce: call.nonce });
  if ("refused" in checked) return checked;
  if (checked.jkt !== cnf.jkt) return { refused: "jkt" };
  return { scheme, profile: "dpop", token };
}

/** A data plane's gRPC listener, TLS or mTLS, checking each call as `checkCall` does. */
export async function grpcDataPlane(pki: Pki, mode: "tls" | "mtls", certificate = pki.issue(`gdp-${randomBytes(4).toString("hex")}`, `DNS:localhost,URI:${DATA_PLANE}`, { usage: "serverAuth" })) {
  const server = new GrpcServer();
  const admitted: Omit<Admitted, "connection">[] = [];
  const refusals: string[] = [];
  const nonce = randomBytes(8).toString("hex");
  let port = 0;
  const evaluate = (call: ServerUnaryCall<pb.EvaluateRequest, pb.EvaluateResponse>, callback: sendUnaryData<pb.EvaluateResponse>) => {
    const verdict = checkCall({
      mode,
      authorization: String(call.metadata.get("authorization")[0] ?? ""),
      proof: call.metadata.get("dpop")[0] as string | undefined,
      url: `https://localhost:${port}/permguard.data.v1.PolicyDecisionPoint/Evaluate`,
      method: "POST",
      nonce,
      peer: call.getAuthContext().sslPeerCertificate?.raw,
    });
    const trailers = new Metadata();
    trailers.set("dpop-nonce", nonce);
    if ("refused" in verdict) {
      refusals.push(verdict.refused);
      trailers.set("permguard-error-class", "authorization");
      trailers.set("permguard-error-code", verdict.refused === "nonce" ? "use_dpop_nonce" : "unauthenticated");
      callback({ code: status.UNAUTHENTICATED, details: verdict.refused, metadata: trailers });
      return;
    }
    admitted.push(verdict);
    callback(null, pb.EvaluateResponse.create({ decision: true }), trailers);
  };
  const service: ServiceDefinition = {
    evaluate: {
      path: "/permguard.data.v1.PolicyDecisionPoint/Evaluate",
      requestStream: false,
      responseStream: false,
      requestSerialize: (value: pb.EvaluateRequest) => Buffer.from(pb.EvaluateRequest.toBinary(value)),
      requestDeserialize: (bytes: Buffer) => pb.EvaluateRequest.fromBinary(bytes),
      responseSerialize: (value: pb.EvaluateResponse) => Buffer.from(pb.EvaluateResponse.toBinary(value)),
      responseDeserialize: (bytes: Buffer) => pb.EvaluateResponse.fromBinary(bytes),
    },
  };
  server.addService(service, { evaluate });
  const credentials = ServerCredentials.createSsl(
    mode === "mtls" ? Buffer.from(pki.ca) : null,
    [{ cert_chain: readFileSync(certificate.cert), private_key: readFileSync(certificate.key) }],
    mode === "mtls",
  );
  port = await new Promise<number>((resolve, reject) => server.bindAsync("127.0.0.1:0", credentials, (error, bound) => (error ? reject(error) : resolve(bound))));
  return {
    url: `grpcs://localhost:${port}`,
    admitted,
    refusals,
    close: () => new Promise<void>((resolve) => server.tryShutdown(() => resolve())),
  };
}

/** A SPIFFE Workload API at `socket` that gives `svids`, each its DER chain and PKCS#8 DER key. */
export async function workloadApi(socket: string, svids: { id: string; cert: string; key: string }[]) {
  const response = new BinaryWriter();
  for (const svid of svids) {
    const one = new BinaryWriter();
    one.tag(1, WireType.LengthDelimited).string(svid.id);
    one.tag(2, WireType.LengthDelimited).bytes(new X509Certificate(readFileSync(svid.cert)).raw);
    one.tag(3, WireType.LengthDelimited).bytes(createPrivateKey(readFileSync(svid.key)).export({ type: "pkcs8", format: "der" }));
    response.tag(1, WireType.LengthDelimited).bytes(one.finish());
  }
  const bytes = Buffer.from(response.finish());
  const asked: string[] = [];
  const server = new GrpcServer();
  const identity = (value: Buffer) => value;
  server.addService(
    {
      fetch: {
        path: "/SpiffeWorkloadAPI/FetchX509SVID",
        requestStream: false,
        responseStream: true,
        requestSerialize: identity,
        requestDeserialize: identity,
        responseSerialize: identity,
        responseDeserialize: identity,
      },
    },
    {
      fetch: (call: ServerWritableStream<Buffer, Buffer>) => {
        asked.push(String(call.metadata.get("workload.spiffe.io")[0]));
        if (call.metadata.get("workload.spiffe.io")[0] !== "true") {
          call.emit("error", { code: status.INVALID_ARGUMENT, details: "security header missing" });
          return;
        }
        call.write(bytes);
      },
    },
  );
  await new Promise<void>((resolve, reject) => server.bindAsync(socket, ServerCredentials.createInsecure(), (error) => (error ? reject(error) : resolve())));
  return {
    asked,
    close: async () => {
      server.forceShutdown();
    },
  };
}
