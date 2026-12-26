<!--
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
-->

# Permguard Node.js SDK

[![npm](https://img.shields.io/npm/v/@permguard/permguard)](https://www.npmjs.com/package/@permguard/permguard)
[![ci](https://github.com/permguard/sdk-node/actions/workflows/sdk-node-ci.yml/badge.svg)](https://github.com/permguard/sdk-node/actions/workflows/sdk-node-ci.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-node/main/assets/readme/hero.png?v=3" alt="Permguard SDK for Node.js. Ask Permguard, from Node.js: the official Node.js client of the Permguard Policy Decision Point, Node.js 22.15+, over HTTP or gRPC, Apache-2.0. Beside it, a TypeScript window creates a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
</p>

<p align="center">
  <a href="https://github.com/permguard/permguard"><b>Permguard</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#develop"><b>Develop</b></a>
</p>

**The official Node.js client of the Permguard Policy Decision Point.**

Before your code acts, it asks Permguard whether a subject may perform an action on a resource, and Permguard answers from the policies of a ledger.
This SDK is how JavaScript and TypeScript code on Node.js asks: one client for the native, stateless PDP interface `permguard.api.pdp.native.v1`, over HTTP/JSON or gRPC, with the same request and the same answer on both.

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-node/main/assets/readme/flow.png?v=2" alt="How a decision is asked. Your Node.js code asks before it acts: who, User alice; does what, read; on what, Document budget-2026. The Permguard Node.js SDK, one client with evaluate and evaluateMany, sends it as JSON to an http or https endpoint or over gRPC to a grpc or grpcs endpoint. The Permguard data plane, the PDP of the native v1 interface, decides with the policies of the ledger main-ledger in the zone acme, under the profile gateway, on Cedar, Rego or Dogwood. The answer is a permit, a deny, which is a normal answer, or a Refusal with its class and code." width="820">
</p>

<p align="center"><sub>Your code asks, the SDK carries the question, the data plane decides with the ledger's policies.</sub></p>

## Install

The SDK needs Node.js 22.15 or newer, and ships its TypeScript types.

```bash
npm install @permguard/permguard
```

It needs a Permguard data plane to ask: by default it listens on port `7443`, for HTTP and gRPC alike.
See the [Permguard repository](https://github.com/permguard/permguard) to run one.

## Quick start

```typescript
import { Client, Refusal } from "@permguard/permguard";

// grpc:// or grpcs:// speaks gRPC; http:// or https:// speaks JSON.
const client = new Client("grpc://localhost:7443");

try {
  const response = await client.evaluate({
    zone: "acme",
    ledger: "main-ledger",
    subject: { type: "User", id: "alice" },
    resource: { type: "Document", id: "budget-2026" },
    action: { name: "read" },
    requestId: "example-1",
  });
  console.log("permitted:", response.decision);
} catch (error) {
  if (error instanceof Refusal) {
    console.error(`refused: class=${error.errorClass} code=${error.code} message=${error.message}`);
  } else {
    throw error;
  }
} finally {
  client.close();
}
```

The package ships both an ES module and CommonJS.
The snippets here use top-level `await`, which needs an ES module; in CommonJS, put them in an `async` function, as [examples/cmd](examples/cmd/src/index.ts) does.
Set `PERMGUARD_PDP_URL` to point that example at another data plane.

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Field             | What it says                                                            |
| ----------------- | ----------------------------------------------------------------------- |
| `tenant`          | the tenant the zone belongs to; `platform` when left out                |
| `zone`, `ledger`  | the ledger whose policies decide, in its zone                           |
| `profile`         | the profile of the ledger's manifest that selects the partitions to run |
| `subject`         | who asks: a type and an id, with optional properties                    |
| `resource`        | what is acted on: a type and an id, with optional properties            |
| `action`          | what is done: a name, with optional properties                          |
| `context`         | any other fact the policies read, as a JSON object                      |
| `partitionInputs` | runtime data for the partitions of the profile, see below               |
| `requestId`       | your id for the call, given back in the answer                          |
| `requestNonce`    | asks for a signed response, see below                                   |

### The answer

A deny is not an error: it is a successful response with `decision === false`.
Validation, authorization, availability and server failures reject with `Refusal`, with their stable `errorClass` and `code`.
A data plane that does not answer in time rejects with class `unavailable` and code `timeout`, one that cannot be reached with class `unavailable` and code `connect_failed`, the same on HTTP and gRPC and in every Permguard SDK.
A client configured wrongly, a credential missing, unreadable or given twice, rejects with class `validation` and code `usage`.
Cannot be reached means it never answered: a refused, reset or closed connection, a name that does not resolve, or a TLS handshake that fails.
A `context` or properties that are not a JSON object reject before the call with class `validation` and code `payload_malformed`.

Each decision's `context.evidence` says how the plane recorded it: its `mode`, its `status` and, once recorded, its `recordId` and `position`.
A request that sets `requestNonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `attestation`: the plane signs only for a caller with a credential, and refuses with `unauthenticated` rather than answer unsigned.
A set nonce is sent as it is on both transports, even an empty one, which the plane refuses rather than take for none; so are an empty `profile` and an empty evaluation `requestId`.

## Partition inputs

Runtime data is addressed to the partition name the ledger's profile declares:

```typescript
const response = await client.evaluate({
  zone: "acme",
  ledger: "main-ledger",
  partitionInputs: {
    cedar: {
      type: "permguard.cedar.entities.v1",
      data: [
        {
          uid: { type: "Team", id: "engineering" },
          attrs: { active: true },
          parents: [],
        },
      ],
    },
  },
});
```

The key is a partition name from the selected profile.
`type` asserts the partition's input contract; it does not select a policy runtime.

## Many evaluations at once

Set the defaults on the request, list the `evaluations`, and call `evaluateMany`:

```typescript
import { EvaluationsSemantic } from "@permguard/permguard";

const response = await client.evaluateMany({
  zone: "acme",
  ledger: "main-ledger",
  subject: { type: "User", id: "alice" },
  evaluations: [
    {
      resource: { type: "Document", id: "budget-2026" },
      action: { name: "read" },
      requestId: "read",
    },
    {
      resource: { type: "Document", id: "budget-2026" },
      action: { name: "update" },
      requestId: "update",
    },
  ],
  options: { evaluationsSemantic: EvaluationsSemantic.ExecuteAll },
});
```

An evaluation with no `partitionInputs` inherits the request's.
An explicit empty object replaces them with no inputs, and the SDK keeps that difference over HTTP and gRPC.

## Endpoints and options

| Endpoint   | Transport                                      |
| ---------- | ---------------------------------------------- |
| `http://`  | JSON over HTTP                                 |
| `https://` | JSON over HTTPS                                |
| `grpc://`  | `permguard.data.v1.PolicyDecisionPoint`        |
| `grpcs://` | `permguard.data.v1.PolicyDecisionPoint` on TLS |

An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.

```typescript
import { Client, Credential } from "@permguard/permguard";

const client = new Client("grpcs://dp-01.billing.acme.internal:7443", {
  resource: "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
  credential: Credential.fromEnv(),
  timeoutMs: 5_000,
});

const configuration = await client.getConfiguration();
const response = await client.evaluate(request, {
  timeoutMs: 1_000,
  signal: abortController.signal,
});
```

| Option              | Sets                                                                                                                     |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `resource`          | the data plane's identifier, the destination of every token; required with a credential, never taken from the server     |
| `credential`        | the one credential the client proves who it is with, see Credential                                                      |
| `platformEndpoint`  | the Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                                 |
| `caFile`            | a PEM file of the authorities every server is checked against, read when the client is built; the system's otherwise     |
| `expectIdentifier`  | the data plane's certificate must name `resource` as its one URI SAN, else `identity_mismatch` before anything is sent   |
| `timeoutMs`         | the timeout of every call, five seconds by default                                                                       |
| `grpcClientOptions` | the options of the gRPC client; the client never goes through a proxy                                                    |

Every call also takes its own `timeoutMs` and an `AbortSignal`.
`getConfiguration` reads the data plane's discovery document.

Without `caFile` the client trusts Node.js's bundled roots and the operating system's trusted store together, each certificate once, as Node.js's own `--use-system-ca` does (`tls.getCACertificates("bundled")` and `"system"`).
The system's store carries the authorities an organisation installs: the store OpenSSL reads on Linux (`/etc/ssl/certs`, or `SSL_CERT_FILE` and `SSL_CERT_DIR`), the trusted root stores on Windows, and the certificates marked trusted in the keychains on macOS, where Node.js does not read the roots macOS ships and the bundled roots stand for them.
With `caFile`, that file is the only trust; with neither list holding a certificate, the client is refused with `usage`.
`caFile` refuses, with `usage` before any connection, a file holding a certificate that does not read or an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of the CA of an `x509` Identity Source.

## Credential

A data plane admits a call only with an access token of the Authority Plane, for that very data plane.
The client asks its credential for that token, for the `resource` you name, holds it, and asks a new one when a third of its lifetime is left.
It never takes the destination from what a server says, and it never sends a token anywhere but to the data plane it was asked for.

| Credential  | Environment                                                                                          | In code                                                                |
| ----------- | ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Certificate | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`; `PERMGUARD_CREDENTIAL_CHAIN`, intermediates | `Credential.fromFiles({ cert, key, chain })`                           |
| SPIFFE      | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`; `PERMGUARD_CREDENTIAL_SPIFFE_ID` when it gives several SVIDs   | `Credential.fromSpiffe({ socket, spiffeId })`                          |
| JWT         | `PERMGUARD_CREDENTIAL_JWT_FILE`: a JWT of an `oidc` Identity Source, read again for each token       | `Credential.fromJwtFile(path)`, `Credential.fromJwtProvider(provider)` |
| Token       | none: a token given with the key it is bound to, never renewed                                       | `Credential.fromToken(token, { key })`, `({ cert })`                   |

`Credential.fromEnv()` takes the one credential the environment names; none, or more than one, is refused with code `usage`, naming the variables.
These are the variables every Permguard SDK, the CLI and a Host read for a credential.
`SPIFFE_ENDPOINT_SOCKET` alone names none; `Credential.fromSpiffe()` reads it only when the code names no socket.
A private key or a JWT file is read only as the Permguard CLI reads its own: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A credential that exchanges at the token endpoint, a certificate, an SVID or a JWT, also needs the Platform Plane's address, `PERMGUARD_PLATFORM_ENDPOINT`, or the client's `platformEndpoint`: the SDK reads there the Authority Plane's address and the issuer its tokens carry, once at start and again every five minutes; without it, the first token asked is refused `usage`, naming both.
Of the Platform Plane's document the SDK checks what the specification asks a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and `issuer`; it ignores every other member.
It holds the Authority Plane it read first: a later document that names another is another installation, never followed, and nothing is sent toward it; a new address or issuer of the one held applies at once.
Before it asks a token, the SDK refuses with `usage` a `resource` outside the Authority Plane's org and partition, so no credential is ever shown to another installation.
The certificate and its key are read when the credential is made, so a missing or wrong file is refused at start, and again whenever they change; an SVID is read again at half its validity.
While what is read holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.

```bash
PERMGUARD_PLATFORM_ENDPOINT=https://platform.acme.com:11443
PERMGUARD_CREDENTIAL_CERT=/etc/orders/permguard/orders.pem
PERMGUARD_CREDENTIAL_KEY=/etc/orders/permguard/orders.key
```

A certificate, or an SVID, is the credential of a workload: its Permguard ID as its one `permguard://` URI SAN, such as `permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders`, an SVID's SPIFFE ID, or names of an external PKI's own, DNS names or a URI, that its Identity Source's rules map to one.
At the token endpoint it sends its Permguard ID, or the SVID's SPIFFE ID, as `client_id`; a certificate an external PKI names by its own names alone is sent without a `client_id`, and its Identity Source's mapping rules name it at the Authority Plane.
A certificate naming two Permguard IDs is refused when the credential is made: a credential proves one.
The SDK always offers it on the wire, and asks the token of the listener's profile, which the TLS handshake tells:

| Credential          | Listener in TLS                                                         | Listener in mutual TLS                                         |
| ------------------- | ----------------------------------------------------------------------- | -------------------------------------------------------------- |
| Certificate or SVID | `Authorization: DPoP`, a token bound to the key, and a proof            | `Authorization: Bearer`, a token bound to the certificate      |
| JWT                 | `Authorization: DPoP`, a token bound to a key the SDK made, and a proof | refused, code `tls_client_certificate_required`, nothing asked |

A DPoP proof is signed with the credential's proof key, EC P-256 or P-384, Ed25519 or RSA, and carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, in [tests/vectors](tests/vectors): an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.
A JWT is presented at the token endpoint as a client assertion with a DPoP proof of an EC P-256 key the SDK makes and keeps in memory; it is spent there, so the file or the provider is asked again for each token, and one already used is refused `invalid_client`, a JWT to replace.
A rotated certificate gets its own token and its own connections, so a certificate, its token and the connection that shows them rotate together.
A token the Authority Plane issues for another destination, by another issuer or bound to another key than the one asked is never sent: the call is refused with code `unauthenticated`.

`Credential.fromToken(token, { key })` sends a `DPoP` token you got elsewhere, `key` the `ProofKey` its `cnf.jkt` names, with a proof of each request; `Credential.fromToken(token, { cert })` sends a certificate-bound one beside `cert`, the `Certificate` with its key, toward listeners that ask for one.
Both are objects in memory, never a file's path: where a key comes from, a file, a vault or a hardware module, is yours, and `ProofKey.fromPem(pem)` and `Certificate.fromPem(chain, key)` read a PEM you hold:

```typescript
import { readFileSync } from "node:fs";
import { Certificate, Credential, ProofKey } from "@permguard/permguard";

const byKey = Credential.fromToken(token, { key: ProofKey.fromPem(readFileSync("given.key")) });
const byCertificate = Credential.fromToken(token, {
  cert: Certificate.fromPem(readFileSync("orders.pem", "utf8"), readFileSync("orders.key", "utf8")),
});
```

A token given is never renewed: it is refused `usage` when it is given unless it is an access token (`typ` `at+jwt`) bound to the key given, with an `exp` and an `aud`, a string or an array of one.
Before anything is sent, one for another `resource` is refused `usage`, a certificate-bound one toward a TLS listener `usage`, and an expired one `unauthenticated`: no token travels without its key.
A credential travels only over TLS: a client with one is refused on `http://` and `grpc://`.
The development configurations Permguard ships grant `decision.evaluate` to everybody, so the quick start needs no credential.
See the [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane) for Identity Sources, identities and permissions.

### A credential of your own

`Credential` is an interface, and a package of your own adds a credential by implementing it, for an Authority Plane of another product or a cloud's workload identity, with no change to the SDK.
The client asks it three questions:

| Method           | The client asks                                                                                           |
| ---------------- | --------------------------------------------------------------------------------------------------------- |
| `certificate()`  | the `Certificate` to show on each new connection, `Certificate.fromPem(chain, key)`; `undefined` for none |
| `proofKey()`     | the `ProofKey` its DPoP proofs are signed with, `ProofKey.generate()` for a key made in memory            |
| `token(request)` | a `Token` for `request.resource`, bound as `request.binding` asks, `"dpop"` or `"certificate"`            |

A `Token` is its `value`, its `type`, `"DPoP"` or `"Bearer"`, its `expiresAt`, and `bound`, the thumbprint it is bound to: the proof key's `jkt` for `DPoP`, the certificate's `x5t#S256` for `Bearer`.
The client refuses a token of another type or bound to another key, `unauthenticated`, and never sends it; it holds the token, renews it when a third of its lifetime is left, never past the certificate's end, and drops it when a Plane refuses it.
While the Authority Plane is unavailable, a refusal of class `unavailable`, the token held serves until it ends; any other failure to get a new one drops it.
`request.endpoint` exchanges at the token endpoint of the Authority Plane the Platform Plane names, as the built-ins do: `exchangeCertificate()` with the certificate the connection shows, `exchangeAssertion(jwt)` with a JWT and a DPoP proof of the proof key.

An example, written here only: a workload whose platform hands it a JWT of an `oidc` Identity Source over a local endpoint.

```typescript
import { type Certificate, type Credential, ProofKey, type Token, type TokenRequest } from "@permguard/permguard";

/** A JWT the platform hands this workload at a local endpoint, exchanged at the Authority Plane for a token bound to a key it makes once. */
class HandedJwt implements Credential {
  private readonly key = ProofKey.generate();

  constructor(private readonly url: string) {}

  async certificate(): Promise<Certificate | undefined> {
    return undefined;
  }

  async proofKey(): Promise<ProofKey> {
    return this.key;
  }

  async token(request: TokenRequest): Promise<Token> {
    // A JWT is spent at the token endpoint: one asked of the platform for each token.
    const answer = await fetch(this.url, { signal: AbortSignal.timeout(5_000) });
    return request.endpoint.exchangeAssertion((await answer.text()).trim());
  }
}
```

`new Client(endpoint, { resource, credential: new HandedJwt("http://127.0.0.1:8080/jwt") })` takes it as it takes a built-in; with no certificate to show, it reaches TLS listeners only, as a built-in JWT does.

### Proving which data plane answered

The SDK trusts the server by its DNS name, as any HTTPS client.
Where a decision must be proved to come from that data plane, `expectIdentifier: true` also checks that the server's certificate names `resource` as its URI SAN, on every connection, HTTP and gRPC: any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`, `grpc_proxy`): a connection is what its listener's profile, its certificate and its DPoP nonce belong to.

## Permguard IDs, references and selectors

Permguard names every Plane, Host, identity pool and object of a pool by a Permguard ID, `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`: the tenant `platform` or an Account ID of 16 digits, a singleton Plane never named, every instance always named, and a name a UUID v7 or a chosen name.
A Control or Data Plane resource sits under the resource profile `profile/native`, the only one.
The SDK reads and writes them in their one canonical form, and refuses any other spelling, never normalising it: `invalid_argument`, or `invalid_selector` for a selector.
A Permguard ID, a prefix, a reference, a name or a SPIFFE ID refused names its `reason`, the stable token of Permguard's vectors, such as `no_tenant` for the form before Permguard IDs.
Every constructor takes a `Tenant`, a `Kind`, an `ObjectKind` and a `Name`, each read in its one spelling with its `parse` or taken from its constants, so a part that was never checked cannot be written: TypeScript refuses a plain string, and JavaScript gets a `TypeError`.

```typescript
import { Kind, Name, ObjectKind, PermguardId, PermguardIdPrefix, Reference, Resource, Scope, Selector, Tenant } from "@permguard/permguard";

const scope = new Scope("acme.com", "global", "eu-west-1");
const dataPlane = PermguardId.instance(scope, Tenant.PLATFORM, Kind.DATA_PLANE, Name.parse("billing-dp-01"));
// permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
PermguardId.poolObject(scope, Tenant.PLATFORM, Name.parse("default"), ObjectKind.WORKLOAD, Name.parse("billing")).toSpiffe();
// spiffe://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing
PermguardIdPrefix.forInstances(scope, Tenant.parse("1048293746102938"), Kind.CONTROL_PLANE).toString();
// permguard://acme.com/global/eu-west-1/1048293746102938/control-plane/
const zone = Reference.of({ identifier: dataPlane, tenant: Tenant.PLATFORM, zone: "invoices" });
// permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01/tenants/platform/profile/native/zones/invoices
const resource = Resource.of({ plane: "data", tenant: "platform", zone: "0198f2aa-0000-7000-8000-000000000010" });
Selector.parse("plane/data/tenant/platform/profile/native/*").covers(resource); // true
Selector.parse("plane/data/tenant/platform/zone/0198f2aa-0000-7000-8000-000000000010/*"); // refused: no profile
```

| Type                | What it is                                                                                                              |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `PermguardId`       | a Plane, a Host, an identity pool or a pool's object, with `singleton`, `instance`, `identityPool`, `poolObject`        |
| `PermguardIdPrefix` | whole segments ending with `/`, with `forScope`, `forTenant`, `forInstances`, `forPool`, `forPoolObjects` and `covers`  |
| `Tenant`            | `Tenant.PLATFORM` or an Account ID, always the fourth segment                                                           |
| `Kind`              | the fifth segment, one constant per kind, with its `naming`, `port` and `platformOnly`                                  |
| `ObjectKind`        | the seventh segment, what an identity pool holds, one constant per object kind                                          |
| `Name`              | a name, a pool or an object's id: a UUID v7 or a chosen name                                                            |
| `Scope`             | `{org}/{partition}/{region}`, where a resource was created                                                              |
| `Reference`         | a Plane's identifier, then its tenant, its zone and, below a Control Plane, a ledger, read or made with `of`            |
| `Resource`          | what a call names: `host`, or `plane/<plane>[/tenant/<t>[/profile/native/zone/<z>[/ledger/<l>]]]`                       |
| `Selector`          | what a scope reaches, segment by segment, with `covers`                                                                 |

A prefix reads back its `region`, `tenant`, `kind`, `pool` and `objectKind`, each `undefined` where the prefix stops before it.
`forInstances` refuses a singleton's kind, below which nothing lies, with the reason `covers_nothing`, and a kind only `platform` has under an Account ID with `platform_kind`.
The SDK never generates a name: a UUID v7 is generated once, by the server that creates the resource.
Every kind and object kind of the grammar is read, Enterprise's included; which a Plane serves is the Plane's.
They are tested against the shared vectors of Permguard's contracts, as Permguard's own parser and every other SDK are.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `src/proto`, its shared vectors of identifiers, selectors and DPoP proofs, in `tests/vectors`, and its registry of stable codes, in `tests/contracts`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane, over HTTP on TLS and gRPC on mutual TLS, with a certificate, and a JWT refused toward mutual TLS.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
It covers the decision interface: a request may ask for a signed response with `requestNonce`, and the answer carries the plane's `attestation` and each decision's `context.evidence`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

## Develop

```bash
npm ci
npm run generate-grpc
npm run typecheck
npm test
npm pack --dry-run
```

`src/proto/permguard/data/v1/pdp.proto` and `tests/vectors` are the contract of the Permguard `PERMGUARD_CONTRACT` names; `bash scripts/check-contract.sh src/proto/permguard/data/v1/pdp.proto` checks them, and the bindings are regenerated whenever the proto changes.
`bash scripts/e2e-server.sh` starts that Permguard twice, from its `config.local-tls.yml` and its `config.local-mtls.yml`, each with a ledger and the development identities' certificates the end-to-end tests use, its administrator's permissions attached with the CLI's `permguard authority identities permissions attach`, and writes `e2e.json` in the directory it prints, which `E2E_DIR=<directory> npm run test:e2e` reads.
It downloads a release; for a commit, name the directory of `permguard-all-in-one` and `permguard` built from it with `E2E_BIN_DIR`, and its checkout with `E2E_SOURCE`.
`E2E_PORT_OFFSET` moves every port when another server holds the usual ones, the mutual-TLS server's 200 above, and `scripts/e2e-server.sh stop <directory>` stops both servers.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Node.js and the Node.js logo are trademarks of the OpenJS Foundation, shown only to name the runtime this SDK is for.
