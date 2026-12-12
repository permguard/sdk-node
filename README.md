<!--
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
-->

# Permguard Node.js SDK

[![npm](https://img.shields.io/npm/v/@permguard/permguard)](https://www.npmjs.com/package/@permguard/permguard)
[![ci](https://github.com/permguard/sdk-node/actions/workflows/sdk-node-ci.yml/badge.svg)](https://github.com/permguard/sdk-node/actions/workflows/sdk-node-ci.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-node/main/assets/readme/hero.png?v=3" alt="Permguard SDK for Node.js. Ask Permguard, from Node.js: the official Node.js client of the Permguard Policy Decision Point, Node.js 20 or newer, over HTTP or gRPC, Apache-2.0. Beside it, a TypeScript window creates a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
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

The SDK needs Node.js 20 or newer, and ships its TypeScript types.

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
A data plane that does not answer in time rejects with class `unavailable` and code `timeout`, one that cannot be reached with class `unavailable` and code `unreachable`, the same on HTTP and gRPC.
Cannot be reached means it never answered: a refused, reset or closed connection, a name that does not resolve, or a TLS handshake that fails.
A `context` or properties that are not a JSON object reject before the call with class `validation` and code `payload_malformed`.

Each decision's `context.evidence` says how the plane recorded it: its `mode`, its `status` and, once recorded, its `recordId` and `position`.
A request that sets `requestNonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `attestation`: the plane signs only for an authenticated caller, and refuses with `unauthenticated` rather than answer unsigned.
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

```typescript
const client = new Client("https://pdp.example.com", {
  timeoutMs: 5_000,
  headers: { authorization: `Bearer ${token}` },
});

const configuration = await client.getConfiguration();
const response = await client.evaluate(request, {
  timeoutMs: 1_000,
  signal: abortController.signal,
});
```

| Option              | Sets                                       |
| ------------------- | ------------------------------------------ |
| `timeoutMs`         | the timeout of every call                  |
| `headers`           | static headers, also sent as gRPC metadata |
| `tls`               | the TLS options for `https://`             |
| `grpcCredentials`   | the `ChannelCredentials` for `grpcs://`    |
| `grpcClientOptions` | the options of the gRPC client             |

Every call also takes its own `timeoutMs` and an `AbortSignal`.
`getConfiguration` reads the data plane's discovery document.

## Credentials

In production a data plane admits a call only with an access token of its cluster's Authority Plane, issued to a service account whose scopes include `decision.evaluate` on that data plane.
Obtain one with the account's access key and secret key, then send it on every call as `authorization: Bearer <token>`, with the header option above.

```sh
curl -s -u "$PERMGUARD_ACCESS_KEY:$PERMGUARD_SECRET_KEY" \
  -d grant_type=client_credentials \
  https://permguard.example:8443/authority/v1/token | jq -r .access_token
```

A token lasts an hour unless asked shorter: obtain another before it expires.
The development configurations Permguard ships grant `decision.evaluate` to everybody, so the quick start needs no token.
See the [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane) for service accounts, their scopes and keys.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the `pdp.proto` of Permguard `v0.1.34`, the tag [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names: CI fails when the copy in `src/proto` differs from it, and runs the tests against a data plane of that release over HTTP and gRPC.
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

`src/proto/permguard/data/v1/pdp.proto` is the canonical contract of the Permguard release `PERMGUARD_CONTRACT` names; `bash scripts/check-contract.sh src/proto/permguard/data/v1/pdp.proto` checks it, and the bindings are regenerated whenever it changes.
`bash scripts/e2e-server.sh` starts that release with a ledger the end-to-end tests ask (`E2E_HTTP=http://127.0.0.1:7443 E2E_GRPC=grpc://127.0.0.1:7443 npm run test:e2e`); `E2E_PORT_OFFSET` moves its ports when another server holds them.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Node.js and the Node.js logo are trademarks of the OpenJS Foundation, shown only to name the runtime this SDK is for.
