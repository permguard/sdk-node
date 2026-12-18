// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import type { ClientOptions as GrpcClientOptions } from "@grpc/grpc-js";
import { readFileSync } from "node:fs";
import * as tls from "node:tls";
import { claimsOf, type Credentials, uriSans, usage } from "./credentials";
import { Refusal } from "./errors";
import { GrpcTransport } from "./grpc-transport";
import { HttpTransport } from "./http-transport";
import { Identifier } from "./identifier";
import type { Configuration, EvaluateRequest, EvaluateResponse } from "./models";
import { TokenSource } from "./token-source";
import type { CallOptions, ServerTrust, Transport } from "./transport";

export interface ClientOptions {
  /**
   * The data plane's identifier, `permguard://{org}/{partition}/{region}/data-plane/{name}`: the
   * destination every token is asked for. Given by the caller, never taken from the server;
   * required with `credentials`.
   */
  resource?: string;
  /** The one credential the client signs in with; none for a listener that asks for none. */
  credentials?: Credentials;
  /**
   * The Platform Plane's address, where the client reads the Authority Plane its tokens are asked
   * of; `PERMGUARD_PLATFORM_ENDPOINT` when not set.
   */
  platformEndpoint?: string;
  /**
   * A PEM file of the authorities the data plane's, the Platform Plane's and the Authority Plane's
   * certificates are checked against, read when the client is built; the system's when none.
   */
  caFile?: string;
  /**
   * Checks that the data plane's certificate names `resource` as its URI SAN, beside its DNS
   * name: a decision then comes from that Plane.
   */
  expectIdentifier?: boolean;
  timeoutMs?: number;
  grpcClientOptions?: GrpcClientOptions;
}

export class Client {
  private readonly transport: Transport;
  private readonly timeoutMs: number;

  constructor(endpoint: string, options: ClientOptions = {}) {
    this.timeoutMs = timeout(options.timeoutMs ?? 5_000);
    let parsed: URL;
    try {
      parsed = new URL(endpoint);
    } catch (error) {
      throw new TypeError(
        `invalid Permguard endpoint: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (!parsed.hostname) {
      throw new TypeError("Permguard endpoint requires a host");
    }
    const secure = parsed.protocol === "https:" || parsed.protocol === "grpcs:";
    const resource = options.resource === undefined ? undefined : dataPlane(options.resource);
    if (options.credentials !== undefined) {
      if (resource === undefined) throw usage("a client with a credential names the data plane it asks: `resource`, its identifier");
      if (options.credentials.source.kind === "token") checkGivenToken(options.credentials.source.token.reveal(), resource);
      // A credential and its token travel only over TLS.
      if (!secure) throw usage("a credential is sent only over TLS: the endpoint is https:// or grpcs://");
    }
    if (options.expectIdentifier && (resource === undefined || !secure)) {
      throw usage("`expectIdentifier` checks the certificate of an https:// or grpcs:// endpoint against `resource`");
    }
    const ca = options.caFile === undefined ? undefined : caOf(options.caFile);
    const trust: ServerTrust = { ca, mismatch: {} };
    if (options.expectIdentifier) trust.checkServerIdentity = expecting(resource!, trust.mismatch!);
    const source =
      options.credentials === undefined
        ? undefined
        : new TokenSource(options.credentials, resource!, ca, platformEndpointOf(options.credentials, options.platformEndpoint));
    switch (parsed.protocol) {
      case "http:":
      case "https:":
        this.transport = new HttpTransport(parsed, trust, source);
        break;
      case "grpc:":
      case "grpcs:":
        this.transport = new GrpcTransport(parsed, trust, options.grpcClientOptions, source);
        break;
      default:
        throw new TypeError(
          `unsupported Permguard endpoint scheme ${parsed.protocol}`,
        );
    }
  }

  evaluate(
    request: EvaluateRequest,
    options: CallOptions = {},
  ): Promise<EvaluateResponse> {
    return this.transport.evaluate(request, false, this.options(options));
  }

  evaluateMany(
    request: EvaluateRequest,
    options: CallOptions = {},
  ): Promise<EvaluateResponse> {
    return this.transport.evaluate(request, true, this.options(options));
  }

  getConfiguration(options: CallOptions = {}): Promise<Configuration> {
    return this.transport.getConfiguration(this.options(options));
  }

  close(): void {
    this.transport.close();
  }

  private options(
    supplied: CallOptions,
  ): Required<Pick<CallOptions, "timeoutMs">> & CallOptions {
    return {
      ...supplied,
      timeoutMs: timeout(supplied.timeoutMs ?? this.timeoutMs),
    };
  }
}

/** `text`, refused unless it is a data plane's identifier: a token's destination is the Plane asked. */
function dataPlane(text: string): string {
  const identifier = Identifier.parse(text);
  if (identifier.kind !== "data-plane") {
    throw usage(`${text} is not a data plane's identifier: a client asks a data plane, and its token is for that data plane alone`);
  }
  return identifier.toString();
}

/**
 * The server's DNS name checked as always, then its URI SAN against `resource`: a server reached
 * that is not that data plane is refused `identity_mismatch`, class `conflict`, kept in `held` for
 * the gRPC library, which reports a failed handshake by its message alone.
 */
function expecting(resource: string, held: { refused?: Refusal }): ServerTrust["checkServerIdentity"] {
  return (host, certificate) => {
    const failed = tls.checkServerIdentity(host, certificate);
    if (failed !== undefined) return failed;
    const uris = uriSans(certificate.subjectaltname);
    held.refused = uris.includes(resource)
      ? undefined
      : new Refusal(
          Refusal.CONFLICT,
          Refusal.IDENTITY_MISMATCH,
          `the server at ${host} is not ${resource}: its certificate names ${uris.join(", ") || "no URI"}`,
        );
    return held.refused;
  };
}

/**
 * Refuses a given token that is not an access key's bearer for `resource`: an access token (`typ`
 * `at+jwt`), bound to no key (no `cnf`), whose `aud` is the resource; refused before anything is
 * sent, as in every Permguard SDK.
 */
function checkGivenToken(token: string, resource: string): void {
  const parts = token.split(".");
  let header: unknown;
  try {
    header = parts.length === 3 ? JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) : undefined;
  } catch {
    header = undefined;
  }
  const claims = claimsOf(token);
  if (claims === undefined || (header as { typ?: unknown } | undefined)?.typ !== "at+jwt") {
    throw usage("the token given is not an access token, a JWT of `typ` at+jwt");
  }
  if (claims.cnf !== undefined) {
    throw usage("the token given is bound to a key (`cnf`): only an access key's bearer is given; a credential with a key gets its own tokens");
  }
  if (claims.aud !== resource) throw usage(`the token given is not for ${resource}: its \`aud\` names another destination`);
}

/** The PEM authorities of the CA file at `path`, read now. */
function caOf(path: string): string {
  let pem: string;
  try {
    pem = readFileSync(path, "utf8");
  } catch (error) {
    throw usage(`the CA file ${path} cannot be read: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!pem.includes("-----BEGIN CERTIFICATE-----")) throw usage(`the CA file ${path} holds no PEM certificate`);
  return pem;
}

/** The Platform Plane's address of a credential that gets its tokens: the one given or `PERMGUARD_PLATFORM_ENDPOINT`. */
function platformEndpointOf(credentials: Credentials, given: string | undefined): string | undefined {
  if (credentials.source.kind === "token") return undefined;
  const endpoint = (given ?? process.env.PERMGUARD_PLATFORM_ENDPOINT ?? "").trim();
  if (!endpoint) {
    throw usage("the SDK finds the Authority Plane at the Platform Plane: `platformEndpoint` or PERMGUARD_PLATFORM_ENDPOINT");
  }
  return endpoint;
}

function timeout(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new TypeError("timeoutMs must be greater than zero");
  }
  return value;
}
