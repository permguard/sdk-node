// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import type { ClientOptions as GrpcClientOptions } from "@grpc/grpc-js";
import * as tls from "node:tls";
import { type Credentials, uriSans, usage } from "./credentials";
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
   * The trust anchors, PEM, of the data plane's, the Platform Plane's and the Authority Plane's
   * certificates; the system's when none.
   */
  ca?: string | Buffer;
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
      // A credential and its token travel only over TLS.
      if (!secure) throw usage("a credential is sent only over TLS: the endpoint is https:// or grpcs://");
    }
    if (options.expectIdentifier && (resource === undefined || !secure)) {
      throw usage("`expectIdentifier` checks the certificate of an https:// or grpcs:// endpoint against `resource`");
    }
    const trust: ServerTrust = {
      ca: options.ca,
      checkServerIdentity: options.expectIdentifier ? expecting(resource!) : undefined,
    };
    const source = options.credentials === undefined ? undefined : new TokenSource(options.credentials, resource!, options.ca);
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

/** The server's DNS name checked as always, then its URI SAN against `resource`. */
function expecting(resource: string): ServerTrust["checkServerIdentity"] {
  return (host, certificate) => {
    const failed = tls.checkServerIdentity(host, certificate);
    if (failed !== undefined) return failed;
    const uris = uriSans(certificate.subjectaltname);
    return uris.includes(resource)
      ? undefined
      : new Error(`the server at ${host} is not ${resource}: its certificate names ${uris.join(", ") || "no URI"}`);
  };
}

function timeout(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new TypeError("timeoutMs must be greater than zero");
  }
  return value;
}
