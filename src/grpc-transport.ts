// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import { ChannelCredentials, type ClientOptions } from "@grpc/grpc-js";
import { GrpcTransport as ProtobufGrpcTransport } from "@protobuf-ts/grpc-transport";
import { RpcError, type RpcMetadata, type UnaryCall } from "@protobuf-ts/runtime-rpc";
import { isIP } from "node:net";
import * as tls from "node:tls";
import type { Attested, Listener } from "./credentials";
import { Refusal } from "./errors";
import { PolicyDecisionPointClient } from "./internal/grpc/v1/generated/permguard/data/v1/pdp.client";
import { GetConfigurationRequest } from "./internal/grpc/v1/generated/permguard/data/v1/pdp";
import type { Configuration, EvaluateRequest, EvaluateResponse } from "./models";
import type { TokenSource } from "./token-source";
import { type CallOptions, type ServerTrust, type Transport, tlsOptionsOf } from "./transport";
import { configurationFromProto, requestToProto, responseFromProto } from "./wire";

const ERROR_CLASS = "permguard-error-class";
const ERROR_CODE = "permguard-error-code";
const DPOP_NONCE = "dpop-nonce";
const SERVICE = "permguard.data.v1.PolicyDecisionPoint";

/**
 * A gRPC channel showing one attestation, with what it learnt: the listener's profile and the
 * DPoP nonce its replica gave it. A rotated certificate opens a new channel, so a certificate, its
 * token and the connection that shows them rotate together (SEC-020).
 */
interface Channel {
  transport: ProtobufGrpcTransport;
  client: PolicyDecisionPointClient;
  /** The digest of the attestation it shows; empty for none. */
  digest: string;
  listener?: Promise<Listener>;
  nonce?: string;
}

export class GrpcTransport implements Transport {
  private readonly secure: boolean;
  private channel: Channel | undefined;

  constructor(
    private readonly endpoint: URL,
    private readonly trust: ServerTrust,
    private readonly clientOptions: ClientOptions | undefined,
    private readonly source: TokenSource | undefined,
  ) {
    if ((endpoint.pathname !== "" && endpoint.pathname !== "/") || endpoint.search || endpoint.hash || endpoint.username || endpoint.password) {
      throw new TypeError("gRPC Permguard endpoint must not contain credentials, a path, query, or fragment");
    }
    this.secure = endpoint.protocol === "grpcs:";
  }

  async evaluate(
    request: EvaluateRequest,
    many: boolean,
    options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions,
  ): Promise<EvaluateResponse> {
    const message = requestToProto(request);
    const response = await this.call(many ? "EvaluateMany" : "Evaluate", options, (client, meta, call) =>
      (many ? client.evaluateMany : client.evaluate).call(client, message, { ...call, meta }),
    );
    return responseFromProto(response);
  }

  async getConfiguration(options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions): Promise<Configuration> {
    const response = await this.call("GetConfiguration", options, (client, meta, call) =>
      client.getConfiguration(GetConfigurationRequest.create(), { ...call, meta }),
    );
    return configurationFromProto(response);
  }

  close(): void {
    this.channel?.transport.close();
    this.channel = undefined;
  }

  /**
   * One unary call of `method`, with the client's credential when it has one: its token as
   * `authorization` and, toward a TLS listener, its proof as `dpop`, signed again once with the
   * replica's nonce when the plane asks for it.
   */
  private async call<O extends object>(
    method: string,
    options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions,
    start: (client: PolicyDecisionPointClient, meta: RpcMetadata, call: { timeout: number; abort?: AbortSignal }) => UnaryCall<object, O>,
  ): Promise<O> {
    refuseAborted(options.signal);
    const deadline = Date.now() + options.timeoutMs;
    try {
      const attested = await this.source?.attested();
      const channel = this.channelFor(attested);
      for (let attempt = 0; ; attempt += 1) {
        const meta: RpcMetadata = {};
        if (this.source !== undefined) {
          // A failed probe is tried again by the next call.
          channel.listener ??= probe(this.endpoint, attested, this.trust, options.timeoutMs).catch((error: unknown) => {
            channel.listener = undefined;
            throw error;
          });
          const htu = grpcUrl(this.endpoint, `/${SERVICE}/${method}`);
          Object.assign(meta, await this.source.headers(await channel.listener, attested, "POST", htu, channel.nonce));
        }
        const timeout = deadline - Date.now();
        if (timeout <= 0) throw new Refusal(Refusal.UNAVAILABLE, Refusal.TIMEOUT, `the data plane did not answer within ${options.timeoutMs}ms`);
        try {
          const finished = await start(channel.client, meta, { timeout, abort: options.signal });
          const nonce = first(finished.headers[DPOP_NONCE]) || first(finished.trailers[DPOP_NONCE]);
          if (nonce) channel.nonce = nonce;
          return finished.response;
        } catch (error) {
          if (!(error instanceof RpcError)) throw error;
          const nonce = first(error.meta[DPOP_NONCE]);
          if (nonce) channel.nonce = nonce;
          // RFC 9449, section 8, in Permguard's gRPC profile: signed again with the nonce, once.
          if (meta.dpop !== undefined && attempt === 0 && nonce && first(error.meta[ERROR_CODE]) === "use_dpop_nonce") continue;
          if (error.code === "UNAUTHENTICATED") this.source?.forget();
          throw error;
        }
      }
    } catch (error) {
      throw mapError(error, options.signal, this.trust);
    }
  }

  /** The channel showing `attested`; a new one, the old one closed, when the attestation changed. */
  private channelFor(attested: Attested | undefined): Channel {
    const digest = attested?.digest ?? "";
    if (this.channel?.digest === digest) return this.channel;
    this.channel?.transport.close();
    const credentials = this.secure
      ? ChannelCredentials.createSsl(
          this.trust.ca === undefined ? null : Buffer.from(this.trust.ca as string),
          attested === undefined ? null : Buffer.from(attested.key.reveal()),
          attested === undefined ? null : Buffer.from(attested.chain),
          this.trust.checkServerIdentity === undefined ? {} : { checkServerIdentity: this.trust.checkServerIdentity },
        )
      : ChannelCredentials.createInsecure();
    // The channel connects to the data plane itself: no proxy of the environment (`grpc_proxy`,
    // `https_proxy`, `http_proxy`) stands between it and the listener its connection is for.
    const clientOptions = { ...this.clientOptions, "grpc.enable_http_proxy": 0 };
    const transport = new ProtobufGrpcTransport({ host: this.endpoint.host, channelCredentials: credentials, clientOptions });
    this.channel = { transport, client: new PolicyDecisionPointClient(transport), digest };
    return this.channel;
  }
}

/**
 * The listener's profile, from a handshake of the client's own to the same address showing the
 * same attestation: the gRPC library does the channel's TLS itself, and a listener that asks for a
 * client certificate runs mTLS.
 */
function probe(endpoint: URL, attested: Attested | undefined, trust: ServerTrust, timeoutMs: number): Promise<Listener> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: endpoint.hostname,
        port: Number(endpoint.port || 443),
        servername: isIP(endpoint.hostname) ? undefined : endpoint.hostname,
        ALPNProtocols: ["h2"],
        ...tlsOptionsOf(trust),
        ...(attested === undefined ? {} : { cert: attested.chain, key: attested.key.reveal() }),
        timeout: timeoutMs,
      },
      () => {
        const listener = socket.getSharedSigalgs().length > 0 ? "mtls" : "tls";
        socket.destroy();
        resolve(listener);
      },
    );
    socket.on("timeout", () => socket.destroy(new Error(`no handshake within ${timeoutMs}ms`)));
    socket.on("error", (error) =>
      reject(
        error instanceof Refusal
          ? error
          : new Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, `the data plane could not be reached: ${error.message}`),
      ),
    );
  });
}

/// An abort, as the HTTP transport rejects one: a `DOMException` named `AbortError` (BUG-0304).
function abortError(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  if (reason instanceof Error && reason.name === "AbortError") return reason;
  return new DOMException("This operation was aborted", "AbortError");
}

/// A signal aborted before the call is refused before anything is sent: the gRPC library only
/// listens for an abort to come (BUG-0304).
function refuseAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw abortError(signal);
}

function mapError(error: unknown, signal: AbortSignal | undefined, trust: ServerTrust): Error {
  if (signal?.aborted) return abortError(signal);
  if (!(error instanceof RpcError)) {
    return error instanceof Error ? error : new Error(String(error));
  }
  const errorClass = first(error.meta[ERROR_CLASS]);
  const code = first(error.meta[ERROR_CODE]);
  // A status the data plane did not name is the transport's: a deadline that passed or a plane
  // never reached, said as over HTTP and in every Permguard SDK (BUG-0284).
  if (!errorClass && !code) {
    if (error.code === "DEADLINE_EXCEEDED") {
      return new Refusal(Refusal.UNAVAILABLE, Refusal.TIMEOUT, error.message, {
        grpcCode: error.code,
      });
    }
    if (error.code === "UNAVAILABLE") {
      // A server reached whose certificate is not the data plane expected: the gRPC library says so
      // only in its message, so the refusal the check made is the answer.
      if (trust.mismatch?.refused !== undefined) return trust.mismatch.refused;
      return new Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, error.message, {
        grpcCode: error.code,
      });
    }
  }
  return new Refusal(
    errorClass || grpcClass(error.code),
    code || error.code.toLowerCase(),
    error.message,
    { grpcCode: error.code },
  );
}

function first(value: string | string[] | undefined): string {
  return Array.isArray(value) ? (value[0] ?? "") : (value ?? "");
}

function grpcClass(code: string): string {
  if (code === "INVALID_ARGUMENT" || code === "OUT_OF_RANGE") {
    return "validation";
  }
  if (
    code === "FAILED_PRECONDITION" ||
    code === "ALREADY_EXISTS" ||
    code === "ABORTED"
  ) {
    return "conflict";
  }
  if (code === "UNAUTHENTICATED" || code === "PERMISSION_DENIED") {
    return "authorization";
  }
  if (code === "NOT_FOUND") return "not_found";
  if (code === "UNAVAILABLE" || code === "DEADLINE_EXCEEDED") {
    return "unavailable";
  }
  return "internal";
}

/**
 * The URL a gRPC call's DPoP proof names, the Planes' gRPC profile of RFC 9449:
 * `https://<host>:<port>/<service>/<method>`, on TLS whatever the endpoint's scheme says.
 */
export function grpcUrl(endpoint: URL, path: string): string {
  return `https://${endpoint.host}${path}`;
}
