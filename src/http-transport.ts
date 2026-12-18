// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import * as http from "node:http";
import * as https from "node:https";
import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import type { Attested, Listener } from "./credentials";
import { classOfStatus, Refusal } from "./errors";
import { type Answer, exchange, header } from "./exchange";
import type { Configuration, EvaluateRequest, EvaluateResponse } from "./models";
import type { TokenSource } from "./token-source";
import { type CallOptions, type ServerTrust, type Transport, tlsOptionsOf } from "./transport";
import { configurationFromJson, requestToJson, responseFromJson } from "./wire";

const EVALUATION_PATH = "/access/v1/evaluation";
const EVALUATIONS_PATH = "/access/v1/evaluations";
const CONFIGURATION_PATH = "/.well-known/permguard-pdp-v1-configuration";
/** How many open connections a client keeps between calls. */
const MAX_IDLE_CONNECTIONS = 64;

/**
 * One connection to the data plane, with what it learnt: the listener's profile, from its own
 * handshake, and the DPoP nonce its replica gave it. A connection shows one attestation for its
 * life: a rotated certificate opens new connections, so a certificate, its token and the
 * connection that shows them rotate together (SEC-020).
 */
interface Connection {
  /** An agent of one socket: a request and its nonce retry go on the same connection. */
  agent: https.Agent;
  /** The digest of the attestation it shows; empty for none. */
  digest: string;
  socket?: Socket;
  nonce?: string;
}

export class HttpTransport implements Transport {
  private readonly base: URL;
  /** The agent of a client without a credential: its connections need no nonce. */
  private readonly shared: http.Agent;
  private idle: Connection[] = [];
  private closed = false;

  constructor(
    endpoint: URL,
    private readonly trust: ServerTrust,
    private readonly source: TokenSource | undefined,
  ) {
    // A path is where a gateway serves the data plane, its `public_url`: every call goes below it.
    if (endpoint.search || endpoint.hash || endpoint.username || endpoint.password) {
      throw new TypeError("HTTP Permguard endpoint must not contain credentials, a query, or fragment");
    }
    this.base = endpoint;
    this.shared =
      endpoint.protocol === "https:"
        ? new https.Agent({ keepAlive: true, ...tlsOptionsOf(trust) })
        : new http.Agent({ keepAlive: true });
  }

  async evaluate(
    request: EvaluateRequest,
    many: boolean,
    options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions,
  ): Promise<EvaluateResponse> {
    const body = JSON.stringify(requestToJson(request));
    return responseFromJson(await this.call("POST", many ? EVALUATIONS_PATH : EVALUATION_PATH, body, options));
  }

  async getConfiguration(options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions): Promise<Configuration> {
    return configurationFromJson(await this.call("GET", CONFIGURATION_PATH, undefined, options));
  }

  close(): void {
    this.closed = true;
    this.shared.destroy();
    for (const connection of this.idle) connection.agent.destroy();
    this.idle = [];
  }

  private async call(
    method: string,
    path: string,
    body: string | undefined,
    options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions,
  ): Promise<unknown> {
    const url = callUrl(this.base, path);
    const headers = body === undefined ? undefined : { "content-type": "application/json" };
    const init = { method, headers, body, timeoutMs: options.timeoutMs, signal: options.signal, peer: "the data plane" };
    const answer =
      this.source === undefined
        ? await exchange(url, { ...init, agent: this.shared })
        : await this.authorized(url, init, this.source);
    return decoded(answer);
  }

  /** A call with the client's credential, on a connection that shows its attestation. */
  private async authorized(
    url: URL,
    init: { method: string; headers?: Record<string, string>; body?: string; timeoutMs: number; signal?: AbortSignal; peer: string },
    source: TokenSource,
  ): Promise<Answer> {
    const attested = await source.attested();
    const connection = this.acquire(attested);
    let kept = true;
    try {
      const send = async () => {
        let proved = false;
        const answer = await exchange(url, {
          ...init,
          agent: connection.agent,
          prepare: async (socket) => {
            if (socket !== connection.socket) {
              connection.socket = socket;
              connection.nonce = undefined;
            }
            const sent = await source.headers(listenerOf(socket), attested, init.method, url.toString(), connection.nonce);
            proved = sent.dpop !== undefined;
            return sent;
          },
        });
        const nonce = header(answer, "dpop-nonce");
        if (nonce !== undefined) connection.nonce = nonce;
        return { answer, proved };
      };
      let { answer, proved } = await send();
      // RFC 9449, section 8: signed again with the replica's nonce, once, on the same connection.
      if (proved && answer.status === 401 && /error="use_dpop_nonce"/.test(header(answer, "www-authenticate") ?? "")) {
        ({ answer } = await send());
      }
      if (answer.status === 401) source.forget();
      return answer;
    } catch (error) {
      kept = false;
      throw error;
    } finally {
      this.release(connection, kept);
    }
  }

  /** An open connection showing `attested`, or a new one; those of an older attestation are closed. */
  private acquire(attested: Attested | undefined): Connection {
    const digest = attested?.digest ?? "";
    for (const stale of this.idle.filter((connection) => connection.digest !== digest)) stale.agent.destroy();
    this.idle = this.idle.filter((connection) => connection.digest === digest);
    return (
      this.idle.pop() ?? {
        agent: new https.Agent({
          keepAlive: true,
          maxSockets: 1,
          ...tlsOptionsOf(this.trust),
          ...(attested === undefined ? {} : { cert: attested.chain, key: attested.key.reveal() }),
        }),
        digest,
      }
    );
  }

  private release(connection: Connection, kept: boolean): void {
    if (!kept || this.closed || this.idle.length >= MAX_IDLE_CONNECTIONS) {
      connection.agent.destroy();
      return;
    }
    this.idle.push(connection);
  }
}

/** The listener's profile, from the connection's own handshake: one that asked for a client certificate runs mTLS. */
function listenerOf(socket: Socket): Listener {
  return (socket as TLSSocket).getSharedSigalgs().length > 0 ? "mtls" : "tls";
}

/** The answer's JSON, or the refusal it is. */
function decoded(answer: Answer): unknown {
  const raw = answer.body.toString("utf8");
  // The status first: an error body need not be JSON, a proxy's or the PDP's own `413` (BUG-0282).
  if (answer.status < 200 || answer.status >= 300) {
    let value: unknown;
    try {
      value = JSON.parse(raw);
    } catch {
      value = undefined;
    }
    throw refusal(answer.status, value, raw);
  }
  try {
    return JSON.parse(raw);
  } catch (error) {
    // An answer that does not read as the contract's: never a server not reached.
    throw new Refusal(Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, `the data plane's answer does not read: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function refusal(status: number, value: unknown, raw: string): Refusal {
  const payload = value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  // A body that is not a JSON object is the message as the server wrote it.
  const body = value === undefined ? raw.trim() : "";
  return new Refusal(
    text(payload.class) || classOfStatus(status),
    text(payload.code) || "http_status",
    text(payload.message) || body || http.STATUS_CODES[status] || "HTTP request failed",
    { httpStatus: status },
  );
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/**
 * The URL of the call to the operation at `path` of `endpoint`, the one its DPoP proof's `htu`
 * names: the endpoint, its path included and written without a trailing `/`, then `path`.
 */
export function callUrl(endpoint: URL, path: string): URL {
  return new URL(`${endpoint.origin}${endpoint.pathname.replace(/\/+$/, "")}${path}`);
}
