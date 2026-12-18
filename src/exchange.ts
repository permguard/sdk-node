// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// One HTTP request and its answer, as every call of the SDK makes it: to the data plane, the
// Platform Plane and the Authority Plane's token endpoint. The headers that depend on the
// connection, a token of the listener's profile and its DPoP proof, are asked once the connection
// is open and its handshake done, before anything is sent on it.

import * as http from "node:http";
import * as https from "node:https";
import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import { Refusal } from "./errors";

const MAX_ANSWER_BYTES = 16 << 20;

/** An answer: its status, headers and body, whatever the status. */
export interface Answer {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

export interface ExchangeInit {
  method: string;
  headers?: Record<string, string>;
  body?: string;
  agent: http.Agent;
  timeoutMs: number;
  signal?: AbortSignal;
  /** Who answers, as a refusal names it: `the data plane`. */
  peer: string;
  /** The headers of this request on `socket`, asked once its handshake is done. */
  prepare?: (socket: Socket) => Promise<Record<string, string>>;
}

/**
 * Sends one request to `url` and reads its answer. The timeout bounds the whole call, the headers
 * `prepare` asks included; a call that fails in the client is a refusal, `unavailable/timeout` or
 * `unavailable/connect_failed`, the same as over gRPC and in every Permguard SDK (BUG-0284), and the
 * caller's own abort stays an `AbortError`.
 */
export function exchange(url: URL, init: ExchangeInit): Promise<Answer> {
  const requester = url.protocol === "https:" ? https.request : http.request;
  return new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    const settle = (outcome: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      outcome();
    };
    const request = requester(
      url,
      {
        method: init.method,
        agent: init.agent,
        signal: init.signal,
        headers: {
          ...init.headers,
          accept: "application/json",
          ...(init.body === undefined ? {} : { "content-length": Buffer.byteLength(init.body).toString() }),
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_ANSWER_BYTES) {
            const oversized = new Refusal(Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, `the answer of ${init.peer} exceeds ${MAX_ANSWER_BYTES} bytes`);
            settle(() => reject(oversized));
            request.destroy(oversized);
            return;
          }
          chunks.push(chunk);
        });
        // A connection closed before the answer's end: without this, the call never settles.
        response.on("error", failed);
        response.on("end", () =>
          settle(() => resolve({ status: response.statusCode ?? 0, headers: response.headers, body: Buffer.concat(chunks) })),
        );
      },
    );
    // The timeout bounds the whole call, not the time between bytes (BUG-0309).
    const deadline = setTimeout(() => {
      timedOut = true;
      // With an error, so the request settles even when the answer had already begun.
      request.destroy(new Error(`timed out after ${init.timeoutMs}ms`));
    }, init.timeoutMs);
    deadline.unref();
    function failed(error: Error): void {
      settle(() => {
        if (error instanceof Refusal || init.signal?.aborted) {
          reject(error);
        } else if (timedOut) {
          reject(new Refusal(Refusal.UNAVAILABLE, Refusal.TIMEOUT, `${init.peer} did not answer within ${init.timeoutMs}ms`));
        } else {
          // An answer never given: a refused, reset or closed connection, a name that does not
          // resolve, a TLS handshake that fails.
          reject(new Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, `${init.peer} could not be reached: ${error.message}`));
        }
      });
    }
    request.on("error", failed);
    const prepare = init.prepare;
    if (prepare === undefined) {
      request.end(init.body);
      return;
    }
    request.on("socket", (socket: Socket) => {
      const send = () =>
        prepare(socket).then(
          (headers) => {
            for (const [name, value] of Object.entries(headers)) request.setHeader(name, value);
            request.end(init.body);
          },
          // A refusal of what to send stops the request before anything is sent on it.
          (error: Error) => request.destroy(error),
        );
      if (handshakeDone(socket)) {
        void send();
      } else {
        socket.once(url.protocol === "https:" ? "secureConnect" : "connect", () => void send());
      }
    });
  });
}

/** Whether `socket`, reused or new, has completed its connection and its TLS handshake. */
function handshakeDone(socket: Socket): boolean {
  if (socket.connecting) return false;
  const protocol = (socket as TLSSocket).getProtocol?.();
  return protocol === undefined ? true : protocol !== null && protocol !== "unknown";
}

/** A JSON body, or `undefined` when the body is none. */
export function jsonOf(answer: Answer): unknown {
  try {
    return JSON.parse(answer.body.toString("utf8"));
  } catch {
    return undefined;
  }
}

/** The one value of a header, when it has one. */
export function header(answer: Answer, name: string): string | undefined {
  const value = answer.headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}
