// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import type { PeerCertificate } from "node:tls";
import type { Refusal } from "./errors";
import type {
  Configuration,
  EvaluateRequest,
  EvaluateResponse,
} from "./models";

export interface CallOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

/** How a client trusts the data plane's server certificate. */
export interface ServerTrust {
  /** The trust anchors, PEM; the system's when none. */
  ca?: string | Buffer;
  /** Checks the certificate beyond its DNS name: its URI SAN, with `expectIdentifier`. */
  checkServerIdentity?: (host: string, certificate: PeerCertificate) => Error | undefined;
  /** The refusal of the last server whose certificate was not the identifier expected. */
  mismatch?: { refused?: Refusal };
}

/** The TLS options of `trust`, only those it sets: Node refuses an option set to `undefined`. */
export function tlsOptionsOf(trust: ServerTrust): { ca?: string | Buffer; checkServerIdentity?: ServerTrust["checkServerIdentity"] } {
  return {
    ...(trust.ca === undefined ? {} : { ca: trust.ca }),
    ...(trust.checkServerIdentity === undefined ? {} : { checkServerIdentity: trust.checkServerIdentity }),
  };
}

export interface Transport {
  evaluate(
    request: EvaluateRequest,
    many: boolean,
    options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions,
  ): Promise<EvaluateResponse>;
  getConfiguration(
    options: Required<Pick<CallOptions, "timeoutMs">> & CallOptions,
  ): Promise<Configuration>;
  close(): void;
}
