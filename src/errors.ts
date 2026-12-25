// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

export class Refusal extends Error {
  /** The class of a call that failed in the client: the data plane did not answer in time, or at all. */
  static readonly UNAVAILABLE = "unavailable";
  /** The code of a call whose timeout passed, the same on HTTP and gRPC and in every Permguard SDK. */
  static readonly TIMEOUT = "timeout";
  /** The code of a call whose server could not be reached, the same on HTTP and gRPC: `client.CONNECT_FAILED` of `codes.json`. */
  static readonly CONNECT_FAILED = "connect_failed";
  /** The code of a client configured or called wrongly: a credential missing, unreadable or given twice. */
  static readonly USAGE = "usage";
  /** The code of an answer that does not read as the contract's: the data plane's, the Platform Plane's document or the token answer. */
  static readonly MALFORMED_RESPONSE = "malformed_response";
  /** The class of a server reached that is not the Plane the client named. */
  static readonly CONFLICT = "conflict";
  /** The code of a server reached that is not the data plane named: its certificate does not name `resource` as its URI SAN. */
  static readonly IDENTITY_MISMATCH = "identity_mismatch";
  /** The code of a listener that asks for a client certificate a client whose credential shows none has not. */
  static readonly TLS_CLIENT_CERTIFICATE_REQUIRED = "tls_client_certificate_required";

  readonly errorClass: string;
  readonly code: string;
  readonly httpStatus?: number;
  readonly grpcCode?: string;
  /**
   * Why a Permguard ID, a prefix, a reference, a name or a SPIFFE ID is refused: the stable token
   * Permguard's vectors write beside the refusal, such as `no_tenant`; none for every other refusal.
   */
  readonly reason?: string;

  constructor(
    errorClass: string,
    code: string,
    message: string,
    details: { httpStatus?: number; grpcCode?: string; reason?: string } = {},
  ) {
    super(code ? `${code}: ${message}` : message);
    this.name = "Refusal";
    this.errorClass = errorClass;
    this.code = code;
    this.httpStatus = details.httpStatus;
    this.grpcCode = details.grpcCode;
    this.reason = details.reason;
  }
}

/** The class of a refusal an HTTP answer gives by its status alone, when its body names none. */
export function classOfStatus(status: number): string {
  if (status === 400 || status === 422) return "validation";
  if (status === 409) return "conflict";
  if (status === 401 || status === 403) return "authorization";
  if (status === 404) return "not_found";
  if (status === 503 || status === 504) return "unavailable";
  return "internal";
}
