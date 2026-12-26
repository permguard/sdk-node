// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import type { ClientOptions as GrpcClientOptions } from "@grpc/grpc-js";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import * as tls from "node:tls";
import { type Credential, uriSans, usage } from "./credential";
import { Refusal } from "./errors";
import { GrpcTransport } from "./grpc-transport";
import { HttpTransport } from "./http-transport";
import { Kind, PermguardId } from "./identifier";
import type { Configuration, EvaluateRequest, EvaluateResponse } from "./models";
import { TokenSource } from "./token-source";
import type { CallOptions, ServerTrust, Transport } from "./transport";

export interface ClientOptions {
  /**
   * The data plane's identifier, `permguard://{org}/{partition}/{region}/{tenant}/data-plane/{name}`: the
   * destination every token is asked for. Given by the caller, never taken from the server;
   * required with `credential`.
   */
  resource?: string;
  /** The one credential the client proves who it is with, a built-in of `Credential` or one of a package's own; none for a listener that asks for none. */
  credential?: Credential;
  /**
   * The Platform Plane's address, where a credential that exchanges at the token endpoint reads the
   * Authority Plane; `PERMGUARD_PLATFORM_ENDPOINT` when not set.
   */
  platformEndpoint?: string;
  /**
   * A PEM file of the authorities the data plane's, the Platform Plane's and the Authority Plane's
   * certificates are checked against, read when the client is built, and then the only trust; when
   * none, Node's bundled roots and the operating system's trusted store together, as Node's own
   * `--use-system-ca` trusts. An authority that constrains URI names is refused, naming the DNS
   * form to use.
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
    if (options.credential !== undefined) {
      if (!isCredential(options.credential)) throw usage("a credential implements `Credential`: `certificate()`, `proofKey()` and `token(request)`");
      if (resource === undefined) throw usage("a client with a credential names the data plane it asks: `resource`, its identifier");
      // A credential and its token travel only over TLS.
      if (!secure) throw usage("a credential is sent only over TLS: the endpoint is https:// or grpcs://");
    }
    if (options.expectIdentifier && (resource === undefined || !secure)) {
      throw usage("`expectIdentifier` checks the certificate of an https:// or grpcs:// endpoint against `resource`");
    }
    const ca = options.caFile !== undefined ? caOf(options.caFile) : secure ? defaultAuthorities() : undefined;
    const trust: ServerTrust = { ca, mismatch: {} };
    if (options.expectIdentifier) trust.checkServerIdentity = expecting(resource!, trust.mismatch!);
    const source =
      options.credential === undefined ? undefined : new TokenSource(options.credential, resource!, ca, platformEndpointOf(options.platformEndpoint));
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
  const identifier = PermguardId.parse(text);
  if (identifier.kind !== Kind.DATA_PLANE) {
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

/** Whether `value` answers the three questions of a credential. */
function isCredential(value: unknown): value is Credential {
  const held = value as Partial<Credential> | null;
  return typeof held?.certificate === "function" && typeof held.proofKey === "function" && typeof held.token === "function";
}

/**
 * The PEM authorities of the CA file at `path`, read now: every certificate it holds must read, and
 * an authority that constrains URI names is refused, naming the DNS form to use.
 */
function caOf(path: string): string {
  let pem: string;
  try {
    pem = readFileSync(path, "utf8");
  } catch (error) {
    throw usage(`the CA file ${path} cannot be read: ${error instanceof Error ? error.message : String(error)}`);
  }
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length === 0) throw usage(`the CA file ${path} holds no PEM certificate`);
  for (const block of blocks) {
    let certificate: X509Certificate;
    try {
      certificate = new X509Certificate(block);
    } catch (error) {
      throw usage(`the CA file ${path} holds a certificate that does not read: ${error instanceof Error ? error.message : String(error)}`);
    }
    checkNoUriSubtree(path, certificate);
  }
  return pem;
}

/**
 * What a client given no CA file trusts: Node's bundled roots and the operating system's trusted
 * store (`tls.getCACertificates("bundled")` and `"system"`, Node.js 22.15), each certificate once,
 * as Node's own `--use-system-ca` trusts. The system store carries the authorities an enterprise
 * installs, as the Go, .NET, Python and Rust SDKs trust the platform's store; the bundled roots
 * carry the public authorities where Node's system store does not, on macOS, whose own roots
 * Node does not read. Both empty is refused.
 */
export function defaultAuthorities(): string {
  const seen = new Set<string>();
  const authorities: string[] = [];
  for (const pem of [...tls.getCACertificates("bundled"), ...tls.getCACertificates("system")]) {
    // The same certificate from both sources, by its DER, whatever its PEM's line breaks.
    const der = pem.replace(/-----[^-]+-----|\s/g, "");
    if (seen.has(der)) continue;
    seen.add(der);
    authorities.push(pem);
  }
  if (authorities.length === 0) {
    throw usage("Node holds no trusted authority, bundled or of the operating system: name the authorities with `caFile`");
  }
  return authorities.join("\n");
}

/**
 * Refuses an authority whose name constraints state a URI subtree, permitted or excluded
 * (`req1-iam-community.md` Credentials, 1. Create the CA, as the server's own check): a TLS client
 * refuses every certificate with a URI SAN under a URI subtree, so no Plane serving its credential
 * could be reached. Never stripped, never skipped.
 */
function checkNoUriSubtree(path: string, certificate: X509Certificate): void {
  let names: boolean;
  try {
    names = constrainsUris(certificate.raw);
  } catch {
    throw usage(`the CA file ${path}: the name constraints of \`${oneLine(certificate.subject)}\` do not read`);
  }
  if (names) {
    throw usage(
      `the CA file ${path}: \`${oneLine(certificate.subject)}\` constrains URI names, which TLS clients cannot verify: ` +
        "every certificate with a URI SAN under it is refused, so no Plane serving its credential could be reached; " +
        "limit the CA with a DNS subtree, `nameConstraints=critical,permitted;DNS:<domain>`",
    );
  }
}

function oneLine(name: string): string {
  return name.split("\n").join(", ");
}

/** The DER of the name constraints extension's OID, 2.5.29.30. */
const NAME_CONSTRAINTS = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x1e]);

/**
 * Whether the certificate `der` states a `uniformResourceIdentifier` subtree in its name
 * constraints (RFC 5280, section 4.2.1.10): Certificate ::= SEQUENCE { tbsCertificate SEQUENCE {
 * …, extensions [3] SEQUENCE OF Extension }, … }, Extension ::= SEQUENCE { extnID, critical
 * BOOLEAN OPTIONAL, extnValue OCTET STRING }, NameConstraints ::= SEQUENCE { permittedSubtrees [0]
 * GeneralSubtrees OPTIONAL, excludedSubtrees [1] GeneralSubtrees OPTIONAL }, each GeneralSubtree a
 * SEQUENCE whose base, a GeneralName, is a URI under tag [6]. Throws on DER that does not read.
 */
export function constrainsUris(der: Buffer): boolean {
  const certificate = element(der, 0, der.length, 0x30);
  const tbs = element(der, certificate.start, certificate.end, 0x30);
  for (let at = tbs.start; at < tbs.end; ) {
    const field = element(der, at, tbs.end);
    at = field.end;
    if (field.tag !== 0xa3) continue;
    const extensions = element(der, field.start, field.end, 0x30);
    for (let next = extensions.start; next < extensions.end; ) {
      const extension = element(der, next, extensions.end, 0x30);
      next = extension.end;
      const id = element(der, extension.start, extension.end, 0x06);
      if (!der.subarray(extension.start, id.end).equals(NAME_CONSTRAINTS)) continue;
      let value = element(der, id.end, extension.end);
      if (value.tag === 0x01) value = element(der, value.end, extension.end);
      if (value.tag !== 0x04) throw new Error("the extension's value is no OCTET STRING");
      const constraints = element(der, value.start, value.end, 0x30);
      for (let list = constraints.start; list < constraints.end; ) {
        const subtrees = element(der, list, constraints.end);
        list = subtrees.end;
        if (subtrees.tag !== 0xa0 && subtrees.tag !== 0xa1) throw new Error("a name constraint is a subtree list");
        for (let one = subtrees.start; one < subtrees.end; ) {
          const subtree = element(der, one, subtrees.end, 0x30);
          one = subtree.end;
          if ((element(der, subtree.start, subtree.end).tag & 0xdf) === 0x86) return true;
        }
      }
    }
  }
  return false;
}

/** The DER element at `at`, before `end`: its tag, and where its content starts and ends. */
function element(der: Buffer, at: number, end: number, expected?: number): { tag: number; start: number; end: number } {
  if (at + 2 > end) throw new Error("truncated");
  const tag = der[at];
  if ((tag & 0x1f) === 0x1f || (expected !== undefined && tag !== expected)) throw new Error("unexpected tag");
  let length = der[at + 1];
  let start = at + 2;
  if (length >= 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 3 || start + count > end) throw new Error("length");
    length = 0;
    for (let index = 0; index < count; index++) length = length * 256 + der[start++];
  }
  if (length > end - start) throw new Error("truncated");
  return { tag, start, end: start + length };
}

/** The Platform Plane's address: the one given, else `PERMGUARD_PLATFORM_ENDPOINT`, else none. */
function platformEndpointOf(given: string | undefined): string | undefined {
  return (given ?? process.env.PERMGUARD_PLATFORM_ENDPOINT ?? "").trim() || undefined;
}

function timeout(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new TypeError("timeoutMs must be greater than zero");
  }
  return value;
}
