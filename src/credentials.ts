// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The one credential a client signs in with (`req1-iam-community.md` SDKs, Token profiles, The key
// is the identity): an access key, a certificate and its key, an X.509-SVID from the SPIFFE
// Workload API, or a token given by the caller. With all but the last, the SDK gets the token
// itself at the Authority Plane the Platform Plane names, for the one destination the caller names,
// and renews it before it expires; a given token is a bearer, never renewed.
//
// | Credential   | Environment                                        | Factory                           |
// | ------------ | -------------------------------------------------- | --------------------------------- |
// | Access key   | `PERMGUARD_SECRET_KEY_FILE`                        | `Credentials.fromSecretKeyFile`   |
// | Certificate  | `PERMGUARD_TLS_CERT_FILE`, `PERMGUARD_TLS_KEY_FILE` | `Credentials.fromFiles`           |
// | SPIFFE       | `SPIFFE_ENDPOINT_SOCKET`                           | `Credentials.fromSpiffe`          |
// | Token        |                                                    | `Credentials.fromToken`           |
//
// Every credential but a token also needs the Platform Plane's address, `PERMGUARD_PLATFORM_ENDPOINT`.
// Nothing here prints, traces or logs a secret, a key or a token.

import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { promises as fs, readFileSync, statSync } from "node:fs";
import { ProofKey } from "./dpop";
import { Refusal } from "./errors";
import { Secret } from "./secret";
import { WorkloadApi } from "./workload-api";

/** How the listener a connection reached authenticates its callers, as its handshake showed. */
export type Listener = "tls" | "mtls";

/** An attestation as read now: its certificate and key, and what a token is bound to. */
export interface Attested {
  /** The one URI SAN of its certificate: the `client_id` at the token endpoint. */
  readonly identifier: string;
  /** The certificate and the chain after it, PEM. */
  readonly chain: string;
  /** The private key, PEM PKCS#8: shown on a handshake, never printed. */
  readonly key: Secret;
  /** The SHA-256 of the certificate in DER, base64url: what `cnf.x5t#S256` names. */
  readonly x5t: string;
  /** The key a DPoP proof is signed with: its thumbprint is what `cnf.jkt` names. */
  readonly proofKey: ProofKey;
  /** When the certificate stops being valid, in seconds since the epoch: no token outlives it. */
  readonly notAfter: number;
  /** The SHA-256 of the certificate and the key: another digest is another attestation. */
  readonly digest: string;
}

/** What a credential is, as the SDK uses it. */
export type Source =
  | { kind: "access-key"; accessKey: string; secretKey: Secret }
  | { kind: "attestation"; read: () => Promise<Attested> }
  | { kind: "token"; token: Secret };

/** The one credential a client signs in with, and where it finds the Authority Plane. */
export class Credentials {
  private constructor(
    /** @internal */ readonly source: Source,
    /** The Platform Plane's address: where the Authority Plane is learnt; none for a given token. */
    readonly platformEndpoint: string | undefined,
  ) {}

  /**
   * The one credential the environment names: `PERMGUARD_SECRET_KEY_FILE`, `PERMGUARD_TLS_CERT_FILE`
   * with `PERMGUARD_TLS_KEY_FILE`, or `SPIFFE_ENDPOINT_SOCKET`, with `PERMGUARD_PLATFORM_ENDPOINT`.
   * None, or more than one, is refused: a client signs in with one credential.
   */
  static fromEnv(env: NodeJS.ProcessEnv = process.env): Credentials {
    const set = (name: string) => (env[name] ?? "").trim() || undefined;
    const secretKeyFile = set("PERMGUARD_SECRET_KEY_FILE");
    const cert = set("PERMGUARD_TLS_CERT_FILE");
    const key = set("PERMGUARD_TLS_KEY_FILE");
    const socket = set("SPIFFE_ENDPOINT_SOCKET");
    const platformEndpoint = set("PERMGUARD_PLATFORM_ENDPOINT");
    const named = [secretKeyFile && "PERMGUARD_SECRET_KEY_FILE", (cert || key) && "PERMGUARD_TLS_CERT_FILE and PERMGUARD_TLS_KEY_FILE", socket && "SPIFFE_ENDPOINT_SOCKET"].filter(Boolean);
    if (named.length !== 1) {
      throw usage(
        named.length === 0
          ? "the environment names no credential: PERMGUARD_SECRET_KEY_FILE, PERMGUARD_TLS_CERT_FILE and PERMGUARD_TLS_KEY_FILE, or SPIFFE_ENDPOINT_SOCKET"
          : `the environment names ${named.join(", ")}: a client signs in with one credential`,
      );
    }
    if (secretKeyFile) return Credentials.fromSecretKeyFile(secretKeyFile, { platformEndpoint });
    if (cert || key) {
      if (!cert || !key) throw usage("a certificate is named with its key: PERMGUARD_TLS_CERT_FILE and PERMGUARD_TLS_KEY_FILE");
      return Credentials.fromFiles({ cert, key, platformEndpoint });
    }
    return Credentials.fromSpiffe({ socket, platformEndpoint });
  }

  /** The certificate at `cert` and its private key at `key`, read again whenever they change. */
  static fromFiles(options: { cert: string; key: string; platformEndpoint?: string }): Credentials {
    const files = new AttestationFiles(options.cert, options.key);
    return new Credentials({ kind: "attestation", read: () => files.current() }, platform(options.platformEndpoint));
  }

  /** The access key and secret key of the key file `authority keys create` wrote. */
  static fromSecretKeyFile(path: string, options: { platformEndpoint?: string } = {}): Credentials {
    const text = readPrivate(path, "the secret key file").toString("utf8");
    const line = (name: string) =>
      text
        .split(/\r?\n/)
        .map((each) => each.trim())
        .find((each) => each.startsWith(`${name}:`))
        ?.slice(name.length + 1)
        .trim();
    const accessKey = line("access_key");
    const secretKey = line("secret_key");
    if (!accessKey?.startsWith("pgak_") || !secretKey?.startsWith("pgsk_")) {
      throw usage(`${path} holds no access key: an \`access_key: pgak_…\` and a \`secret_key: pgsk_…\` line, as \`permguard authority keys create\` writes them`);
    }
    return new Credentials({ kind: "access-key", accessKey, secretKey: new Secret(secretKey) }, platform(options.platformEndpoint));
  }

  /**
   * The X.509-SVID of the SPIFFE Workload API at `socket` (`SPIFFE_ENDPOINT_SOCKET` when left out),
   * the one of `id` when it gives several, fetched again at half its validity.
   */
  static fromSpiffe(options: { socket?: string; id?: string; platformEndpoint?: string } = {}): Credentials {
    const socket = options.socket ?? process.env.SPIFFE_ENDPOINT_SOCKET;
    if (!socket) throw usage("the SPIFFE Workload API is named by its socket: SPIFFE_ENDPOINT_SOCKET");
    const api = new WorkloadApi(socket, options.id);
    let held: { attested: Attested; until: number } | undefined;
    const read = async () => {
      // Held until half its validity, then fetched again: SPIRE rotates it before it ends.
      if (held === undefined || Date.now() >= held.until) {
        const { chain, key } = await api.fetch();
        const svid = attested(chain, key, "the SVID");
        const from = Date.parse(new X509Certificate(chain).validFrom);
        held = { attested: svid, until: from + (svid.notAfter * 1000 - from) / 2 };
      }
      return held.attested;
    };
    return new Credentials({ kind: "attestation", read }, platform(options.platformEndpoint));
  }

  /**
   * A token obtained elsewhere, sent as `Authorization: Bearer` and never renewed: an access key's
   * bearer, for TLS listeners only. A token bound to a key (`cnf`) is refused: it is useless
   * without its key, and never turns into a bearer (SEC-004).
   */
  static fromToken(token: string): Credentials {
    const trimmed = token.trim();
    if (!/^[\x21-\x7e]+$/.test(trimmed)) throw usage("a token is one printable word");
    const claims = claimsOf(trimmed);
    if (claims !== undefined && claims.cnf !== undefined) {
      throw usage("the token is bound to a key (`cnf`): it is sent only beside that key, so give the SDK the credential instead");
    }
    return new Credentials({ kind: "token", token: new Secret(trimmed) }, undefined);
  }
}

/** The Platform Plane's address, the one given or `PERMGUARD_PLATFORM_ENDPOINT`. */
function platform(given: string | undefined): string {
  const endpoint = (given ?? process.env.PERMGUARD_PLATFORM_ENDPOINT ?? "").trim();
  if (!endpoint) {
    throw usage("the SDK finds the Authority Plane at the Platform Plane: PERMGUARD_PLATFORM_ENDPOINT");
  }
  return endpoint;
}

/** An attestation kept in files: read again whenever they change, a new one only when what they hold changed. */
class AttestationFiles {
  private held: { stamp: string; attested: Attested } | undefined;

  constructor(
    private readonly cert: string,
    private readonly key: string,
  ) {}

  async current(): Promise<Attested> {
    // A replaced file, or a link moved to another, has another stamp: read again (SEC-020).
    const [cert, key] = await Promise.all([fs.stat(this.cert), fs.stat(this.key)]).catch((error: Error) => {
      throw usage(`reading the attestation: ${error.message}`);
    });
    const stamp = [cert, key].map((each) => `${each.ino}:${each.size}:${each.mtimeMs}:${each.ctimeMs}`).join("|");
    if (this.held?.stamp !== stamp) {
      const chain = readFileSync(this.cert, "utf8");
      const attestation = attested(chain, readPrivate(this.key, "the attestation's key").toString("utf8"), this.cert);
      this.held = { stamp, attested: this.held?.attested.digest === attestation.digest ? this.held.attested : attestation };
    }
    return this.held.attested;
  }
}

/**
 * The attestation of the PEM `chain` and private key `keyPem`: the certificate's one URI SAN, its
 * end of validity, its thumbprint, and the key, refused unless it is the certificate's.
 */
export function attested(chain: string, keyPem: string, named: string): Attested {
  let certificate: X509Certificate;
  let key: ReturnType<typeof createPrivateKey>;
  try {
    certificate = new X509Certificate(chain);
    key = createPrivateKey(keyPem);
  } catch (error) {
    throw usage(`${named}: the certificate or its key does not read: ${error instanceof Error ? error.message : String(error)}`);
  }
  const uris = uriSans(certificate.subjectAltName);
  if (uris.length !== 1) {
    throw usage(`${named}: the certificate holds ${uris.length} URI SANs: an attestation holds exactly one, the workload's identifier`);
  }
  if (!certificate.checkPrivateKey(key)) throw usage(`${named}: the key is not the key of the certificate`);
  let proofKey: ProofKey;
  try {
    proofKey = ProofKey.of(key);
  } catch (error) {
    throw usage(`${named}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const pkcs8 = key.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    identifier: uris[0],
    chain,
    key: new Secret(pkcs8),
    x5t: createHash("sha256").update(certificate.raw).digest("base64url"),
    proofKey,
    notAfter: Math.floor(Date.parse(certificate.validTo) / 1000),
    digest: createHash("sha256").update(chain).update(pkcs8).digest("hex"),
  };
}

/** The URI names of a certificate's SAN, as Node writes them: `URI:…`, a value with a `,` or a quote quoted as JSON. */
export function uriSans(subjectAltName: string | undefined): string[] {
  const uris: string[] = [];
  let rest = subjectAltName ?? "";
  while (rest.length > 0) {
    const colon = rest.indexOf(":");
    if (colon < 0) break;
    const type = rest.slice(0, colon);
    rest = rest.slice(colon + 1);
    let value: string;
    if (rest.startsWith('"')) {
      const end = closingQuote(rest);
      value = JSON.parse(rest.slice(0, end + 1)) as string;
      rest = rest.slice(end + 1);
    } else {
      const comma = rest.indexOf(", ");
      value = comma < 0 ? rest : rest.slice(0, comma);
      rest = comma < 0 ? "" : rest.slice(comma);
    }
    if (type === "URI") uris.push(value);
    rest = rest.startsWith(", ") ? rest.slice(2) : "";
  }
  return uris;
}

function closingQuote(text: string): number {
  for (let at = 1; at < text.length; at += 1) {
    if (text[at] === "\\") at += 1;
    else if (text[at] === '"') return at;
  }
  throw usage("the certificate's SAN does not read");
}

/**
 * The bytes of a file that holds a secret, read only when no one but its owner can read it, or,
 * for a file of root's, its group and owner (`chmod 600` or `440`, a mounted secret's). Windows has
 * no such mode: there the file's ACL is its owner's to keep.
 */
export function readPrivate(path: string, what: string): Buffer {
  try {
    if (process.platform !== "win32") {
      const held = statSync(path);
      if (!held.isFile()) throw new Error("is not a regular file");
      const reader = process.getuid?.();
      if (held.uid === reader) {
        if ((held.mode & 0o077) !== 0) throw new Error("may be read by others than its owner: chmod 600 it");
      } else if (held.uid === 0) {
        if ((held.mode & 0o037) !== 0) throw new Error("is root's and may be written by its group or read by others: chmod 440 it");
      } else {
        throw new Error("belongs to another user");
      }
    }
    return readFileSync(path);
  } catch (error) {
    throw usage(`${what} ${path} ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** The claims of a JWT, read without verifying it: what the SDK checks of a token it is given or issued. */
export function claimsOf(token: string): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const claims: unknown = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return claims !== null && typeof claims === "object" && !Array.isArray(claims) ? (claims as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/** A client's own mistake: what it is configured with, never an answer of a Plane. */
export function usage(message: string): Refusal {
  return new Refusal("validation", Refusal.USAGE, message);
}
