// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// What a client proves who it is with (`req1-iam-community.md` SDKs; D31): one `Credential`, an
// open interface the client asks three questions, and the built-ins that implement it.
//
// | Question         | Answer                                                                              |
// | ---------------- | ----------------------------------------------------------------------------------- |
// | `certificate()`  | the certificate shown on every new connection, read each time; `undefined` for none |
// | `proofKey()`     | the key DPoP proofs are signed with                                                 |
// | `token(request)` | a token for `request.resource`, bound as `request.binding` asks                     |
//
// | Built-in    | `Credential.`                                    | `fromEnv`, `PERMGUARD_CREDENTIAL_` | Token                                |
// | ----------- | ------------------------------------------------ | ---------------------------------- | ------------------------------------ |
// | Certificate | `fromFiles({ cert, key, chain })`                | `CERT`, `KEY`, `CHAIN`             | exchanged with the certificate       |
// | SPIFFE      | `fromSpiffe({ socket, spiffeId })`               | `SPIFFE_SOCKET`, `SPIFFE_ID`       | exchanged with the X.509-SVID        |
// | JWT         | `fromJwtFile(path)`, `fromJwtProvider(provider)` | `JWT_FILE`                         | exchanged as a client assertion      |
// | Token given | `fromToken(token, { key })`, `({ cert })`        | none                               | itself until it expires, not renewed |
//
// A package outside the SDK adds a credential of its own by implementing `Credential`, and may
// exchange at the Authority Plane through `request.endpoint`. Nothing here prints, traces or logs a
// private key, a JWT or a token.

import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { lstatSync, readFileSync, statSync } from "node:fs";
import { inspect } from "node:util";
import { ProofKey } from "./dpop";
import { Refusal } from "./errors";
import { SCHEME as IDENTIFIER_SCHEME } from "./identifier";
import { Secret } from "./secret";
import { WorkloadApi } from "./workload-api";

const CERT = "PERMGUARD_CREDENTIAL_CERT";
const KEY = "PERMGUARD_CREDENTIAL_KEY";
const CHAIN = "PERMGUARD_CREDENTIAL_CHAIN";
const SPIFFE_SOCKET = "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET";
const SPIFFE_ID = "PERMGUARD_CREDENTIAL_SPIFFE_ID";
const JWT_FILE = "PERMGUARD_CREDENTIAL_JWT_FILE";
/** The variable every SPIFFE library reads the Workload API's socket from: never a credential alone. */
const SPIFFE_ENDPOINT_SOCKET = "SPIFFE_ENDPOINT_SOCKET";

/** How the listener a connection reached authenticates its callers, as its handshake showed. */
export type Listener = "tls" | "mtls";

/** How a token is bound: to the certificate shown, toward an mTLS listener, or to the proof key by DPoP, toward a TLS one. */
export type Binding = "certificate" | "dpop";

/** A token's type: `DPoP`, or the certificate-bound `Bearer`. */
export type TokenType = "DPoP" | "Bearer";

/**
 * A certificate with its chain and its own key, as a connection shows it. Its `clientId` at the
 * token endpoint is the Permguard ID its one `permguard://` URI SAN names, or an X.509-SVID's
 * SPIFFE ID; a certificate an external PKI names by its own names, a URI or a DNS name its Identity
 * Source's rules map, names none and is sent without one (`req1-iam-community.md` An external PKI,
 * 5. Exchange it for a token, step 4).
 */
export class Certificate {
  private constructor(
    /** The `client_id` at the token endpoint, `undefined` when the certificate names none. */
    readonly clientId: string | undefined,
    /** The certificate and its intermediates after it, PEM. */
    readonly chain: string,
    /** The private key, PEM PKCS#8: shown on a handshake, never printed. */
    readonly key: Secret,
    /** The SHA-256 of the certificate in DER, base64url: what `cnf.x5t#S256` names. */
    readonly x5t: string,
    /** The certificate's own key, as the key DPoP proofs are signed with. */
    readonly proofKey: ProofKey,
    /** When the certificate stops being valid: no token outlives it. */
    readonly notAfter: Date,
    /** The SHA-256 of the chain and the key: another digest is another certificate. */
    readonly digest: string,
  ) {}

  /**
   * The certificate of the PEM `chain`, the certificate first, and its unencrypted private key
   * `key`: refused when it names two Permguard IDs as URI SANs, or the key is not its own.
   */
  static fromPem(chain: string, key: string): Certificate {
    return certificateOf(chain, key, "the certificate");
  }

  /** What a message names the certificate by: its `client_id`, else its thumbprint. */
  get named(): string {
    return this.clientId ?? `the certificate x5t#S256 ${this.x5t}`;
  }

  /** @internal */
  static of(clientId: string | undefined, chain: string, key: string, x5t: string, proofKey: ProofKey, notAfter: Date, digest: string): Certificate {
    return new Certificate(clientId, chain, new Secret(key), x5t, proofKey, notAfter, digest);
  }
}

/** A token toward one Plane: its value, its type, when it ends, and the thumbprint it is bound to, the proof key's `jkt` or the certificate's `x5t#S256`. */
export class Token {
  readonly #value: string;

  constructor(
    value: string,
    readonly type: TokenType,
    readonly expiresAt: Date,
    readonly bound: string,
  ) {
    this.#value = value;
  }

  /** The token itself, for the one place that sends it. */
  get value(): string {
    return this.#value;
  }

  toJSON(): object {
    return { type: this.type, expiresAt: this.expiresAt, bound: this.bound };
  }

  [inspect.custom](): string {
    return `Token { type: ${this.type}, expiresAt: ${this.expiresAt.toISOString()}, bound: ${this.bound} }`;
  }
}

/**
 * The token endpoint of the Authority Plane the Platform Plane names, as the client gives it to a
 * credential for one request: what it exchanges there is checked to be the token asked.
 */
export interface TokenEndpoint {
  /** A token for the certificate the connection shows (RFC 8705, `tls_client_auth`), with a DPoP proof of the proof key when the binding is `dpop`. */
  exchangeCertificate(): Promise<Token>;
  /** A `DPoP` token for `jwt`, a JWT of an `oidc` Identity Source, as a client assertion (RFC 7523, `private_key_jwt`) with a DPoP proof of the proof key. */
  exchangeAssertion(jwt: string): Promise<Token>;
}

/** What the client asks a credential for: a token toward `resource`, the Plane's identifier, bound by `binding`. */
export interface TokenRequest {
  readonly resource: string;
  readonly binding: Binding;
  readonly endpoint: TokenEndpoint;
}

/** The one credential a client proves who it is with: a built-in of `Credential`, or a package's own. */
export interface Credential {
  /** The certificate to show on the connection, as its source holds it now; `undefined` when it has none, and then it reaches no listener that asks for one. */
  certificate(): Promise<Certificate | undefined>;
  /** The key DPoP proofs are signed with. */
  proofKey(): Promise<ProofKey>;
  /** A token for `request.resource`, bound as `request.binding` asks. */
  token(request: TokenRequest): Promise<Token>;
}

/** The built-in credentials. */
export const Credential = {
  /**
   * The one credential the environment names: a certificate, `PERMGUARD_CREDENTIAL_CERT` and
   * `PERMGUARD_CREDENTIAL_KEY`, with `PERMGUARD_CREDENTIAL_CHAIN` when it chains through
   * intermediates; an SVID, `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, with
   * `PERMGUARD_CREDENTIAL_SPIFFE_ID` when the socket gives several; or a JWT,
   * `PERMGUARD_CREDENTIAL_JWT_FILE`. None, or more than one, is refused, naming the variables;
   * `SPIFFE_ENDPOINT_SOCKET` alone names none.
   */
  fromEnv(env: NodeJS.ProcessEnv = process.env): Credential {
    const set = (name: string) => (env[name] ?? "").trim();
    const groups = [[CERT, KEY, CHAIN], [SPIFFE_SOCKET, SPIFFE_ID], [JWT_FILE]].filter((names) => names.some((name) => set(name)));
    if (groups.length === 0) {
      throw usage(
        `the environment names no credential: a certificate, ${CERT} and ${KEY} (${CHAIN} for its intermediates); ` +
          `an SVID, ${SPIFFE_SOCKET} (${SPIFFE_ID} when it gives several); or a JWT, ${JWT_FILE}. ${SPIFFE_ENDPOINT_SOCKET} alone names none`,
      );
    }
    if (groups.length > 1) {
      const named = groups.flat().filter((name) => set(name));
      throw usage(`the environment names more than one credential (${named.join(", ")}): a client has one`);
    }
    const [group] = groups;
    if (group[0] === CERT) {
      if (!set(CERT) || !set(KEY)) throw usage(`a certificate is named by both ${CERT} and ${KEY}`);
      return Credential.fromFiles({ cert: set(CERT), key: set(KEY), chain: set(CHAIN) || undefined });
    }
    if (group[0] === SPIFFE_SOCKET) {
      if (!set(SPIFFE_SOCKET)) throw usage(`an SVID is read from the Workload API ${SPIFFE_SOCKET} names: ${SPIFFE_ID} alone names none`);
      return Credential.fromSpiffe({ socket: set(SPIFFE_SOCKET), spiffeId: set(SPIFFE_ID) || undefined });
    }
    return Credential.fromJwtFile(set(JWT_FILE));
  },

  /**
   * A certificate and its private key, PEM files read again whenever they change, the key's readable by its owner only; `chain`, its intermediates
   * up to its Identity Source's CA.
   */
  fromFiles(options: { cert: string; key: string; chain?: string }): Credential {
    if (!options.cert || !options.key) throw usage("a certificate is named by its file and its private key file");
    const files = new CertificateFiles(options.cert, options.key, options.chain);
    // Read now: a missing, unreadable or wrong file is refused when the credential is made.
    files.load();
    return files;
  },

  /**
   * The X.509-SVID of the SPIFFE Workload API at `socket` (`SPIFFE_ENDPOINT_SOCKET` when left out),
   * the one of `spiffeId` when it gives several, fetched again at half its validity.
   */
  fromSpiffe(options: { socket?: string; spiffeId?: string } = {}): Credential {
    const socket = options.socket ?? process.env[SPIFFE_ENDPOINT_SOCKET];
    if (!socket) throw usage(`an SVID is read from the Workload API: its socket, or ${SPIFFE_ENDPOINT_SOCKET}`);
    return new Svid(new WorkloadApi(socket, options.spiffeId));
  },

  /**
   * A JWT of an `oidc` Identity Source in the file at `path`, which its issuer's agent keeps fresh:
   * read again for each token, as a private file only its owner reads, and exchanged as a client
   * assertion with a DPoP proof; toward TLS listeners only.
   */
  fromJwtFile(path: string): Credential {
    if (!path) throw usage(`a JWT is read from its file: ${JWT_FILE}`);
    const provider = () => readPrivate(path, "the JWT file").toString("utf8").trim();
    compactJwt(provider());
    return new Jwt(provider, `file ${path}`);
  },

  /**
   * A JWT of an `oidc` Identity Source that `provider`, a function of the application, returns,
   * asked again for each token and exchanged as a client assertion with a DPoP proof; toward TLS
   * listeners only.
   */
  fromJwtProvider(provider: () => string | Promise<string>): Credential {
    if (typeof provider !== "function") throw usage("a JWT provider is a function that returns one JWT");
    return new Jwt(provider, "provider");
  },

  /**
   * A token got elsewhere, given with the key it is bound to and never renewed: a `DPoP` token with
   * `key`, the `ProofKey` its `cnf.jkt` names; or a certificate-bound one with `cert`, the
   * `Certificate`, with its key, its `cnf.x5t#S256` names. Exactly one of the two; reading them from a
   * file, a vault or a hardware module is the caller's, through `ProofKey.fromPem` and `Certificate.fromPem`.
   */
  fromToken(token: string, bound: { key: ProofKey; cert?: undefined } | { cert: Certificate; key?: undefined }): Credential {
    const { key, cert } = (bound ?? {}) as { key?: unknown; cert?: unknown };
    if ((key === undefined) === (cert === undefined)) {
      throw usage("a token given comes with the one key it is bound to: { key: ProofKey } for a DPoP token, or { cert: Certificate } for a certificate-bound one");
    }
    if (key !== undefined && !(key instanceof ProofKey)) throw usage("key is the ProofKey a DPoP token is bound to: ProofKey.fromPem reads one");
    if (cert !== undefined && !(cert instanceof Certificate)) {
      throw usage("cert is the Certificate a certificate-bound token is bound to: Certificate.fromPem reads one");
    }
    if (!/^[\x21-\x7e]+$/.test(token)) throw usage("a token is one printable word");
    if (headerOf(token)?.typ !== "at+jwt") throw usage("the token given is not an access token, a JWT of `typ` at+jwt");
    const claims = claimsOf(token)!;
    if (typeof claims.exp !== "number") throw usage("the token given names no `exp`");
    const audience = audienceOf(claims);
    const certificate = cert instanceof Certificate ? cert : undefined;
    const proofKey = certificate?.proofKey ?? (key as ProofKey);
    const confirmation: Record<string, string> = certificate === undefined ? { jkt: proofKey.jkt } : { "x5t#S256": certificate.x5t };
    if (JSON.stringify(claims.cnf) !== JSON.stringify(confirmation)) {
      throw usage(
        "the token given is not bound to the key given: a DPoP token comes with the key its `cnf.jkt` names, " +
          "a certificate-bound one with the certificate its `cnf.x5t#S256` names and its key",
      );
    }
    const given = new Token(token, certificate === undefined ? "DPoP" : "Bearer", new Date(claims.exp * 1000), Object.values(confirmation)[0]);
    return new Given(given, audience, proofKey, certificate);
  },
};

/** A certificate with its key, exchanged at the token endpoint by showing it. */
abstract class CertificateCredential implements Credential {
  private held: Certificate | undefined;

  /** The chain and the key as their source holds them now, and what names the source. */
  protected abstract read(): Promise<{ chain: string; key: string; named: string }>;

  async certificate(): Promise<Certificate> {
    try {
      return this.hold(await this.read());
    } catch (error) {
      // What is read holds no certificate and its key, as halfway through a replacement: the
      // certificate held serves until it expires.
      if (this.held !== undefined && Date.now() < this.held.notAfter.getTime()) return this.held;
      throw error;
    }
  }

  /** The certificate of what was read: the one held when it is the same certificate and key, as a connection shows it. */
  protected hold(read: { chain: string; key: string; named: string }): Certificate {
    if (this.held?.digest !== digestOf(read.chain, read.key)) this.held = certificateOf(read.chain, read.key, read.named);
    return this.held;
  }

  async proofKey(): Promise<ProofKey> {
    return (await this.certificate()).proofKey;
  }

  token(request: TokenRequest): Promise<Token> {
    return request.endpoint.exchangeCertificate();
  }
}

/** A certificate kept in files: read when made, and again whenever they change. */
class CertificateFiles extends CertificateCredential {
  private stamped: { stamp: string; chain: string; key: string } | undefined;

  constructor(
    private readonly cert: string,
    private readonly key: string,
    private readonly chain: string | undefined,
  ) {
    super();
  }

  /** Reads the files now, as the credential is made: refused when they hold no certificate and its key. */
  load(): void {
    this.hold(this.readNow());
  }

  protected async read(): Promise<{ chain: string; key: string; named: string }> {
    return this.readNow();
  }

  private readNow(): { chain: string; key: string; named: string } {
    const paths = [this.cert, this.key, ...(this.chain === undefined ? [] : [this.chain])];
    // A replaced file, or a link moved to another, has another stamp: read again (SEC-020).
    let stamp: string;
    try {
      stamp = paths.map((path) => statSync(path)).map((each) => `${each.ino}:${each.size}:${each.mtimeMs}:${each.ctimeMs}`).join("|");
    } catch (error) {
      throw usage(`reading the certificate: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (this.stamped?.stamp !== stamp) {
      const certificate = readPublic(this.cert, "the certificate file");
      const chain = this.chain === undefined ? certificate : `${certificate.trimEnd()}\n${readPublic(this.chain, "the chain file")}`;
      this.stamped = { stamp, chain, key: readPrivate(this.key, "the private key").toString("utf8") };
    }
    return { chain: this.stamped.chain, key: this.stamped.key, named: this.cert };
  }

  [inspect.custom](): string {
    return `Credential { cert: ${this.cert} }`;
  }
}

/** An X.509-SVID of the Workload API, held until half its validity, then fetched again: SPIRE rotates it before it ends. */
class Svid extends CertificateCredential {
  private fetched: { chain: string; key: string; until: number } | undefined;

  constructor(private readonly api: WorkloadApi) {
    super();
  }

  protected async read(): Promise<{ chain: string; key: string; named: string }> {
    if (this.fetched === undefined || Date.now() >= this.fetched.until) {
      const { chain, key } = await this.api.fetch();
      const leaf = new X509Certificate(chain);
      const from = Date.parse(leaf.validFrom);
      this.fetched = { chain, key, until: from + (Date.parse(leaf.validTo) - from) / 2 };
    }
    return { chain: this.fetched.chain, key: this.fetched.key, named: `the SVID of ${this.api.socket}` };
  }

  [inspect.custom](): string {
    return `Credential { spiffe: ${this.api.socket} }`;
  }
}

/** A JWT of an `oidc` source: no certificate, and a key made once in memory that every token is bound to by DPoP. */
class Jwt implements Credential {
  private readonly key = ProofKey.generate();

  constructor(
    private readonly provider: () => string | Promise<string>,
    private readonly named: string,
  ) {}

  async certificate(): Promise<undefined> {
    return undefined;
  }

  async proofKey(): Promise<ProofKey> {
    return this.key;
  }

  async token(request: TokenRequest): Promise<Token> {
    return request.endpoint.exchangeAssertion(compactJwt(await this.provider()));
  }

  [inspect.custom](): string {
    return `Credential { jwt: ${this.named} }`;
  }
}

/** A token given with its key: itself until it ends, never renewed. */
class Given implements Credential {
  constructor(
    private readonly given: Token,
    private readonly audience: string,
    private readonly key: ProofKey,
    private readonly shown: Certificate | undefined,
  ) {}

  async certificate(): Promise<Certificate | undefined> {
    return this.shown;
  }

  async proofKey(): Promise<ProofKey> {
    return this.key;
  }

  async token(request: TokenRequest): Promise<Token> {
    if (this.audience !== request.resource) throw usage(`the token given is not for ${request.resource}: its \`aud\` names another destination`);
    if (this.shown !== undefined && request.binding !== "certificate") {
      throw usage(
        "the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to listeners with mutual TLS only: " +
          "this listener asks for no client certificate",
      );
    }
    if (Date.now() >= this.given.expiresAt.getTime()) {
      throw new Refusal("authorization", "unauthenticated", `the token given expired at ${utc(this.given.expiresAt)}: a token given is never renewed`);
    }
    return this.given;
  }

  toJSON(): object {
    return { token: "[secret]", type: this.given.type };
  }

  [inspect.custom](): string {
    return `Credential { token: [secret], type: ${this.given.type} }`;
  }
}

/** `text` when it reads as a compact JWS, one printable word of three parts; refused otherwise, never shown. */
function compactJwt(text: string): string {
  if (!/^[\x21-\x7e]+$/.test(text) || text.split(".").length !== 3) {
    throw usage("the JWT given is not one compact JWT: three base64url parts, one printable word");
  }
  return text;
}

/** The one Plane a token given is for: its `aud`, a string or an array of one string (RFC 7519). */
function audienceOf(claims: Record<string, unknown>): string {
  const audience = Array.isArray(claims.aud) && claims.aud.length === 1 ? claims.aud[0] : claims.aud;
  if (typeof audience !== "string" || audience === "") {
    throw usage("the token given names no `aud`, the one Plane it is for: a string, or an array of one");
  }
  return audience;
}

/** `date` as an ISO-8601 time in UTC to the second, as a refusal names a time. */
export function utc(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** The text of a public file: a certificate or its chain. */
function readPublic(path: string, what: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    throw usage(`${what} ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function digestOf(chain: string, key: string): string {
  return createHash("sha256").update(chain).update("\0").update(key).digest("hex");
}

/** `Certificate.fromPem`, its refusals naming where it was read. */
export function certificateOf(chain: string, keyPem: string, named: string): Certificate {
  let certificate: X509Certificate;
  let key: ReturnType<typeof createPrivateKey>;
  try {
    certificate = new X509Certificate(chain);
    key = createPrivateKey(keyPem);
  } catch (error) {
    throw usage(`${named}: the certificate or its key does not read: ${error instanceof Error ? error.message : String(error)}`);
  }
  let clientId: string | undefined;
  try {
    clientId = clientIdOf(uriSans(certificate.subjectAltName));
  } catch (error) {
    throw usage(`${named}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!certificate.checkPrivateKey(key)) throw usage(`${named}: the key is not the key of the certificate`);
  let proofKey: ProofKey;
  try {
    proofKey = ProofKey.of(key);
  } catch (error) {
    throw usage(`${named}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const pkcs8 = key.export({ type: "pkcs8", format: "pem" }).toString();
  return Certificate.of(
    clientId,
    chain,
    pkcs8,
    createHash("sha256").update(certificate.raw).digest("base64url"),
    proofKey,
    new Date(Date.parse(certificate.validTo)),
    digestOf(chain, keyPem),
  );
}

/**
 * The `client_id` a certificate whose URI SANs are `uris` is asked a token with: its one
 * `permguard://` URI SAN, the Permguard ID it names; an X.509-SVID's SPIFFE ID, its one URI SAN;
 * none for a certificate an external PKI names by its own names, a URI or a DNS name the rules of
 * its Identity Source map. Two Permguard IDs are refused: a credential proves one.
 */
function clientIdOf(uris: string[]): string | undefined {
  const named = uris.filter((uri) => uri.startsWith(IDENTIFIER_SCHEME));
  if (named.length > 1) throw new Error(`the certificate names ${named.length} Permguard IDs as URI SANs: a credential proves one`);
  if (named.length === 1) return named[0];
  if (uris.length === 1 && uris[0].startsWith("spiffe://")) return uris[0];
  return undefined;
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
 * The bytes of a file that holds a secret, a private key or a JWT, read as the Permguard CLI reads
 * its own, in its words: the reader's own file, named, not linked to, that nobody else may read
 * (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an
 * orchestrator mounts a secret. On Windows Node reads no access list: the README says so.
 */
export function readPrivate(path: string, what: string): Buffer {
  try {
    if (process.platform !== "win32") {
      const linked = lstatSync(path).isSymbolicLink();
      const held = statSync(path);
      if (!held.isFile()) throw new Error("is not a regular file");
      const reader = process.getuid?.();
      if (held.uid === reader) {
        if (linked) throw new Error("is a link: name the file itself");
        if ((held.mode & 0o077) !== 0) throw new Error("may be read by others than its owner: chmod 600 it");
      } else if (held.uid === 0) {
        if ((held.mode & 0o037) !== 0) throw new Error("is root's and may be written by its group or read by others: chmod 440 it");
      } else {
        throw new Error("belongs to another user");
      }
    }
    return readFileSync(path);
  } catch (error) {
    throw usage(`${what} ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** The header of a JWT, read without verifying it. */
export function headerOf(token: string): Record<string, unknown> | undefined {
  return segment(token, 0);
}

/** The claims of a JWT, read without verifying it: what the SDK checks of a token it is given or issued. */
export function claimsOf(token: string): Record<string, unknown> | undefined {
  return segment(token, 1);
}

function segment(token: string, index: number): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const value: unknown = JSON.parse(Buffer.from(parts[index], "base64url").toString("utf8"));
    return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/** A client's own mistake: what it is configured with, never an answer of a Plane. */
export function usage(message: string): Refusal {
  return new Refusal("validation", Refusal.USAGE, message);
}
