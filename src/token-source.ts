// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// Access tokens for a client (`req1-iam-community.md` SDKs, Token profiles, Exchange a credential
// for a token, Present the JWT at `/token`, After the token): asked of its `Credential` for the one
// destination the caller names, held while they serve and asked again when a third of their
// lifetime is left; and the token endpoint a credential exchanges at, of the Authority Plane the
// Platform Plane names.
//
// | Listener | Binding       | Token                    | Sent as                                  |
// | -------- | ------------- | ------------------------ | ---------------------------------------- |
// | TLS      | `dpop`        | `DPoP`, `cnf.jkt`        | `Authorization: DPoP` and `DPoP`         |
// | mTLS     | `certificate` | `Bearer`, `cnf.x5t#S256` | `Authorization: Bearer`, the certificate |
//
// A credential that shows no certificate reaches no mTLS listener: refused before anything is
// asked or sent. A token never outlives the certificate shown. While the Authority Plane is
// unavailable (a refusal of class `unavailable`), the one held serves until it ends; any other
// failure drops it.
//
// | Exchange                 | At `/authority/v1/token`                                                        |
// | ------------------------ | ------------------------------------------------------------------------------- |
// | `exchangeCertificate()`  | `tls_client_auth`: the certificate shown, `client_id` when it names one         |
// | `exchangeAssertion(jwt)` | `private_key_jwt`: the JWT as a client assertion, a DPoP proof of the proof key |
//
// A certificate's `client_id` is the Permguard ID its one `permguard://` URI SAN names, or an
// SVID's SPIFFE ID; a certificate an external PKI names by its own names sends none, and its
// Identity Source's rules map it (`req1-iam-community.md` 5. Exchange it for a token, step 4).

import * as https from "node:https";
import {
  type Binding,
  type Certificate,
  type Credential,
  claimsOf,
  headerOf,
  type Listener,
  Token,
  type TokenEndpoint,
  usage,
  utc,
} from "./credential";
import type { ProofKey } from "./dpop";
import { Refusal } from "./errors";
import { exchange, header, jsonOf } from "./exchange";
import { PermguardId } from "./identifier";
import { type AuthorityPlane, Platform } from "./platform";

const TOKEN_PATH = "/authority/v1/token";
const TOKEN_TIMEOUT_MS = 10_000;
/** RFC 7523, section 2.2: a JWT presented as the client's authentication. */
const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** A token held, and when it is asked again and when it stops serving, in milliseconds. */
interface Held {
  token: Token;
  renewAt: number;
  expiresAt: number;
}

/** The tokens of one credential toward one destination. */
export class TokenSource {
  private readonly platform: Platform | undefined;
  private readonly held = new Map<string, Held>();
  private readonly asking = new Map<string, Promise<Held>>();

  constructor(
    private readonly credential: Credential,
    /** The destination, the Plane's identifier: every token is asked for it alone. */
    private readonly resource: string,
    /** The trust anchors of the Platform and Authority Planes' certificates; the system's when none. */
    private readonly ca: string | Buffer | undefined,
    /** The Platform Plane's address, where the Authority Plane is learnt; none when not named. */
    platformEndpoint: string | undefined,
  ) {
    this.platform = platformEndpoint === undefined ? undefined : new Platform(platformEndpoint, ca);
  }

  /** The certificate a new connection shows, as the credential holds it now. */
  certificate(): Promise<Certificate | undefined> {
    return this.credential.certificate();
  }

  /**
   * The headers of one request of `method` to `url` on a connection to `listener` showing
   * `shown`, with the `nonce` that connection was given, once it was given one.
   */
  async headers(
    listener: Listener,
    shown: Certificate | undefined,
    method: string,
    url: string,
    nonce: string | undefined,
  ): Promise<Record<string, string>> {
    if (listener === "mtls") {
      if (shown === undefined) throw certificateRequired();
      const token = await this.token("certificate", shown, undefined);
      return { authorization: `Bearer ${token.value}` };
    }
    const proofKey = await this.credential.proofKey();
    const token = await this.token("dpop", shown, proofKey);
    return { authorization: `DPoP ${token.value}`, dpop: proofKey.proof(method, url, token.value, nonce) };
  }

  /** The listener refused the token: the next request asks another. */
  forget(): void {
    this.held.clear();
  }

  /** The token of `binding` for a connection showing `shown`, proved by `proofKey`: the one held while it serves, else one the credential gives. */
  private async token(binding: Binding, shown: Certificate | undefined, proofKey: ProofKey | undefined): Promise<Token> {
    const bound = proofKey?.jkt ?? shown!.x5t;
    const key = [binding, shown?.digest ?? "", bound].join(" ");
    const now = Date.now();
    const held = this.held.get(key);
    if (held !== undefined && now < held.renewAt) return held.token;
    let asking = this.asking.get(key);
    if (asking === undefined) {
      asking = this.ask(binding, shown, proofKey, bound).finally(() => this.asking.delete(key));
      this.asking.set(key, asking);
    }
    try {
      const issued = await asking;
      this.keep(key, issued);
      return issued.token;
    } catch (error) {
      // While the Authority Plane is unavailable, the token held serves until it ends; any other
      // failure, a refusal above all, drops it.
      const unavailable = error instanceof Refusal && error.errorClass === Refusal.UNAVAILABLE;
      if (unavailable && held !== undefined && Date.now() < held.expiresAt) return held.token;
      if (this.held.get(key) === held) this.held.delete(key);
      throw error;
    }
  }

  private async ask(binding: Binding, shown: Certificate | undefined, proofKey: ProofKey | undefined, bound: string): Promise<Held> {
    const asked = Date.now();
    if (shown !== undefined && shown.notAfter.getTime() <= asked) {
      throw usage(`the certificate of ${shown.named} expired at ${utc(shown.notAfter)}: no new token is asked with it; renew the certificate`);
    }
    const endpoint = new AuthorityTokenEndpoint(this.platform, this.ca, this.resource, binding, shown, proofKey);
    const token = await this.credential.token({ resource: this.resource, binding, endpoint });
    const expected = binding === "dpop" ? "DPoP" : "Bearer";
    if (typeof token?.value !== "string" || !(token.expiresAt instanceof Date) || token.type !== expected || token.bound !== bound) {
      throw refused(`the credential gave a token of another type or bound to another key than the ${expected} one asked`);
    }
    const ends = Math.min(token.expiresAt.getTime(), shown === undefined ? Infinity : shown.notAfter.getTime());
    if (ends <= Date.now()) throw refused("the credential gave a token that has expired");
    return { token, expiresAt: ends, renewAt: asked + ((ends - asked) * 2) / 3 };
  }

  private keep(key: string, issued: Held): void {
    const now = Date.now();
    for (const [each, held] of this.held) if (held.expiresAt <= now) this.held.delete(each);
    this.held.set(key, issued);
  }
}

/** Why a credential without a certificate reaches no listener that asks for one (`req1-iam-community.md` Who can use mTLS). */
function certificateRequired(): Refusal {
  return new Refusal(
    "validation",
    Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED,
    "the listener asks for a client certificate, and the credential of this client shows none: use a certificate " +
      "(PERMGUARD_CREDENTIAL_CERT, PERMGUARD_CREDENTIAL_KEY), an SVID (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET), or a listener without mutual TLS",
  );
}

/** The SDK's token endpoint for one request: the Authority Plane the Platform Plane names, its answer checked to be the token asked. */
class AuthorityTokenEndpoint implements TokenEndpoint {
  constructor(
    private readonly platform: Platform | undefined,
    private readonly ca: string | Buffer | undefined,
    private readonly resource: string,
    private readonly binding: Binding,
    private readonly shown: Certificate | undefined,
    private readonly proofKey: ProofKey | undefined,
  ) {}

  exchangeCertificate(): Promise<Token> {
    const shown = this.shown;
    if (shown === undefined) {
      return Promise.reject(usage("exchangeCertificate presents the certificate the connection shows: this credential shows none"));
    }
    const form = new URLSearchParams({ grant_type: "client_credentials", resource: this.resource });
    if (shown.clientId !== undefined) form.set("client_id", shown.clientId);
    return this.exchange(form, shown);
  }

  exchangeAssertion(jwt: string): Promise<Token> {
    if (this.binding !== "dpop") {
      return Promise.reject(usage("a JWT's token is bound by DPoP: it reaches no listener that asks for a client certificate"));
    }
    const form = new URLSearchParams({ grant_type: "client_credentials", client_assertion_type: JWT_BEARER, client_assertion: jwt, resource: this.resource });
    return this.exchange(form, undefined);
  }

  private async authority(): Promise<AuthorityPlane> {
    if (this.platform === undefined) {
      throw usage("a credential that exchanges at the token endpoint needs the Platform Plane, where the Authority Plane is read: `platformEndpoint` or PERMGUARD_PLATFORM_ENDPOINT");
    }
    const authority = await this.platform.authority();
    const destination = PermguardId.parse(this.resource);
    if (destination.org !== authority.org || destination.partition !== authority.partition) {
      // Planes work together only inside one partition: no credential goes toward another's.
      throw usage(
        `the resource ${this.resource} is not of the Platform Plane's partition, ${authority.org}/${authority.partition}: its tokens would be asked of another installation`,
      );
    }
    return authority;
  }

  /** A token for `form`, on a connection showing `shown` when there is one: a nonce is retried on it. */
  private async exchange(form: URLSearchParams, shown: Certificate | undefined): Promise<Token> {
    const authority = await this.authority();
    const proofKey = this.binding === "dpop" ? this.proofKey : undefined;
    if (this.binding === "dpop" && proofKey === undefined) throw usage("a DPoP token is asked with its key's proof");
    const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
    const url = tokenUrl(authority.url);
    const agent = new https.Agent({
      keepAlive: true,
      maxSockets: 1,
      ...(this.ca === undefined ? {} : { ca: this.ca }),
      ...(shown === undefined ? {} : { cert: shown.chain, key: shown.key.reveal() }),
    });
    const asked = Date.now();
    try {
      let nonce: string | undefined;
      for (let attempt = 0; ; attempt += 1) {
        const answer = await exchange(new URL(url), {
          method: "POST",
          headers: proofKey === undefined ? headers : { ...headers, dpop: proofKey.proof("POST", url, undefined, nonce) },
          body: form.toString(),
          agent,
          timeoutMs: TOKEN_TIMEOUT_MS,
          peer: "the Authority Plane",
        });
        const body = jsonOf(answer) as Record<string, unknown> | undefined;
        const given = header(answer, "dpop-nonce");
        // RFC 9449, section 8: signed again with the nonce given, once; a second refusal is the answer.
        if (answer.status === 400 && body?.error === "use_dpop_nonce" && given !== undefined && proofKey !== undefined && attempt === 0) {
          nonce = given;
          continue;
        }
        if (answer.status !== 200) throw tokenRefusal(answer.status, body, shown);
        return this.check(body, authority, proofKey, asked);
      }
    } finally {
      agent.destroy();
    }
  }

  /** The token answered, checked to be what was asked: of the type asked, bound as asked, for the destination asked, from the issuer published. */
  private check(body: Record<string, unknown> | undefined, authority: AuthorityPlane, proofKey: ProofKey | undefined, asked: number): Token {
    if (typeof body?.access_token !== "string" || body.access_token === "" || typeof body.expires_in !== "number" || body.expires_in <= 0) {
      throw new Refusal(Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, "the Authority Plane's token answer holds no access token and lifetime");
    }
    const token = body.access_token;
    const claims = claimsOf(token);
    if (!/^[\x21-\x7e]+$/.test(token) || claims === undefined || !["at+jwt", "application/at+jwt"].includes(String(headerOf(token)?.typ).toLowerCase())) {
      throw refused("the token endpoint issued something other than an access token");
    }
    const expected = proofKey === undefined ? "Bearer" : "DPoP";
    if (String(body.token_type).toLowerCase() !== expected.toLowerCase()) {
      throw refused(`the token endpoint issued a ${String(body.token_type)} token where a ${expected} one was asked`);
    }
    const confirmation: Record<string, string> = proofKey === undefined ? { "x5t#S256": this.shown!.x5t } : { jkt: proofKey.jkt };
    if (JSON.stringify(claims.cnf) !== JSON.stringify(confirmation)) throw refused("the token endpoint bound the token to another confirmation than the one asked");
    if (claims.iss !== authority.issuer) throw refused(`the token was issued by another issuer than ${authority.issuer}`);
    if (claims.aud !== this.resource) throw refused(`the token is not for ${this.resource}`);
    // Counted from the ask, never from the answer.
    return new Token(token, expected, new Date(asked + body.expires_in * 1000), Object.values(confirmation)[0]);
  }
}

/** RFC 6749's refusal, its `error` the code, its `error_description` the message: never anything sent. */
function tokenRefusal(status: number, body: Record<string, unknown> | undefined, shown: Certificate | undefined): Refusal {
  const code = typeof body?.error === "string" ? body.error : "http_status";
  let detail = typeof body?.error_description === "string" ? body.error_description : `the token endpoint answered ${status}`;
  if (code === "invalid_client") {
    // The Authority Plane names no source on the wire (SEC-053): what it may be is said here.
    detail =
      shown !== undefined
        ? `the Authority Plane did not accept the certificate of ${shown.named}: no Identity Source the identity of its longest match ` +
          "admits vouches for it, it is outside its dates or revoked, or the identity is not active"
        : "the Authority Plane did not accept the JWT: no Identity Source the identity it maps to admits names its issuer, it is for " +
          "another audience, expired or already used (a JWT is spent at the token endpoint: give a new one), or the identity is not active";
  }
  // The token endpoint refuses a request with 400 and a credential with 401 or 403; any other answer
  // is an Authority Plane that could not answer, as a call that never reached it.
  const errorClass = status === 400 ? "validation" : status === 401 || status === 403 ? "authorization" : Refusal.UNAVAILABLE;
  return new Refusal(errorClass, code, detail, { httpStatus: status });
}

/** A token the client never sends: it is not the token asked. */
function refused(message: string): Refusal {
  return new Refusal("authorization", "unauthenticated", message);
}

/** The Authority Plane's token endpoint at `base`, its address as the Platform Plane's document reads: the URL a token request's DPoP proof names. */
export function tokenUrl(base: string): string {
  return `${base}${TOKEN_PATH}`;
}
