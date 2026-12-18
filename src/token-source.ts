// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// Access tokens for a client (`req1-iam-community.md` SDKs, Token profiles, Exchange it for a
// token, After the token): obtained at the token endpoint of the Authority Plane the Platform Plane
// names, with the client's credential, for the one destination the caller names, held while they
// serve and obtained again when a third of their lifetime is left, always by presenting the
// credential again, never by sending a token anywhere.
//
// | Credential  | Listener | Token                                                          | Sent as                                 |
// | ----------- | -------- | -------------------------------------------------------------- | --------------------------------------- |
// | Access key  | TLS      | A bearer, no `cnf`                                             | `Authorization: Bearer`                 |
// | Access key  | mTLS     | None: its holder has no certificate to show                    | Refused                                 |
// | Attestation | TLS      | `token_type` `DPoP`, `cnf.jkt`, a proof at `/token`            | `Authorization: DPoP` and `DPoP`        |
// | Attestation | mTLS     | `cnf.x5t#S256`, the certificate on the connection at `/token`  | `Authorization: Bearer`, the certificate |
// | Token       | TLS      | The one given, never renewed                                   | `Authorization: Bearer`                 |
// | Token       | mTLS     | None                                                           | Refused                                 |
//
// An access key's token is a bearer unless the Authority Plane requires it bound, as under
// `regulated`, where a bearer ask is refused `invalid_dpop_proof`: the source then generates an EC
// P-256 key of its own, kept in memory for its life, and binds every later token to it.

import * as https from "node:https";
import { type Attested, type Credentials, claimsOf, type Listener, type Source, usage } from "./credentials";
import { ProofKey } from "./dpop";
import { classOfStatus, Refusal } from "./errors";
import { exchange, header, jsonOf } from "./exchange";
import { type AuthorityPlane, Platform } from "./platform";
import { Secret } from "./secret";

const TOKEN_PATH = "/authority/v1/token";
const TOKEN_TIMEOUT_MS = 10_000;

/** How a token is bound, and so how it travels: one profile a token (Token profiles). */
export type Profile = "bearer" | "dpop" | "certificate";

/** A token held: what it is, its profile, and when it is renewed and when it ends, in milliseconds. */
interface Issued {
  token: Secret;
  profile: Profile;
  renewAt: number;
  expiresAt: number;
}

/** The tokens of one credential toward one destination. */
export class TokenSource {
  private readonly source: Source;
  private readonly platform: Platform | undefined;
  private readonly held = new Map<string, Issued>();
  private readonly obtaining = new Map<string, Promise<Issued>>();
  /** The key an access key's tokens are bound to, once the Authority Plane asked for one. */
  private bound: ProofKey | undefined;

  constructor(
    credentials: Credentials,
    /** The destination, the Plane's identifier: every token is asked for it alone. */
    private readonly resource: string,
    /** The trust anchors of the Platform and Authority Planes' certificates; the system's when none. */
    private readonly ca: string | Buffer | undefined,
    /** The Platform Plane's address, where the Authority Plane is learnt; none for a given token. */
    platformEndpoint: string | undefined,
  ) {
    this.source = credentials.source;
    this.platform = platformEndpoint === undefined ? undefined : new Platform(platformEndpoint, ca);
  }

  /** The attestation a connection shows, read now; none for an access key or a token. */
  attested(): Promise<Attested | undefined> {
    return this.source.kind === "attestation" ? this.source.read() : Promise.resolve(undefined);
  }

  /**
   * The headers of one request of `method` to `url` on a connection to `listener` showing
   * `attested`, with the `nonce` that connection was given, once it was given one.
   */
  async headers(
    listener: Listener,
    attested: Attested | undefined,
    method: string,
    url: string,
    nonce: string | undefined,
  ): Promise<Record<string, string>> {
    if (this.source.kind === "token") {
      this.refuseMtls(listener, "a token");
      return { authorization: `Bearer ${this.source.token.reveal()}` };
    }
    // The profile first: a listener this credential cannot reach is refused before anything is asked.
    const issued = await this.token(this.profileFor(listener), attested);
    const token = issued.token.reveal();
    if (issued.profile !== "dpop") return { authorization: `Bearer ${token}` };
    const key = attested?.proofKey ?? this.bound!;
    return { authorization: `DPoP ${token}`, dpop: key.proof(method, url, token, nonce) };
  }

  /** The listener refused the token: the next request obtains another. */
  forget(): void {
    this.held.clear();
  }

  /** The token of `profile` for a connection showing `attested`: the one held while it serves, else a new one. */
  private async token(profile: Profile, attested: Attested | undefined): Promise<Issued> {
    const authority = await this.platform!.authority();
    const key = this.keyOf(authority, profile, attested);
    const now = Date.now();
    const held = this.held.get(key);
    if (held !== undefined && now < held.renewAt) return held;
    if (attested !== undefined && attested.notAfter * 1000 <= now) {
      if (held !== undefined && now < held.expiresAt) return held;
      throw usage(`the attestation of ${attested.identifier} expired: no new token is asked with it; renew the certificate`);
    }
    let obtaining = this.obtaining.get(key);
    if (obtaining === undefined) {
      obtaining = this.obtain(authority, profile, attested).finally(() => this.obtaining.delete(key));
      this.obtaining.set(key, obtaining);
    }
    try {
      const issued = await obtaining;
      this.keep(key, issued);
      return issued;
    } catch (error) {
      // The Authority Plane binds every token, as under `regulated`: the access key binds a key
      // of its own and asks once more.
      if (profile === "bearer" && this.source.kind === "access-key" && error instanceof Refusal && error.code === "invalid_dpop_proof") {
        this.bound ??= ProofKey.generate();
        return this.token("dpop", attested);
      }
      // While a renewal fails, the token held serves until it ends.
      if (held !== undefined && Date.now() < held.expiresAt) return held;
      throw error;
    }
  }

  /** The profile a token toward `listener` takes with this source's credential. */
  private profileFor(listener: Listener): Profile {
    if (this.source.kind === "attestation") return listener === "mtls" ? "certificate" : "dpop";
    this.refuseMtls(listener, "an access key");
    return this.bound === undefined ? "bearer" : "dpop";
  }

  /** `req1-iam-community.md` Example 4: a bearer never reaches an mTLS listener. */
  private refuseMtls(listener: Listener, credential: string): void {
    if (listener === "mtls") {
      throw new Refusal(
        "validation",
        Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED,
        `the listener asks for a client certificate, and this client signs in with ${credential}: use a certificate or a listener without mutual TLS`,
      );
    }
  }

  /** What a token is held under: the issuer, the profile and the confirmation, the destination being the source's. */
  private keyOf(authority: AuthorityPlane, profile: Profile, attested: Attested | undefined): string {
    const confirmation = profile === "certificate" ? attested!.x5t : profile === "dpop" ? (attested?.proofKey ?? this.bound!).jkt : "";
    return [authority.issuer, profile, confirmation].join(" ");
  }

  private keep(key: string, issued: Issued): void {
    const now = Date.now();
    for (const [each, held] of this.held) if (held.expiresAt <= now) this.held.delete(each);
    this.held.set(key, issued);
  }

  /** A new token, checked to be what was asked: of the profile asked, bound as asked, for the destination asked, from the issuer published. */
  private async obtain(authority: AuthorityPlane, profile: Profile, attested: Attested | undefined): Promise<Issued> {
    const form = new URLSearchParams({ grant_type: "client_credentials", resource: this.resource });
    const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
    if (this.source.kind === "access-key") {
      const pair = `${encodeURIComponent(this.source.accessKey)}:${encodeURIComponent(this.source.secretKey.reveal())}`;
      headers.authorization = `Basic ${Buffer.from(pair).toString("base64")}`;
    } else {
      form.set("client_id", attested!.identifier);
    }
    const proofKey = profile === "dpop" ? (attested?.proofKey ?? this.bound) : undefined;
    const url = tokenUrl(authority.url);
    // One connection, showing the attestation when there is one: a nonce is retried on it.
    const agent = new https.Agent({
      keepAlive: true,
      maxSockets: 1,
      ...(this.ca === undefined ? {} : { ca: this.ca }),
      ...(attested === undefined ? {} : { cert: attested.chain, key: attested.key.reveal() }),
    });
    const startedAt = Date.now();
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
        if (answer.status !== 200) {
          const code = typeof body?.error === "string" ? body.error : "http_status";
          const detail = typeof body?.error_description === "string" ? body.error_description : `the token endpoint answered ${answer.status}`;
          throw new Refusal(classOfStatus(answer.status), code, detail, { httpStatus: answer.status });
        }
        return this.check(body, authority, profile, attested, proofKey, startedAt);
      }
    } finally {
      agent.destroy();
    }
  }

  private check(
    body: Record<string, unknown> | undefined,
    authority: AuthorityPlane,
    profile: Profile,
    attested: Attested | undefined,
    proofKey: ProofKey | undefined,
    startedAt: number,
  ): Issued {
    if (typeof body?.access_token !== "string" || body.access_token === "" || typeof body.expires_in !== "number" || body.expires_in <= 0) {
      throw new Refusal(Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, "the Authority Plane's token answer holds no access token and lifetime");
    }
    const token = body.access_token;
    const header = headerOf(token);
    const claims = claimsOf(token);
    if (!/^[\x21-\x7e]+$/.test(token) || claims === undefined || !["at+jwt", "application/at+jwt"].includes(String(header?.typ).toLowerCase())) {
      throw refused("the token endpoint issued something other than an access token");
    }
    const expected = profile === "dpop" ? "dpop" : "bearer";
    if (String(body?.token_type).toLowerCase() !== expected) {
      throw refused(`the token endpoint issued a ${String(body?.token_type)} token where a ${expected} one was asked`);
    }
    const cnf = JSON.stringify(claims.cnf);
    const asked =
      profile === "dpop" ? JSON.stringify({ jkt: proofKey!.jkt }) : profile === "certificate" ? JSON.stringify({ "x5t#S256": attested!.x5t }) : undefined;
    if (cnf !== asked) throw refused("the token endpoint bound the token to another confirmation than the one asked");
    if (claims.iss !== authority.issuer) throw refused(`the token was issued by another issuer than ${authority.issuer}`);
    if (claims.aud !== this.resource) throw refused(`the token is not for ${this.resource}`);
    const lifetime = body.expires_in * 1000;
    // Counted from the ask, never from the answer; never past the attestation's end.
    const expiresAt = Math.min(startedAt + lifetime, attested === undefined ? Infinity : attested.notAfter * 1000);
    return { token: new Secret(token), profile, expiresAt, renewAt: Math.min(startedAt + (lifetime * 2) / 3, expiresAt) };
  }
}

function headerOf(token: string): Record<string, unknown> | undefined {
  try {
    return JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

/** A token the client never sends: it is not the token asked. */
function refused(message: string): Refusal {
  return new Refusal("authorization", "unauthenticated", message);
}

/** The Authority Plane's token endpoint at `base`, its address as the Platform Plane's document reads: the URL a token request's DPoP proof names. */
export function tokenUrl(base: string): string {
  return `${base}${TOKEN_PATH}`;
}
