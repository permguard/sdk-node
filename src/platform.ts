// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The Platform Plane, where every client starts (`req1-iam-community.md` SDKs, Platform Plane): its
// document, `GET /.well-known/permguard-platform`, names the partition's Authority Plane, its
// address and the issuer its tokens carry. The SDK reads it once at start and again every
// `platform.refresh`, five minutes; a document it cannot read leaves the one it holds in force, and
// one that names another Authority Plane is another installation, never followed.

import * as https from "node:https";
import { Refusal } from "./errors";
import { exchange, jsonOf } from "./exchange";
import { Identifier } from "./identifier";

const DOCUMENT_PATH = "/.well-known/permguard-platform";
/** `platform.refresh`: how long a document is held before it is read again. */
export const PLATFORM_REFRESH_MS = 5 * 60_000;
const TIMEOUT_MS = 10_000;

/** The Authority Plane a document names. */
export interface AuthorityPlane {
  identifier: string;
  /** Where its token endpoint answers, `https://`. */
  url: string;
  /** The `iss` its tokens carry. */
  issuer: string;
}

/** The Platform Plane at an address, and the document read there. */
export class Platform {
  private readonly endpoint: URL;
  private held: { authority: AuthorityPlane; at: number } | undefined;
  private reading: Promise<AuthorityPlane> | undefined;

  constructor(
    endpoint: string,
    /** The trust anchors of its certificate, PEM; the system's when none. */
    private readonly ca: string | Buffer | undefined,
  ) {
    let parsed: URL;
    try {
      parsed = new URL(endpoint);
    } catch {
      throw usage(`the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not ${JSON.stringify(endpoint)}`);
    }
    // Discovery says where a credential goes: it is read only over verified TLS.
    if (parsed.protocol !== "https:" || !["", "/"].includes(parsed.pathname) || parsed.search || parsed.hash || parsed.username || parsed.password) {
      throw usage(`the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not ${JSON.stringify(endpoint)}`);
    }
    this.endpoint = parsed;
  }

  /** The Authority Plane the document names: the held one while it is fresh, else read again. */
  async authority(): Promise<AuthorityPlane> {
    if (this.held !== undefined && Date.now() - this.held.at < PLATFORM_REFRESH_MS) {
      return this.held.authority;
    }
    this.reading ??= this.read().finally(() => {
      this.reading = undefined;
    });
    return this.reading;
  }

  private async read(): Promise<AuthorityPlane> {
    let authority: AuthorityPlane;
    try {
      authority = await this.fetch();
    } catch (error) {
      // A Platform Plane out of reach leaves the document held in force.
      if (this.held !== undefined) return this.held.authority;
      throw error;
    }
    if (this.held !== undefined && this.held.authority.identifier !== authority.identifier) {
      // Another Authority Plane is another installation: the held one stays (Platform Plane, Refresh).
      this.held = { authority: this.held.authority, at: Date.now() };
      return this.held.authority;
    }
    this.held = { authority, at: Date.now() };
    return authority;
  }

  private async fetch(): Promise<AuthorityPlane> {
    const url = new URL(DOCUMENT_PATH, this.endpoint);
    const agent = new https.Agent(this.ca === undefined ? {} : { ca: this.ca });
    try {
      const answer = await exchange(url, { method: "GET", agent, timeoutMs: TIMEOUT_MS, peer: "the Platform Plane" });
      if (answer.status !== 200) {
        throw new Refusal(Refusal.UNAVAILABLE, "http_status", `the Platform Plane answered ${answer.status} at ${url}`, {
          httpStatus: answer.status,
        });
      }
      return authorityOf(jsonOf(answer));
    } finally {
      agent.destroy();
    }
  }
}

/** The Authority Plane of a document, refused unless the document is one of its version and form. */
export function authorityOf(document: unknown): AuthorityPlane {
  const object = (value: unknown) =>
    value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  const body = object(document);
  const authority = object(body?.authority);
  const text = (value: unknown) => (typeof value === "string" ? value : "");
  try {
    if (body?.version !== 1 || authority === undefined) throw new Error("not a document of version 1");
    const platform = Identifier.parse(text(body.platform));
    const named = Identifier.parse(text(authority.identifier));
    if (platform.kind !== "platform-plane" || named.kind !== "authority-plane") {
      throw new Error("it names no Platform Plane and Authority Plane");
    }
    if (named.org !== platform.org || named.partition !== platform.partition) {
      throw new Error("it names an Authority Plane of another org or partition");
    }
    const url = authorityBase(text(authority.url));
    const issuer = text(authority.issuer);
    if (!issuer) throw new Error("the Authority Plane's issuer is missing");
    return { identifier: named.toString(), url, issuer };
  } catch (error) {
    throw new Refusal(Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, `the Platform Plane's document does not read: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function usage(message: string): Refusal {
  return new Refusal("validation", Refusal.USAGE, message);
}

/** The Authority Plane's address as the Platform Plane's document gives it: `https://`, written without a trailing `/`. */
export function authorityBase(given: string): string {
  const url = new URL(given);
  if (url.protocol !== "https:") throw new Error("the Authority Plane's url is not https://");
  return url.toString().replace(/\/$/, "");
}
