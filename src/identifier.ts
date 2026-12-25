// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// Workload identifiers, their prefixes and the references below a Plane, in their one canonical
// form (`req1-iam-community.md` Workload identifiers, Canonical form, Kinds, Resource profile,
// Workspace remotes). Any other spelling is refused, never normalised: `invalid_argument`, with
// the reason in prose. The SDKs share the parser's vectors, `contracts/vectors/identifiers.json`.

import { Refusal } from "./errors";

/** The scheme of a Permguard ID. */
export const SCHEME = "permguard://";
const MAX_BYTES = 2048;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SEGMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const CATALOG_NAME = /^[a-z][a-z0-9_-]{1,61}[a-z0-9]$/;
const REF_SEGMENT = /^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$/;

/** What a kind takes after it: always a name, never one, or one only for a successor. */
export type Naming = "always" | "never" | "successor";

/** Every kind, always the fourth segment, with its naming and the port it owns for resolution. */
export const KINDS: Readonly<Record<string, { naming: Naming; port?: number }>> = {
  "platform-plane": { naming: "never", port: 11443 },
  "authority-plane": { naming: "never", port: 8443 },
  "audit-plane": { naming: "successor", port: 9443 },
  "inventory-plane": { naming: "successor", port: 10443 },
  "control-plane": { naming: "always", port: 6443 },
  "data-plane": { naming: "always", port: 7443 },
  host: { naming: "always" },
  application: { naming: "always" },
  "tenant-plane": { naming: "never" },
  /** An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is. */
  "infrastructure-host": { naming: "always" },
};

const PRINCIPALS = ["identity", "workload"];
/** The Planes a reference starts from: those that hold what a tenant owns. */
const REFERENCED = ["authority-plane", "audit-plane", "inventory-plane", "control-plane", "data-plane"];

/**
 * A workload's identifier, `permguard://{org}/{partition}/{region}/{kind}[/{name}]`, a principal,
 * `…/authority-plane/tenants/{tenant}/{principal}/{name}`, or a tenant's application,
 * `…/application/tenants/{tenant}/{name}`.
 */
export class Identifier {
  private constructor(
    readonly org: string,
    readonly partition: string,
    readonly region: string,
    readonly kind: string,
    /** A principal's tenant, or a tenant's application's. */
    readonly tenant: string | undefined,
    /** A principal's: `identity`, a person, or `workload`, a tenant's automation (D35). */
    readonly principal: string | undefined,
    /** None for the kinds one per partition, but an Audit or Inventory Plane's successor. */
    readonly name: string | undefined,
  ) {}

  /** The identifier `text` spells, refused `invalid_argument` unless it is canonical. */
  static parse(text: string): Identifier {
    return refusing("an identifier", text, () => {
      const { org, path } = front(text);
      refuse(path === undefined, "an identifier names a partition, a region and a kind");
      refuse(path!.endsWith("/"), "an identifier ends with no `/`: with one it is a prefix");
      return Identifier.of(org, path!.split("/"));
    });
  }

  /** The identifier of `org` whose segments after it are `segments`. */
  private static of(org: string, segments: string[]): Identifier {
    refuse(segments.length < 3 || segments.includes(""), "a partition, a region and a kind, with no empty segment");
    const [partition, region, kind, ...tail] = segments;
    refuse(!isPartition(partition), "a partition is `global` or a UUID in lower case");
    refuse(!SEGMENT.test(region), "a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`");
    refuse(!(kind in KINDS), `\`${kind}\` is not a kind`);
    const naming = KINDS[kind].naming;
    const make = (tenant?: string, principal?: string, name?: string) =>
      new Identifier(org, partition, region, kind, tenant, principal, name);
    if (kind === "authority-plane" && tail.length === 4) {
      refuse(tail[0] !== "tenants" || !isTenant(tail[1]), "a principal names its tenant: `tenants/{tenant}`");
      refuse(!PRINCIPALS.includes(tail[2]), "a principal is `identity` or `workload`");
      refuse(!isName(tail[3]), "a principal's name is `[a-z0-9-]`, 1 to 63 characters, never `tenants`");
      return make(tail[1], tail[2], tail[3]);
    }
    if (kind === "application" && tail.length === 3) {
      refuse(tail[0] !== "tenants" || !isTenant(tail[1]), "a tenant's application names its tenant: `tenants/{tenant}`");
      refuse(tail[1] === "administration", "`administration` has no applications");
      refuse(!isName(tail[2]), "an application's name is `[a-z0-9-]`, 1 to 63 characters, never `tenants`");
      return make(tail[1], undefined, tail[2]);
    }
    if (tail.length === 0) {
      refuse(naming === "always", `a ${kind} always has a name`);
      return make();
    }
    refuse(naming === "never", `the ${kind} is one per partition: it takes no name`);
    refuse(tail.length !== 1 || !isName(tail[0]), "one name after the kind, `[a-z0-9-]`, 1 to 63 characters, never `tenants`");
    refuse(
      (kind === "host" || kind === "infrastructure-host") && !UUID.test(tail[0]),
      "a Host's name is its host_id, a UUID in lower case",
    );
    return make(undefined, undefined, tail[0]);
  }

  /** The segments after the partition: what a prefix is matched against. */
  get path(): string[] {
    const path = [this.region, this.kind];
    if (this.tenant !== undefined) path.push("tenants", this.tenant);
    if (this.principal !== undefined) path.push(this.principal);
    if (this.name !== undefined) path.push(this.name);
    return path;
  }

  toString(): string {
    return `${SCHEME}${this.org}/${this.partition}/${this.path.join("/")}`;
  }
}

/** A prefix of identifiers: whole segments, ending with `/`, reaching at least the partition. */
export class Prefix {
  private constructor(
    readonly org: string,
    readonly partition: string,
    /** The segments after the partition, the region first. */
    readonly segments: readonly string[],
  ) {}

  /** The prefix `text` spells, refused `invalid_argument` unless it is canonical. */
  static parse(text: string): Prefix {
    return refusing("a prefix", text, () => {
      const { org, path } = front(text);
      refuse(path === undefined || path === "" || path === "/", "a prefix reaches at least the partition");
      refuse(!path!.endsWith("/"), "a prefix ends with `/`: without one it is an identifier");
      const segments = path!.slice(0, -1).split("/");
      refuse(segments.includes(""), "an empty segment");
      refuse(!isPartition(segments[0]), "a partition is `global` or a UUID in lower case");
      refuse(
        !segments.slice(1).every((segment) => SEGMENT.test(segment)),
        "a segment is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`",
      );
      if (segments.length >= 3) {
        const [kind, ...tail] = segments.slice(2);
        refuse(!(kind in KINDS), `\`${kind}\` is not a kind`);
        // Some identifier of the kind holds more segments than the prefix, starting with them.
        refuse(KINDS[kind].naming === "never" && kind !== "authority-plane", `nothing lies below the ${kind}: it is one per partition`);
        if (tail.length > 0) {
          refuse(
            (kind !== "application" && kind !== "authority-plane") || tail[0] !== "tenants",
            `nothing lies below this ${kind}'s identifier`,
          );
          if (tail.length >= 2) {
            refuse(!isTenant(tail[1]), `\`${tail[1]}\` is not a tenant`);
            if (kind === "application") {
              refuse(tail[1] === "administration", "`administration` has no applications");
              refuse(tail.length !== 2, "nothing lies below an application's identifier");
            } else {
              refuse(
                !(tail.length === 2 || (tail.length === 3 && PRINCIPALS.includes(tail[2]))),
                "a principal is `identity` or `workload`, and nothing lies below one",
              );
            }
          }
        }
      }
      return new Prefix(org, segments[0], segments.slice(1));
    });
  }

  /** Whether the prefix covers `identifier`, segment by segment, never part of a name. */
  covers(identifier: Identifier): boolean {
    const path = identifier.path;
    return (
      this.org === identifier.org &&
      this.partition === identifier.partition &&
      path.length > this.segments.length &&
      this.segments.every((segment, at) => path[at] === segment)
    );
  }

  toString(): string {
    return `${SCHEME}${this.org}/${[this.partition, ...this.segments].join("/")}/`;
  }
}

/**
 * A reference to what a Plane holds: the Plane's identifier, then `tenants/{tenant}`, then under a
 * Control or Data Plane `profile/native/zones/{zone}`, then under a Control Plane `ledgers/{ledger}`
 * and an optional `@{ref}`. A reference is never an identifier: a token's `resource` is the
 * reference's identifier alone.
 */
export class Reference {
  private constructor(
    readonly identifier: Identifier,
    readonly tenant: string,
    /** A zone's catalog name or id. */
    readonly zone: string | undefined,
    /** A ledger's catalog name or id, only below a Control Plane's zone. */
    readonly ledger: string | undefined,
    /** A ref, only after a ledger. */
    readonly ref: string | undefined,
  ) {}

  /** The reference `text` spells, refused `invalid_argument` unless it is canonical. */
  static parse(text: string): Reference {
    return refusing("a reference", text, () => {
      const { org, path: whole } = front(text);
      refuse(whole === undefined, "a reference names a Plane and a tenant");
      const at = whole!.indexOf("@");
      const path = at < 0 ? whole! : whole!.slice(0, at);
      const ref = at < 0 ? undefined : whole!.slice(at + 1);
      refuse(path.endsWith("/"), "a reference ends with no `/`");
      const segments = path.split("/");
      refuse(
        segments.length < 3 || !REFERENCED.includes(segments[2]),
        "a reference starts with the identifier of an Authority, Audit, Inventory, Control or Data Plane",
      );
      const kind = segments[2];
      // A Control or Data Plane always has a name, the Authority Plane never, and an Audit or
      // Inventory Plane only as a successor.
      const named =
        kind === "control-plane" || kind === "data-plane"
          ? 1
          : kind !== "authority-plane" && segments.length > 3 && segments[3] !== "tenants"
            ? 1
            : 0;
      const identifier = Identifier.parse(`${SCHEME}${org}/${segments.slice(0, 3 + named).join("/")}`);
      const below = segments.slice(3 + named);
      refuse(below.length < 2 || below[0] !== "tenants", "a reference names a tenant: `tenants/{tenant}`");
      refuse(!isTenant(below[1]), `\`${below[1]}\` is not a tenant`);
      const after = below.slice(2);
      let zone: string | undefined;
      let ledger: string | undefined;
      if (after.length > 0) {
        // Only a Control or Data Plane holds zones, each under `profile/native`, and only a
        // Control Plane a zone's ledgers (Resource profile).
        refuse(kind !== "control-plane" && kind !== "data-plane", `the ${kind} stops at the tenant`);
        refuse(after[0] !== "profile", "a zone follows the resource profile, `profile/native`");
        refuse(after[1] !== "native", "`native` is the one resource profile");
        refuse(!(after.length === 4 || after.length === 6) || after[2] !== "zones", "the profile is followed by `zones/{zone}`");
        zone = catalog(after[3], "zone");
        if (after.length === 6) {
          refuse(kind !== "control-plane" || after[4] !== "ledgers", "ledgers lie only below a Control Plane's zone");
          ledger = catalog(after[5], "ledger");
        }
      }
      if (ref !== undefined) {
        refuse(ledger === undefined, "a ref follows a ledger");
        refuse(
          ref.length === 0 || ref.length > 255 || !ref.split("/").every((segment) => REF_SEGMENT.test(segment)),
          "a ref is lower-case segments of `[a-z0-9_-]`, at most 255 characters",
        );
      }
      return new Reference(identifier, below[1], zone, ledger, ref);
    });
  }

  /** The reference written from its parts, refused as a parsed one is. */
  static of(parts: { identifier: Identifier | string; tenant: string; zone?: string; ledger?: string; ref?: string }): Reference {
    return Reference.parse(write(String(parts.identifier), parts));
  }

  toString(): string {
    return write(this.identifier.toString(), this);
  }
}

/** A reference's text, from its parts. */
function write(identifier: string, parts: { tenant: string; zone?: string; ledger?: string; ref?: string }): string {
  let text = `${identifier}/tenants/${parts.tenant}`;
  if (parts.zone !== undefined) text += `/profile/native/zones/${parts.zone}`;
  if (parts.ledger !== undefined) text += `/ledgers/${parts.ledger}`;
  if (parts.ref !== undefined) text += `@${parts.ref}`;
  return text;
}

class Refused extends Error {}

function refuse(condition: boolean, why: string): void {
  if (condition) throw new Refused(why);
}

/** Runs `parse`, a refusal turned into the `invalid_argument` the Planes answer. */
function refusing<T>(what: string, text: string, parse: () => T): T {
  try {
    return parse();
  } catch (error) {
    if (error instanceof Refused) {
      throw new Refusal("validation", "invalid_argument", `${JSON.stringify(text)} is not ${what}: ${error.message}`);
    }
    throw error;
  }
}

function isOrg(text: string): boolean {
  const labels = text.split(".");
  return text.length <= 253 && labels.every((label) => LABEL.test(label)) && !/^[0-9]+$/.test(labels[labels.length - 1]);
}

function isPartition(text: string): boolean {
  return text === "global" || UUID.test(text);
}

function isTenant(text: string): boolean {
  return text === "administration" || text === "application" || UUID.test(text);
}

function isName(text: string): boolean {
  return text !== "tenants" && SEGMENT.test(text);
}

/** The org and the path after it: the checks every form shares. */
function front(text: string): { org: string; path: string | undefined } {
  refuse(typeof text !== "string", "not text");
  refuse(Buffer.byteLength(text) > MAX_BYTES, `longer than ${MAX_BYTES} bytes`);
  refuse(!text.startsWith(SCHEME), "the scheme is `permguard://`, in lower case");
  const rest = text.slice(SCHEME.length);
  refuse(/[%*?#]/.test(rest), "no `%`, `*`, query or fragment");
  const slash = rest.indexOf("/");
  const org = slash < 0 ? rest : rest.slice(0, slash);
  refuse(!isOrg(org), "the org is a DNS name in lower case ASCII, with no port, user or trailing dot");
  return { org, path: slash < 0 ? undefined : rest.slice(slash + 1) };
}

/** A zone's or a ledger's name or id: a UUID in lower case, or a name the catalog accepts. */
function catalog(text: string, what: string): string {
  refuse(
    !UUID.test(text) && !CATALOG_NAME.test(text),
    `a ${what} is an id in lower case or a catalog name: a letter, then \`[a-z0-9_-]\`, 3 to 63 characters`,
  );
  return text;
}
