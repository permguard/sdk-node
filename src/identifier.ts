// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// Permguard IDs, their prefixes and the references below a Plane, in their one canonical form
// (`req2-permguard-ids.md`), read as Permguard's crate `permguard-id` reads them:
//
//   permguard://{org}/{partition}/{region}/{tenant}/{kind}                     a singleton
//   permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}              an instance
//   permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id}
//
// The tenant is `platform` or an Account ID of 16 digits; a kind is a singleton, never named, or an
// instance, always named; a name, a pool and an object's id are a UUID v7 or a chosen name. Any
// other spelling is refused, never normalised: `invalid_argument`, with the `reason` the shared
// vectors, `contracts/vectors/identifiers.json`, write beside each refusal.

import { Refusal } from "./errors";

/** The scheme of a Permguard ID. */
export const SCHEME = "permguard://";
/** The scheme of the SPIFFE ID a Permguard ID maps to: its path under the trust domain `{org}`. */
export const SPIFFE_SCHEME = "spiffe://";
/** The longest identifier, prefix or reference, in bytes, as a SPIFFE ID. */
export const MAX_BYTES = 2048;
/** The installation's own tenant; any other is an Account ID. */
export const PLATFORM = "platform";
/** The segment that opens what a Plane holds of a tenant, in a reference: never a name. */
const TENANTS = "tenants";

/** Whether a kind's identifier takes a name: a singleton, one per partition, never; an instance always. */
export type Naming = "always" | "never";

/**
 * Every kind, always the fifth segment: its naming, the port it owns for resolution, and whether it
 * is only ever the tenant `platform`'s, as every kind but a Control Plane, a Data Plane and an
 * identity pool is.
 */
export const KINDS: Readonly<Record<string, { naming: Naming; port?: number; platformOnly: boolean }>> = {
  "platform-plane": { naming: "never", port: 11443, platformOnly: true },
  "authority-plane": { naming: "never", port: 8443, platformOnly: true },
  "audit-plane": { naming: "always", port: 9443, platformOnly: true },
  "inventory-plane": { naming: "always", port: 10443, platformOnly: true },
  "control-plane": { naming: "always", port: 6443, platformOnly: false },
  "data-plane": { naming: "always", port: 7443, platformOnly: false },
  host: { naming: "always", platformOnly: true },
  "identity-pool": { naming: "always", platformOnly: false },
  "tenant-plane": { naming: "never", platformOnly: true },
  /** An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is. */
  "infrastructure-host": { naming: "always", platformOnly: true },
};

/**
 * What an identity pool holds, the seventh segment: every object kind of the grammar, Community's
 * four first, then Enterprise's. Every one is parsed; which a product serves is the product's.
 */
export const OBJECT_KINDS: readonly string[] = [
  "identity",
  "workload",
  "application",
  "identity-source",
  "group",
  "role",
  "permission",
  "service-catalog",
  "ai-gateway",
  "model",
  "mcp-gateway",
  "mcp-server",
  "tool",
];
/** The object kinds Community serves. */
export const COMMUNITY_OBJECT_KINDS: readonly string[] = OBJECT_KINDS.slice(0, 4);

/** Why a text is refused, by the stable token Permguard's vectors write beside each refusal. */
export const REASONS = {
  too_long: "it is longer than 2048 bytes",
  scheme: "it starts with `permguard://`, in lower case",
  spiffe_scheme: "it starts with `spiffe://`, in lower case",
  encoded: "percent-encoding is refused, never decoded",
  wildcard: "`*` is refused everywhere: nothing holds a wildcard",
  query_or_fragment: "a query or a fragment is refused",
  org: "the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot",
  empty_segment: "an empty segment is refused",
  trailing_slash: "it never ends with `/`: a prefix does",
  missing_slash: "a prefix ends with `/`: without it an entry is one identifier",
  segment: "a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`",
  partition: "the partition is `global` or a UUID in lower case with hyphens",
  tenant: "a tenant is `platform` or an Account ID, exactly 16 decimal digits, the first not `0`",
  no_tenant: "the fourth segment is the tenant, `platform` or an Account ID, and the kind the fifth",
  kind: `the fifth segment is a kind: ${Object.keys(KINDS).join(", ")}`,
  platform_kind: "only a Control Plane, a Data Plane and an identity pool are of an Account ID",
  pool_required: "an identity pool always has its pool, `default` in Community",
  object_kind: `an object kind is ${OBJECT_KINDS.join(", ")}`,
  object_id_required: "an object kind is always followed by its id",
  object_outside_pool: "an object kind follows only `identity-pool/{pool}`",
  host_name: "a Host's name is its host_id, a UUID v7 in lower case",
  name_required: "a Control, Data, Audit or Inventory Plane and a Host, federated or not, always have a name",
  name_refused: "the Platform, Authority and Tenant Plane are one per partition and take no name",
  name: "a name, a pool or an id is a UUID v7, or a chosen name: `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a digit",
  name_uuid: "a name shaped as a UUID is a UUID v7 in lower case: version 7, the RFC variant",
  tenants_name: "`tenants` is never a name: it opens what a Plane holds of a tenant",
  covers_nothing: "no identifier lies below it",
  not_a_plane: "a reference starts with the identifier of an Authority, Audit, Inventory, Control or Data Plane",
  profile_required: "a zone follows the resource profile, `profile/native`",
  profile_other: "the resource profile is `native`, and nothing else",
  profile_not_here: "only a Control or Data Plane takes a resource profile",
  catalog_name: "a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens",
  ref_name: "a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter and ending with a letter or a digit",
  shape: "its segments are not one of the forms it takes",
} as const;

/** The stable token of a refusal, `Refusal.reason`. */
export type Reason = keyof typeof REASONS;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const GUID_SHAPE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
const SEGMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;
const CHOSEN_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const ACCOUNT_ID = /^[1-9][0-9]{15}$/;
const CATALOG_NAME = /^[a-z][a-z0-9_-]{1,61}[a-z0-9]$/;
const REF_SEGMENT = /^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$/;
/** The Planes a reference starts from: those that hold what a tenant owns. */
const REFERENCED = ["authority-plane", "audit-plane", "inventory-plane", "control-plane", "data-plane"];
const HOST_KINDS = ["host", "infrastructure-host"];

/** A name, a pool or an id: a UUID v7 in its one spelling, or a chosen name, never shaped as a UUID. */
export class Name {
  private constructor(readonly text: string) {}

  /** The name `text` spells, refused `invalid_argument` unless it is one. */
  static parse(text: string): Name {
    return reading("a name", text, () => {
      check(typeof text === "string", "name");
      return new Name(name(text));
    });
  }

  /** Whether the name is a UUID v7, rather than a chosen name. */
  get isUuid(): boolean {
    return uuidShaped(this.text);
  }

  toString(): string {
    return this.text;
  }
}

/** `{org}/{partition}/{region}`: where a resource was created, the first three segments of its Permguard ID. */
export class Scope {
  constructor(
    readonly org: string,
    readonly partition: string,
    readonly region: string,
  ) {
    reading("a scope", `${org}/${partition}/${region}`, () => {
      check(typeof org === "string" && isOrg(org), "org");
      check(typeof partition === "string" && isPartition(partition), "partition");
      check(typeof region === "string" && SEGMENT.test(region), "segment");
    });
  }
}

/**
 * A Plane, a Host, an identity pool, or an object of a pool:
 * `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`. Read with
 * `parse` or made with `singleton`, `instance`, `identityPool` or `poolObject`, which refuse what
 * the parser refuses.
 */
export class PermguardId {
  private constructor(
    readonly org: string,
    readonly partition: string,
    readonly region: string,
    /** Always present: `platform` or an Account ID. */
    readonly tenant: string,
    readonly kind: string,
    /** The sixth segment: an instance's name, or the pool of an `identity-pool`; a singleton has none. */
    readonly name: string | undefined,
    /** Only below `identity-pool/{pool}`. */
    readonly objectKind: string | undefined,
    /** Only below `identity-pool/{pool}`: a chosen name or a UUID v7. */
    readonly objectId: string | undefined,
  ) {}

  /** The Permguard ID `text` spells, refused `invalid_argument` unless it is canonical. */
  static parse(text: string): PermguardId {
    return reading("an identifier", text, () => {
      const { org, path } = split(text, SCHEME, "scheme");
      check(path !== undefined, "shape");
      check(!path!.endsWith("/"), "trailing_slash");
      return PermguardId.read(org, segments(path!));
    });
  }

  /**
   * Reads the SPIFFE ID of a Permguard ID, `spiffe://{org}/{partition}/{region}/{tenant}/…`; any
   * other SPIFFE ID is refused: it maps to a Permguard ID only through an Identity Source's rules.
   */
  static fromSpiffe(text: string): PermguardId {
    return reading("the SPIFFE ID of a Permguard ID", text, () => {
      check(typeof text === "string", "shape");
      check(Buffer.byteLength(text) <= MAX_BYTES, "too_long");
      check(text.startsWith(SPIFFE_SCHEME), "spiffe_scheme");
      return within(() => PermguardId.parse(SCHEME + text.slice(SPIFFE_SCHEME.length)));
    });
  }

  /** The Platform, Authority or Tenant Plane of `scope`, the tenant `platform`'s; refused for an instance's kind. */
  static singleton(scope: Scope, kind: string): PermguardId {
    return PermguardId.ofParts(scope, PLATFORM, kind, []);
  }

  /**
   * A Control, Data, Audit or Inventory Plane, a Host or an identity pool of `tenant`, named `name`;
   * refused for a singleton, for a kind only `platform` has under an Account ID, and for a Host's
   * name that is not a UUID v7.
   */
  static instance(scope: Scope, tenant: string, kind: string, name: string | Name): PermguardId {
    return PermguardId.ofParts(scope, tenant, kind, [name]);
  }

  /** The identity pool `pool` of `tenant`. */
  static identityPool(scope: Scope, tenant: string, pool: string | Name): PermguardId {
    return PermguardId.ofParts(scope, tenant, "identity-pool", [pool]);
  }

  /** The object `id` of kind `objectKind` in the pool `pool` of `tenant`. */
  static poolObject(scope: Scope, tenant: string, pool: string | Name, objectKind: string, id: string | Name): PermguardId {
    return PermguardId.ofParts(scope, tenant, "identity-pool", [pool, objectKind, id]);
  }

  /** The identifier these parts write, each part checked first, then refused as the parser refuses its text. */
  private static ofParts(scope: Scope, tenant: string, kind: string, after: (string | Name)[]): PermguardId {
    const parts = after.map(String);
    const text =
      scope instanceof Scope ? `${SCHEME}${[scope.org, scope.partition, scope.region, tenant, kind, ...parts].join("/")}` : String(scope);
    reading("an identifier", text, () => {
      check(scope instanceof Scope, "shape");
      check(typeof tenant === "string" && isTenant(tenant), "tenant");
      check(kind in KINDS, "kind");
      if (kind === "identity-pool" && parts.length === 3) check(OBJECT_KINDS.includes(parts[1]), "object_kind");
      parts.forEach(name);
    });
    return PermguardId.parse(text);
  }

  /** `{org}/{partition}/{region}`: where the resource was created. */
  get scope(): Scope {
    return new Scope(this.org, this.partition, this.region);
  }

  /** The pool, only under `identity-pool`. */
  get pool(): string | undefined {
    return this.kind === "identity-pool" ? this.name : undefined;
  }

  /** The identifier this one lies below: a pool object's pool. A Plane, a Host and a pool lie below none. */
  get parent(): PermguardId | undefined {
    if (this.objectKind === undefined) return undefined;
    return PermguardId.parse(`${SCHEME}${[this.org, this.partition, this.region, this.tenant, this.kind, this.name].join("/")}`);
  }

  /** The SPIFFE ID of this Permguard ID: its path under the trust domain `{org}`. */
  toSpiffe(): string {
    return SPIFFE_SCHEME + this.toString().slice(SCHEME.length);
  }

  equals(other: PermguardId): boolean {
    return this.toString() === other.toString();
  }

  toString(): string {
    const after = [this.name, this.objectKind, this.objectId].filter((part) => part !== undefined);
    return `${SCHEME}${[this.org, this.partition, this.region, this.tenant, this.kind, ...after].join("/")}`;
  }

  /** The identifier `parts` spell after the org, or why they spell none. */
  private static read(org: string, parts: string[]): PermguardId {
    check(parts.length >= 3, "shape");
    const [partition, region, tenant, ...rest] = parts;
    check(isPartition(partition), "partition");
    check(SEGMENT.test(region), "segment");
    tenantOf(tenant);
    check(rest.length > 0, "shape");
    const [kind, ...tail] = [kindOf(rest[0], tenant), ...rest.slice(1)];
    const naming = KINDS[kind].naming;
    let nameOrPool: string | undefined;
    let objectKind: string | undefined;
    let objectId: string | undefined;
    if (kind === "identity-pool") {
      check(tail.length > 0, "pool_required");
      if (tail.length === 2) throw new Refused(OBJECT_KINDS.includes(tail[1]) ? "object_id_required" : "object_kind");
      check(tail.length === 1 || tail.length === 3, "shape");
      nameOrPool = name(tail[0]);
      if (tail.length === 3) {
        check(OBJECT_KINDS.includes(tail[1]), "object_kind");
        objectKind = tail[1];
        objectId = name(tail[2]);
      }
    } else if (tail.length === 0) {
      check(naming === "never", "name_required");
    } else if (naming === "never") {
      throw new Refused("name_refused");
    } else if (tail.length === 1) {
      // A Host's name is its host_id: refused as that, whatever else is wrong with it.
      if (HOST_KINDS.includes(kind)) check(uuidShaped(tail[0]) && UUID_V7.test(tail[0]), "host_name");
      nameOrPool = name(tail[0]);
    } else {
      throw new Refused(OBJECT_KINDS.includes(tail[1]) ? "object_outside_pool" : "shape");
    }
    return new PermguardId(org, partition, region, tenant, kind, nameOrPool, objectKind, objectId);
  }
}

/**
 * Whole segments ending with `/`, covering every Permguard ID strictly below them, never part of a
 * name: `…/platform/data-plane/` covers every Data Plane of `platform`. A prefix reaches at least the
 * partition, and covers at least one identifier.
 */
export class PermguardIdPrefix {
  private constructor(
    readonly org: string,
    readonly partition: string,
    /** The segments after the partition: the region, the tenant, the kind, the pool, the object kind. */
    readonly segments: readonly string[],
  ) {}

  /** The prefix `text` spells, refused `invalid_argument` unless it is canonical. */
  static parse(text: string): PermguardIdPrefix {
    return reading("a prefix", text, () => {
      const { org, path } = split(text, SCHEME, "scheme");
      check(text.endsWith("/"), "missing_slash");
      const whole = path !== undefined && path.endsWith("/") ? path.slice(0, -1) : "";
      check(whole !== "", "shape");
      const [partition, ...below] = segments(whole);
      check(isPartition(partition), "partition");
      coversSome(below);
      return new PermguardIdPrefix(org, partition, below);
    });
  }

  get region(): string | undefined {
    return this.segments[0];
  }

  /** The tenant, when the prefix reaches it: none for a prefix above it, which covers every tenant. */
  get tenant(): string | undefined {
    return this.segments[1];
  }

  get kind(): string | undefined {
    return this.segments[2];
  }

  get pool(): string | undefined {
    return this.segments[3];
  }

  get objectKind(): string | undefined {
    return this.segments[4];
  }

  /** Whether `identifier` lies below this prefix, segment by segment, never part of a name. */
  covers(identifier: PermguardId): boolean {
    return identifier.toString().startsWith(this.toString());
  }

  toString(): string {
    return `${SCHEME}${[this.org, this.partition, ...this.segments].join("/")}/`;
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
    readonly identifier: PermguardId,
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
    return reading("a reference", text, () => {
      const { identifier, below } = leadingIdentifier(text);
      const at = below.indexOf("@");
      const path = at < 0 ? below : below.slice(0, at);
      const ref = at < 0 ? undefined : below.slice(at + 1);
      check(!path.endsWith("/"), "trailing_slash");
      const kind = identifier.kind;
      check(REFERENCED.includes(kind), "not_a_plane");
      check(path.startsWith("/"), "shape");
      const parts = segments(path.slice(1));
      check(parts.length >= 2 && parts[0] === TENANTS, "shape");
      check(isTenant(parts[1]), "tenant");
      const after = parts.slice(2);
      const holdsZones = kind === "control-plane" || kind === "data-plane";
      let zone: string | undefined;
      let ledger: string | undefined;
      if (after.length > 0) {
        // Only a Control or Data Plane holds zones, each under `profile/native`, and only a
        // Control Plane a zone's ledgers (Resource profile).
        check(holdsZones || after[0] !== "profile", "profile_not_here");
        check(!(holdsZones && after[0] === "zones"), "profile_required");
        check(!(after[0] === "profile" && after.length > 1 && after[1] !== "native"), "profile_other");
        check(holdsZones && after[0] === "profile" && after[1] === "native" && after[2] === "zones", "shape");
        if (after.length === 4) {
          zone = catalog(after[3]);
        } else {
          check(kind === "control-plane" && after.length === 6 && after[4] === "ledgers", "shape");
          zone = catalog(after[3]);
          ledger = catalog(after[5]);
        }
      }
      if (ref !== undefined) {
        check(ledger !== undefined, "shape");
        check(ref.length > 0 && ref.length <= 255 && ref.split("/").every((segment) => REF_SEGMENT.test(segment)), "ref_name");
      }
      return new Reference(identifier, parts[1], zone, ledger, ref);
    });
  }

  /** The reference written from its parts, refused as a parsed one is. */
  static of(parts: { identifier: PermguardId | string; tenant: string; zone?: string; ledger?: string; ref?: string }): Reference {
    return Reference.parse(write(String(parts.identifier), parts));
  }

  toString(): string {
    return write(this.identifier.toString(), this);
  }
}

/** A reference's text, from its parts. */
function write(identifier: string, parts: { tenant: string; zone?: string; ledger?: string; ref?: string }): string {
  let text = `${identifier}/${TENANTS}/${parts.tenant}`;
  if (parts.zone !== undefined) text += `/profile/native/zones/${parts.zone}`;
  if (parts.ledger !== undefined) text += `/ledgers/${parts.ledger}`;
  if (parts.ref !== undefined) text += `@${parts.ref}`;
  return text;
}

/** Why a text is not the form it was read as. */
class Refused extends Error {
  constructor(readonly reason: Reason) {
    super(reason);
  }
}

function check(condition: boolean, reason: Reason): void {
  if (!condition) throw new Refused(reason);
}

/** Runs `read`, a refusal turned into the `invalid_argument` of `what` with its reason. */
function reading<T>(what: string, text: string, read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    const message =
      error.reason === "too_long" && typeof text === "string"
        ? // Never quoted back whole: the bound is what keeps a log line short.
          `${what} of ${Buffer.byteLength(text)} bytes is refused: ${REASONS.too_long}`
        : `${JSON.stringify(text)} is not ${what}: ${REASONS[error.reason]}`;
    throw new Refusal("validation", "invalid_argument", message, { reason: error.reason });
  }
}

/** Runs `read`, which reads another form, its refusal the reason of the form being read. */
function within<T>(read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (error instanceof Refusal && error.reason !== undefined) throw new Refused(error.reason as Reason);
    throw error;
  }
}

function isOrg(text: string): boolean {
  const labels = text.split(".");
  return text.length <= 253 && labels.every((label) => CHOSEN_NAME.test(label)) && !/^[0-9]+$/.test(labels[labels.length - 1]);
}

function isPartition(text: string): boolean {
  return text === "global" || UUID.test(text);
}

/** @internal Whether `text` is a tenant: `platform` or an Account ID, 16 decimal digits, the first not `0`. */
export function isTenant(text: string): boolean {
  return text === PLATFORM || ACCOUNT_ID.test(text);
}

/** Whether `text` has a UUID's shape: 36 bytes with hyphens at 8, 13, 18 and 23. */
function uuidShaped(text: string): boolean {
  const bytes = Buffer.from(text);
  return bytes.length === 36 && [8, 13, 18, 23].every((at) => bytes[at] === 0x2d);
}

/** `text` if it is a name: a UUID v7 in its one spelling, or a chosen name. */
function name(text: string): string {
  check(Buffer.byteLength(text) <= MAX_BYTES, "too_long");
  check(text !== TENANTS, "tenants_name");
  if (uuidShaped(text)) {
    check(UUID_V7.test(text), "name_uuid");
    return text;
  }
  check(CHOSEN_NAME.test(text), "name");
  return text;
}

/** The fourth segment: a tenant. A kind there, or the kind `application` of before, is the form before Permguard IDs. */
function tenantOf(text: string): string {
  check(isTenant(text), text in KINDS || text === "application" ? "no_tenant" : "tenant");
  return text;
}

/** The fifth segment: a kind, of `tenant` when the kind is only ever `platform`'s. */
function kindOf(text: string, tenant: string): string {
  check(text in KINDS, "kind");
  check(!KINDS[text].platformOnly || tenant === PLATFORM, "platform_kind");
  return text;
}

/** The org and the path after it, once the checks every form shares have passed. */
function split(text: string, scheme: string, wrongScheme: Reason): { org: string; path: string | undefined } {
  check(typeof text === "string", "shape");
  check(Buffer.byteLength(text) <= MAX_BYTES, "too_long");
  check(text.startsWith(scheme), wrongScheme);
  const rest = text.slice(scheme.length);
  check(!rest.includes("%"), "encoded");
  check(!rest.includes("*"), "wildcard");
  check(!rest.includes("?") && !rest.includes("#"), "query_or_fragment");
  const slash = rest.indexOf("/");
  const org = slash < 0 ? rest : rest.slice(0, slash);
  check(isOrg(org), "org");
  return { org, path: slash < 0 ? undefined : rest.slice(slash + 1) };
}

function segments(path: string): string[] {
  const parts = path.split("/");
  check(!parts.includes(""), "empty_segment");
  return parts;
}

/** Whether the segments after a prefix's partition can be followed by more of some identifier. */
function coversSome(below: string[]): void {
  if (below.length === 0) return;
  check(SEGMENT.test(below[0]), "segment");
  if (below.length === 1) return;
  const tenant = tenantOf(below[1]);
  if (below.length === 2) return;
  const kind = kindOf(below[2], tenant);
  const tail = below.slice(3);
  if (tail.length === 0) {
    check(KINDS[kind].naming === "always", "covers_nothing");
    return;
  }
  check(kind === "identity-pool" && tail.length <= 2, "covers_nothing");
  name(tail[0]);
  if (tail.length === 2) check(OBJECT_KINDS.includes(tail[1]), "object_kind");
}

/**
 * The Permguard ID `text` starts with, and what follows it: it ends after the kind for a singleton,
 * after the name for an instance, after the pool under `identity-pool`.
 */
function leadingIdentifier(text: string): { identifier: PermguardId; below: string } {
  const { org, path } = split(text, SCHEME, "scheme");
  check(path !== undefined, "shape");
  const every = path!.split("/");
  check(every.length >= 4, "shape");
  // The tenant is read first, so that a text of the form before Permguard IDs is refused for it.
  tenantOf(every[2]);
  check(every[3] in KINDS, "kind");
  const own = every.slice(0, KINDS[every[3]].naming === "never" ? 4 : 5);
  check(!own.includes(""), "empty_segment");
  const identifier = within(() => PermguardId.parse(`${SCHEME}${org}/${own.join("/")}`));
  return { identifier, below: path!.slice(own.join("/").length) };
}

/** A zone's or a ledger's name or id: a UUID in lower case, or a name the catalog accepts. */
function catalog(text: string): string {
  check(UUID.test(text) || (CATALOG_NAME.test(text) && !GUID_SHAPE.test(text)), "catalog_name");
  return text;
}
