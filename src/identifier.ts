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
// vectors, `contracts/vectors/identifiers.json`, write beside each refusal. Every constructor, of an
// identifier, a prefix or a reference, takes this SDK's own types, `Tenant`, `Kind`, `ObjectKind`
// and `Name`, each read in its one spelling when it is made: a part that was never read is refused
// with a `TypeError`, never written.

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

/** Every kind, always the fifth segment: its naming, the port it owns for resolution, and whether it is only ever `platform`'s. */
const KIND_TABLE: Readonly<Record<string, { naming: Naming; port?: number; platformOnly: boolean }>> = {
  "platform-plane": { naming: "never", port: 11443, platformOnly: true },
  "authority-plane": { naming: "never", port: 8443, platformOnly: true },
  "audit-plane": { naming: "always", port: 9443, platformOnly: true },
  "inventory-plane": { naming: "always", port: 10443, platformOnly: true },
  "control-plane": { naming: "always", port: 6443, platformOnly: false },
  "data-plane": { naming: "always", port: 7443, platformOnly: false },
  host: { naming: "always", platformOnly: true },
  "identity-pool": { naming: "always", platformOnly: false },
  "tenant-plane": { naming: "never", platformOnly: true },
  "infrastructure-host": { naming: "always", platformOnly: true },
};

/** Every object kind of the grammar, Community's four first, then Enterprise's. */
const OBJECT_KIND_TEXTS: readonly string[] = [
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
  kind: `the fifth segment is a kind: ${Object.keys(KIND_TABLE).join(", ")}`,
  platform_kind: "only a Control Plane, a Data Plane and an identity pool are of an Account ID",
  pool_required: "an identity pool always has its pool, `default` in Community",
  object_kind: `an object kind is ${OBJECT_KIND_TEXTS.join(", ")}`,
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

/**
 * A name, a pool or an id: a UUID v7 in its one spelling, or a chosen name, never shaped as a UUID.
 * The SDK never generates one: a name is generated once, by the server that creates the resource.
 */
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

  equals(other: Name): boolean {
    return other instanceof Name && other.text === this.text;
  }

  toString(): string {
    return this.text;
  }
}

/**
 * Who a resource is of, always the fourth segment: `Tenant.PLATFORM`, the installation's own tenant,
 * or an Account ID, exactly 16 decimal digits, the first not `0`. Which tenants exist is the
 * Authority Plane's tenant directory, never the parser's.
 */
export class Tenant {
  /** `platform`, the installation's own tenant. */
  static readonly PLATFORM = new Tenant(PLATFORM);

  private constructor(readonly text: string) {}

  /** The tenant `text` spells, refused `invalid_argument` with the reason `tenant` unless it is one. */
  static parse(text: string): Tenant {
    return reading("a tenant", text, () => {
      check(typeof text === "string" && isTenant(text), "tenant");
      return text === PLATFORM ? Tenant.PLATFORM : new Tenant(text);
    });
  }

  /** Whether this is `platform` rather than an Account ID. */
  get isPlatform(): boolean {
    return this.text === PLATFORM;
  }

  equals(other: Tenant): boolean {
    return other instanceof Tenant && other.text === this.text;
  }

  toString(): string {
    return this.text;
  }
}

/**
 * What a resource is, always the fifth segment: a singleton, one per partition and never named, or
 * an instance, always named. One instance per kind, so two kinds are equal when they are the same
 * object: `identifier.kind === Kind.DATA_PLANE`.
 */
export class Kind {
  static readonly PLATFORM_PLANE = new Kind("platform-plane");
  static readonly AUTHORITY_PLANE = new Kind("authority-plane");
  static readonly AUDIT_PLANE = new Kind("audit-plane");
  static readonly INVENTORY_PLANE = new Kind("inventory-plane");
  static readonly CONTROL_PLANE = new Kind("control-plane");
  static readonly DATA_PLANE = new Kind("data-plane");
  static readonly HOST = new Kind("host");
  /** A tenant's identity pool: its name is the pool, and below it its objects. */
  static readonly IDENTITY_POOL = new Kind("identity-pool");
  /** Enterprise's Tenant Plane: parsed, run by no Community product. */
  static readonly TENANT_PLANE = new Kind("tenant-plane");
  /** An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is. */
  static readonly INFRASTRUCTURE_HOST = new Kind("infrastructure-host");
  /** Every kind the parser knows, in the vectors' order. */
  static readonly ALL: readonly Kind[] = [
    Kind.PLATFORM_PLANE,
    Kind.AUTHORITY_PLANE,
    Kind.AUDIT_PLANE,
    Kind.INVENTORY_PLANE,
    Kind.CONTROL_PLANE,
    Kind.DATA_PLANE,
    Kind.HOST,
    Kind.IDENTITY_POOL,
    Kind.TENANT_PLANE,
    Kind.INFRASTRUCTURE_HOST,
  ];

  /** Whether its identifier takes a name: a singleton `never`, an instance `always`. */
  readonly naming: Naming;
  /** The port it owns for resolution; none for a kind a client never reaches by resolution. */
  readonly port: number | undefined;
  /** Whether it is only ever `platform`'s: every kind but a Control Plane, a Data Plane and an identity pool. */
  readonly platformOnly: boolean;

  private constructor(readonly text: string) {
    const { naming, port, platformOnly } = KIND_TABLE[text];
    this.naming = naming;
    this.port = port;
    this.platformOnly = platformOnly;
  }

  /** The kind `text` spells, refused `invalid_argument` with the reason `kind` unless it is one. */
  static parse(text: string): Kind {
    return reading("a kind", text, () => kindNamed(text));
  }

  /** Whether its name is its host_id, a UUID v7: a Host's, federated or not. */
  get namedByHostId(): boolean {
    return this === Kind.HOST || this === Kind.INFRASTRUCTURE_HOST;
  }

  toString(): string {
    return this.text;
  }
}

/**
 * What an identity pool holds, the seventh segment, only after `identity-pool/{pool}/`. Every object
 * kind of the grammar is read, Enterprise's included; Community serves `ObjectKind.COMMUNITY`. One
 * instance per object kind, so two are equal when they are the same object.
 */
export class ObjectKind {
  static readonly IDENTITY = new ObjectKind("identity");
  static readonly WORKLOAD = new ObjectKind("workload");
  static readonly APPLICATION = new ObjectKind("application");
  static readonly IDENTITY_SOURCE = new ObjectKind("identity-source");
  static readonly GROUP = new ObjectKind("group");
  static readonly ROLE = new ObjectKind("role");
  static readonly PERMISSION = new ObjectKind("permission");
  static readonly SERVICE_CATALOG = new ObjectKind("service-catalog");
  static readonly AI_GATEWAY = new ObjectKind("ai-gateway");
  static readonly MODEL = new ObjectKind("model");
  static readonly MCP_GATEWAY = new ObjectKind("mcp-gateway");
  static readonly MCP_SERVER = new ObjectKind("mcp-server");
  static readonly TOOL = new ObjectKind("tool");
  /** Every object kind of the grammar, Community's four first, then Enterprise's. */
  static readonly ALL: readonly ObjectKind[] = [
    ObjectKind.IDENTITY,
    ObjectKind.WORKLOAD,
    ObjectKind.APPLICATION,
    ObjectKind.IDENTITY_SOURCE,
    ObjectKind.GROUP,
    ObjectKind.ROLE,
    ObjectKind.PERMISSION,
    ObjectKind.SERVICE_CATALOG,
    ObjectKind.AI_GATEWAY,
    ObjectKind.MODEL,
    ObjectKind.MCP_GATEWAY,
    ObjectKind.MCP_SERVER,
    ObjectKind.TOOL,
  ];
  /** The object kinds Community serves. */
  static readonly COMMUNITY: readonly ObjectKind[] = ObjectKind.ALL.slice(0, 4);

  private constructor(readonly text: string) {}

  /** The object kind `text` spells, refused `invalid_argument` with the reason `object_kind` unless it is one. */
  static parse(text: string): ObjectKind {
    return reading("an object kind", text, () => objectKindNamed(text));
  }

  /** Whether Community serves this object kind. */
  get isServedByCommunity(): boolean {
    return ObjectKind.COMMUNITY.includes(this);
  }

  toString(): string {
    return this.text;
  }
}

/** Refuses a part that is not of its type: a text is read with that type's `parse` first. */
// A class whose constructor is private is no constructor type: `Function` is what `instanceof` takes.
// eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
function typed(value: unknown, expected: Function, what: string): void {
  if (!(value instanceof expected)) {
    throw new TypeError(`${what} is a ${expected.name}, not ${describe(value)}: a text is read with ${expected.name}.parse first`);
  }
}

function describe(value: unknown): string {
  if (value === null || value === undefined) return String(value);
  return typeof value === "object" ? `a ${value.constructor?.name ?? "object"}` : `a ${typeof value}`;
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
 * `parse` or made with `singleton`, `instance`, `identityPool` or `poolObject`, which take a `Tenant`,
 * a `Kind`, an `ObjectKind` and a `Name`, each already read, and refuse what the parser refuses.
 */
export class PermguardId {
  private constructor(
    readonly org: string,
    readonly partition: string,
    readonly region: string,
    /** Always present: `platform` or an Account ID. */
    readonly tenant: Tenant,
    readonly kind: Kind,
    /** The sixth segment: an instance's name, or the pool of an `identity-pool`; a singleton has none. */
    readonly name: Name | undefined,
    /** Only below `identity-pool/{pool}`. */
    readonly objectKind: ObjectKind | undefined,
    /** Only below `identity-pool/{pool}`: a chosen name or a UUID v7. */
    readonly objectId: Name | undefined,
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
  static singleton(scope: Scope, kind: Kind): PermguardId {
    return PermguardId.ofParts(scope, Tenant.PLATFORM, kind, []);
  }

  /**
   * A Control, Data, Audit or Inventory Plane, a Host or an identity pool of `tenant`, named `name`;
   * refused for a singleton, for a kind only `platform` has under an Account ID, and for a Host's
   * name that is not a UUID v7.
   */
  static instance(scope: Scope, tenant: Tenant, kind: Kind, name: Name): PermguardId {
    typed(name, Name, "the name");
    return PermguardId.ofParts(scope, tenant, kind, [name]);
  }

  /** The identity pool `pool` of `tenant`: every tenant has pools, so it is never refused. */
  static identityPool(scope: Scope, tenant: Tenant, pool: Name): PermguardId {
    typed(pool, Name, "the pool");
    return PermguardId.ofParts(scope, tenant, Kind.IDENTITY_POOL, [pool]);
  }

  /**
   * The object `id` of kind `objectKind` in the pool `pool` of `tenant`: every pool holds every
   * object kind of the grammar, so it is never refused.
   */
  static poolObject(scope: Scope, tenant: Tenant, pool: Name, objectKind: ObjectKind, id: Name): PermguardId {
    typed(pool, Name, "the pool");
    typed(objectKind, ObjectKind, "the object kind");
    typed(id, Name, "the object id");
    return PermguardId.ofParts(scope, tenant, Kind.IDENTITY_POOL, [pool, objectKind, id]);
  }

  /**
   * The identifier these parts write, refused as the parser refuses its text: every part is read
   * already, so only the rules between them can refuse it.
   */
  private static ofParts(scope: Scope, tenant: Tenant, kind: Kind, after: (Name | ObjectKind)[]): PermguardId {
    typed(scope, Scope, "the scope");
    typed(tenant, Tenant, "the tenant");
    typed(kind, Kind, "the kind");
    return PermguardId.parse(`${SCHEME}${[scope.org, scope.partition, scope.region, tenant, kind, ...after].join("/")}`);
  }

  /** `{org}/{partition}/{region}`: where the resource was created. */
  get scope(): Scope {
    return new Scope(this.org, this.partition, this.region);
  }

  /** The pool, only under `identity-pool`. */
  get pool(): Name | undefined {
    return this.kind === Kind.IDENTITY_POOL ? this.name : undefined;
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
    const kind = kindOf(rest[0], tenant);
    const tail = rest.slice(1);
    let nameOrPool: string | undefined;
    let objectKind: ObjectKind | undefined;
    let objectId: string | undefined;
    if (kind === Kind.IDENTITY_POOL) {
      check(tail.length > 0, "pool_required");
      if (tail.length === 2) throw new Refused(isObjectKind(tail[1]) ? "object_id_required" : "object_kind");
      check(tail.length === 1 || tail.length === 3, "shape");
      nameOrPool = name(tail[0]);
      if (tail.length === 3) {
        objectKind = objectKindNamed(tail[1]);
        objectId = name(tail[2]);
      }
    } else if (tail.length === 0) {
      check(kind.naming === "never", "name_required");
    } else if (kind.naming === "never") {
      throw new Refused("name_refused");
    } else if (tail.length === 1) {
      // A Host's name is its host_id: refused as that, whatever else is wrong with it.
      if (kind.namedByHostId) check(uuidShaped(tail[0]) && UUID_V7.test(tail[0]), "host_name");
      nameOrPool = name(tail[0]);
    } else {
      throw new Refused(isObjectKind(tail[1]) ? "object_outside_pool" : "shape");
    }
    const named = (text: string | undefined) => (text === undefined ? undefined : Name.parse(text));
    return new PermguardId(org, partition, region, Tenant.parse(tenant), kind, named(nameOrPool), objectKind, named(objectId));
  }
}

/**
 * Whole segments ending with `/`, covering every Permguard ID strictly below them, never part of a
 * name: `…/platform/data-plane/` covers every Data Plane of `platform`. A prefix reaches at least the
 * partition, and covers at least one identifier. Read with `parse` or made with `forScope`,
 * `forTenant`, `forInstances`, `forPool` or `forPoolObjects`, so that its text is never written by hand.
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

  /** Every identifier created in `scope`: `…/{region}/`. */
  static forScope(scope: Scope): PermguardIdPrefix {
    return PermguardIdPrefix.below(scope, []);
  }

  /** Every identifier of `tenant` in `scope`: `…/{region}/{tenant}/`. */
  static forTenant(scope: Scope, tenant: Tenant): PermguardIdPrefix {
    typed(tenant, Tenant, "the tenant");
    return PermguardIdPrefix.below(scope, [tenant]);
  }

  /**
   * Every instance of `kind` of `tenant`: `…/{tenant}/{kind}/`, such as every Control Plane. Refused
   * `platform_kind` for a kind only `platform` has under an Account ID, and `covers_nothing` for a
   * singleton, below which nothing lies.
   */
  static forInstances(scope: Scope, tenant: Tenant, kind: Kind): PermguardIdPrefix {
    typed(tenant, Tenant, "the tenant");
    typed(kind, Kind, "the kind");
    const prefix = PermguardIdPrefix.below(scope, [tenant, kind]);
    return reading("a prefix", prefix.toString(), () => {
      check(!kind.platformOnly || tenant.isPlatform, "platform_kind");
      check(kind.naming === "always", "covers_nothing");
      return prefix;
    });
  }

  /** Every object of the pool `pool` of `tenant`: `…/identity-pool/{pool}/`. */
  static forPool(scope: Scope, tenant: Tenant, pool: Name): PermguardIdPrefix {
    typed(tenant, Tenant, "the tenant");
    typed(pool, Name, "the pool");
    return PermguardIdPrefix.below(scope, [tenant, Kind.IDENTITY_POOL, pool]);
  }

  /** Every object of kind `objectKind` of the pool `pool`: `…/identity-pool/{pool}/{object-kind}/`. */
  static forPoolObjects(scope: Scope, tenant: Tenant, pool: Name, objectKind: ObjectKind): PermguardIdPrefix {
    typed(tenant, Tenant, "the tenant");
    typed(pool, Name, "the pool");
    typed(objectKind, ObjectKind, "the object kind");
    return PermguardIdPrefix.below(scope, [tenant, Kind.IDENTITY_POOL, pool, objectKind]);
  }

  /** The prefix of `scope`'s region, then `parts`, which hold the rules of the grammar. */
  private static below(scope: Scope, parts: (Tenant | Kind | Name | ObjectKind)[]): PermguardIdPrefix {
    typed(scope, Scope, "the scope");
    return new PermguardIdPrefix(scope.org, scope.partition, [scope.region, ...parts.map(String)]);
  }

  /** The region, the first segment after the partition, when the prefix reaches it. */
  get region(): string | undefined {
    return this.segments[0];
  }

  /** The tenant, when the prefix reaches it: none for a prefix above it, which covers every tenant. */
  get tenant(): Tenant | undefined {
    return this.segments[1] === undefined ? undefined : Tenant.parse(this.segments[1]);
  }

  /** The kind every identifier it covers is of, when the prefix reaches it. */
  get kind(): Kind | undefined {
    return this.segments[2] === undefined ? undefined : Kind.parse(this.segments[2]);
  }

  /** The pool every identifier it covers lies in, when the prefix reaches it below `identity-pool/`. */
  get pool(): Name | undefined {
    return this.segments[3] === undefined || this.kind !== Kind.IDENTITY_POOL ? undefined : Name.parse(this.segments[3]);
  }

  /** The object kind every identifier it covers is of, when the prefix reaches it below `identity-pool/{pool}/`. */
  get objectKind(): ObjectKind | undefined {
    return this.segments[4] === undefined || this.kind !== Kind.IDENTITY_POOL ? undefined : ObjectKind.parse(this.segments[4]);
  }

  /** Whether `identifier` lies below this prefix, segment by segment, never part of a name. */
  covers(identifier: PermguardId): boolean {
    return identifier.toString().startsWith(this.toString());
  }

  equals(other: PermguardIdPrefix): boolean {
    return other instanceof PermguardIdPrefix && other.toString() === this.toString();
  }

  toString(): string {
    return `${SCHEME}${[this.org, this.partition, ...this.segments].join("/")}/`;
  }
}

/**
 * A reference to what a Plane holds: the Plane's identifier, then `tenants/{tenant}`, then under a
 * Control or Data Plane `profile/native/zones/{zone}`, then under a Control Plane `ledgers/{ledger}`
 * and an optional `@{ref}`. A reference is never an identifier: a token's `resource` is the
 * reference's identifier alone. Read with `parse`, or made with `of` from the Plane's `PermguardId`
 * and a `Tenant`, then the zone, the ledger and the ref as text.
 */
export class Reference {
  private constructor(
    readonly identifier: PermguardId,
    readonly tenant: Tenant,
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
      check(REFERENCED.includes(kind.text), "not_a_plane");
      check(path.startsWith("/"), "shape");
      const parts = segments(path.slice(1));
      check(parts.length >= 2 && parts[0] === TENANTS, "shape");
      check(isTenant(parts[1]), "tenant");
      const after = parts.slice(2);
      const holdsZones = kind === Kind.CONTROL_PLANE || kind === Kind.DATA_PLANE;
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
          check(kind === Kind.CONTROL_PLANE && after.length === 6 && after[4] === "ledgers", "shape");
          zone = catalog(after[3]);
          ledger = catalog(after[5]);
        }
      }
      if (ref !== undefined) {
        check(ledger !== undefined, "shape");
        check(isRef(ref), "ref_name");
      }
      return new Reference(identifier, Tenant.parse(parts[1]), zone, ledger, ref);
    });
  }

  /**
   * The reference written from its parts, the Plane's identifier and a tenant, each already read,
   * refused as a parsed one is. A part that would carry another, a zone holding `/ledgers/…` or a
   * ledger holding `@…`, is refused `catalog_name`, a ref `ref_name`: each part is read back from the
   * text and must be the one given.
   */
  static of(parts: { identifier: PermguardId; tenant: Tenant; zone?: string; ledger?: string; ref?: string }): Reference {
    typed(parts.identifier, PermguardId, "the identifier");
    typed(parts.tenant, Tenant, "the tenant");
    const text = write(parts.identifier.toString(), parts);
    return reading("a reference", text, () => {
      // Each part in its own spelling first, so that no part writes another into the text.
      for (const part of [parts.zone, parts.ledger]) {
        if (part !== undefined) {
          check(typeof part === "string", "catalog_name");
          catalog(part);
        }
      }
      if (parts.ref !== undefined) check(typeof parts.ref === "string" && isRef(parts.ref), "ref_name");
      // Then the text read back: every part is the one given, never split into two.
      const held = within(() => Reference.parse(text));
      check(held.zone === parts.zone && held.ledger === parts.ledger, "catalog_name");
      check(held.ref === parts.ref, "ref_name");
      return held;
    });
  }

  equals(other: Reference): boolean {
    return other instanceof Reference && other.toString() === this.toString();
  }

  toString(): string {
    return write(this.identifier.toString(), this);
  }
}

/** A reference's text, from its parts. */
function write(identifier: string, parts: { tenant: Tenant; zone?: string; ledger?: string; ref?: string }): string {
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

/** Whether `text` is a kind's one spelling: an own key of the table, never a name every object has. */
function isKind(text: string): boolean {
  return typeof text === "string" && Object.hasOwn(KIND_TABLE, text);
}

/** The kind `text` spells, refused `kind` unless it is one. */
function kindNamed(text: string): Kind {
  const kind = isKind(text) ? Kind.ALL.find((each) => each.text === text) : undefined;
  check(kind !== undefined, "kind");
  return kind!;
}

function isObjectKind(text: string): boolean {
  return ObjectKind.ALL.some((each) => each.text === text);
}

/** The object kind `text` spells, refused `object_kind` unless it is one. */
function objectKindNamed(text: string): ObjectKind {
  const objectKind = ObjectKind.ALL.find((each) => each.text === text);
  check(objectKind !== undefined, "object_kind");
  return objectKind!;
}

/** The fourth segment: a tenant. A kind there, or the kind `application` of before, is the form before Permguard IDs. */
function tenantOf(text: string): string {
  check(isTenant(text), isKind(text) || text === "application" ? "no_tenant" : "tenant");
  return text;
}

/** The fifth segment: a kind, of `tenant` when the kind is only ever `platform`'s. */
function kindOf(text: string, tenant: string): Kind {
  const kind = kindNamed(text);
  check(!kind.platformOnly || tenant === PLATFORM, "platform_kind");
  return kind;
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
    check(kind.naming === "always", "covers_nothing");
    return;
  }
  check(kind === Kind.IDENTITY_POOL && tail.length <= 2, "covers_nothing");
  name(tail[0]);
  if (tail.length === 2) check(isObjectKind(tail[1]), "object_kind");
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
  const own = every.slice(0, kindNamed(every[3]).naming === "never" ? 4 : 5);
  check(!own.includes(""), "empty_segment");
  const identifier = within(() => PermguardId.parse(`${SCHEME}${org}/${own.join("/")}`));
  return { identifier, below: path!.slice(own.join("/").length) };
}

/** Whether `text` is a ref: `/`-separated segments of `a-z 0-9 - _`, at most 255 characters. */
function isRef(text: string): boolean {
  return text.length > 0 && text.length <= 255 && text.split("/").every((segment) => REF_SEGMENT.test(segment));
}

/** A zone's or a ledger's name or id: a UUID in lower case, or a name the catalog accepts. */
function catalog(text: string): string {
  check(UUID.test(text) || (CATALOG_NAME.test(text) && !GUID_SHAPE.test(text)), "catalog_name");
  return text;
}
