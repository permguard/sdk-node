// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The shared vectors of Permguard's contracts, read by this SDK as by the crate `permguard-id` and
// every other SDK (D-025, `req1-iam-community.md` Canonical form, Resource profile; SEC-048): every
// accepted text writes back unchanged with its parts, every refused one is refused with its code
// and reason, a prefix or a selector covers exactly what `covers` says, a constructor of an
// identifier or a prefix makes what the parser reads, and a generated name reads as a name. `tests/vectors/` holds the files of the Permguard PERMGUARD_CONTRACT names,
// which `scripts/check-contract.sh` checks byte for byte.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Kind, Name, ObjectKind, PermguardId, PermguardIdPrefix, Reference, Refusal, Resource, Scope, Selector, Tenant } from "../src";

interface Refused {
  text: string;
  code: string;
  reason?: string;
  why: string;
}

const identifiers = JSON.parse(readFileSync(join(__dirname, "vectors", "identifiers.json"), "utf8"));
const selectors = JSON.parse(readFileSync(join(__dirname, "vectors", "selectors.json"), "utf8"));

function refusedWith(parse: () => unknown, code: string, why: string, reason?: string): void {
  assert.throws(parse, (error: unknown) => {
    assert.ok(error instanceof Refusal, `${why}: a refusal`);
    assert.equal(error.errorClass, "validation", why);
    assert.equal(error.code, code, why);
    if (reason !== undefined) assert.equal(error.reason, reason, why);
    return true;
  });
}

const orNull = (value: { toString(): string } | undefined): string | null => (value === undefined ? null : value.toString());

test("every kind names its naming, the port it owns and whether it is only platform's; every object kind", () => {
  assert.deepEqual(
    Kind.ALL.map((kind) => ({ kind: kind.toString(), naming: kind.naming, port: kind.port ?? null, platform_only: kind.platformOnly })),
    identifiers.kinds,
  );
  for (const kind of Kind.ALL) {
    assert.equal(Kind.parse(kind.toString()), kind, `${kind} is one value`);
    assert.equal(kind.namedByHostId, kind === Kind.HOST || kind === Kind.INFRASTRUCTURE_HOST);
  }
  assert.deepEqual(ObjectKind.ALL.map(String), identifiers.object_kinds);
  assert.deepEqual(ObjectKind.COMMUNITY.map(String), identifiers.community_object_kinds);
  for (const objectKind of ObjectKind.ALL) {
    assert.equal(ObjectKind.parse(objectKind.toString()), objectKind, `${objectKind} is one value`);
    assert.equal(objectKind.isServedByCommunity, identifiers.community_object_kinds.includes(objectKind.toString()));
  }
});

test("a generated name of the vectors reads as a UUID name and writes back unchanged (D-020)", () => {
  // A name is generated once, by the server that creates the resource, never by this SDK.
  for (const vector of identifiers.uuid_v7 as { text: string }[]) {
    const name = Name.parse(vector.text);
    assert.equal(name.toString(), vector.text);
    assert.equal(name.isUuid, true, vector.text);
  }
});

test("every name of the vectors reads in its form, or is refused for its reason", () => {
  for (const vector of identifiers.names.accepted) {
    const name = Name.parse(vector.text);
    assert.equal(name.toString(), vector.text);
    assert.equal(name.isUuid, vector.uuid, vector.text);
  }
  for (const vector of identifiers.names.refused as Refused[]) {
    refusedWith(() => Name.parse(vector.text), vector.code, vector.why, vector.reason);
  }
});

test("every identifier of the vectors reads with its parts, writes back unchanged and maps to its SPIFFE ID", () => {
  for (const vector of identifiers.identifiers.accepted) {
    const identifier = PermguardId.parse(vector.text);
    assert.equal(identifier.toString(), vector.text);
    assert.deepEqual(
      {
        text: vector.text,
        org: identifier.org,
        partition: identifier.partition,
        region: identifier.region,
        tenant: identifier.tenant.toString(),
        kind: identifier.kind.toString(),
        name: orNull(identifier.name),
        pool: orNull(identifier.pool),
        object_kind: orNull(identifier.objectKind),
        object_id: orNull(identifier.objectId),
        parent: orNull(identifier.parent?.toString()),
        spiffe: identifier.toSpiffe(),
      },
      vector,
    );
    assert.ok(PermguardId.fromSpiffe(vector.spiffe).equals(identifier), vector.spiffe);
    assert.ok(identifier.tenant instanceof Tenant && identifier.kind instanceof Kind, vector.text);
    assert.equal(identifier.kind, Kind.parse(vector.kind), vector.text);
    // A text accepted as one form is refused as the other two.
    refusedWith(() => PermguardIdPrefix.parse(vector.text), "invalid_argument", vector.text);
    refusedWith(() => Reference.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.identifiers.refused as Refused[]) {
    refusedWith(() => PermguardId.parse(vector.text), vector.code, vector.why, vector.reason);
  }
  for (const vector of identifiers.spiffe.refused as Refused[]) {
    refusedWith(() => PermguardId.fromSpiffe(vector.text), vector.code, vector.why, vector.reason);
  }
});

test("every prefix of the vectors reads, writes back and covers whole segments only", () => {
  for (const vector of identifiers.prefixes.accepted) {
    const prefix = PermguardIdPrefix.parse(vector.text);
    assert.equal(prefix.toString(), vector.text);
    assert.equal(prefix.org, vector.org);
    assert.equal(prefix.partition, vector.partition);
    assert.deepEqual([...prefix.segments], vector.segments);
    const parts = [prefix.region, prefix.tenant, prefix.kind, prefix.pool, prefix.objectKind];
    assert.deepEqual(
      parts.filter((part) => part !== undefined).map(String),
      vector.segments,
    );
    // Each accessor answers in its type, and nothing where the prefix stops before it.
    [String, Tenant, Kind, Name, ObjectKind].forEach((type, at) => {
      const part = parts[at];
      assert.ok(part === undefined || (at === 0 ? typeof part === "string" : part instanceof type), `${vector.text} part ${at}`);
    });
    for (const covered of vector.covers) assert.ok(prefix.covers(PermguardId.parse(covered)), `${vector.text} covers ${covered}`);
    for (const other of vector.covers_not) assert.ok(!prefix.covers(PermguardId.parse(other)), `${vector.text} covers not ${other}`);
    refusedWith(() => PermguardId.parse(vector.text), "invalid_argument", vector.text);
    refusedWith(() => Reference.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.prefixes.refused as Refused[]) {
    refusedWith(() => PermguardIdPrefix.parse(vector.text), vector.code, vector.why, vector.reason);
  }
});

test("every reference of the vectors reads in the native form and writes back unchanged (SEC-048)", () => {
  for (const vector of identifiers.references.accepted) {
    const reference = Reference.parse(vector.text);
    assert.equal(reference.toString(), vector.text);
    assert.equal(reference.identifier.toString(), vector.identifier);
    assert.ok(reference.tenant instanceof Tenant);
    assert.equal(reference.tenant.toString(), vector.tenant);
    assert.equal(orNull(reference.zone), vector.zone);
    assert.equal(orNull(reference.ledger), vector.ledger);
    assert.equal(orNull(reference.ref), vector.ref);
    // Written from its parts, the same text.
    assert.equal(Reference.of({ ...reference }).toString(), vector.text);
    assert.ok(Reference.of({ ...reference }).equals(reference));
    refusedWith(() => PermguardId.parse(vector.text), "invalid_argument", vector.text);
    refusedWith(() => PermguardIdPrefix.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.references.refused as Refused[]) {
    refusedWith(() => Reference.parse(vector.text), vector.code, vector.why, vector.reason);
  }
});

test("a part given to a reference is read back and never carries another", () => {
  const identifier = PermguardId.parse("permguard://acme.com/global/eu-west-1/platform/control-plane/billing");
  const tenant = Tenant.PLATFORM;
  // Each name is valid, so the text written from the parts is a valid reference: only reading each part back refuses it.
  refusedWith(() => Reference.of({ identifier, tenant, zone: "delivery/ledgers/release-pipeline" }), "invalid_argument", "a zone holding a ledger", "catalog_name");
  refusedWith(() => Reference.of({ identifier, tenant, zone: "delivery", ledger: "release-pipeline@main" }), "invalid_argument", "a ledger holding a ref", "catalog_name");
  refusedWith(() => Reference.of({ identifier, tenant, zone: "delivery", ledger: "release", ref: "main@other" }), "invalid_argument", "a ref holding @", "ref_name");
  refusedWith(() => Reference.of({ identifier, tenant, zone: "delivery", ref: "main" }), "invalid_argument", "a ref without a ledger", "shape");
});

interface Construction {
  constructor: string;
  tenant?: string;
  kind?: string;
  name?: string;
  pool?: string;
  object_kind?: string;
  id?: string;
}

function construct(scope: Scope, vector: Construction): PermguardId {
  const tenant = Tenant.parse(vector.tenant ?? "platform");
  switch (vector.constructor) {
    case "singleton":
      return PermguardId.singleton(scope, Kind.parse(vector.kind!));
    case "instance":
      return PermguardId.instance(scope, tenant, Kind.parse(vector.kind!), Name.parse(vector.name!));
    case "identity_pool":
      return PermguardId.identityPool(scope, tenant, Name.parse(vector.pool!));
    case "pool_object":
      return PermguardId.poolObject(scope, tenant, Name.parse(vector.pool!), ObjectKind.parse(vector.object_kind!), Name.parse(vector.id!));
    default:
      throw new Error(`${vector.constructor} is no constructor`);
  }
}

function constructPrefix(scope: Scope, vector: Construction): PermguardIdPrefix {
  if (vector.constructor === "for_scope") return PermguardIdPrefix.forScope(scope);
  const tenant = Tenant.parse(vector.tenant!);
  switch (vector.constructor) {
    case "for_tenant":
      return PermguardIdPrefix.forTenant(scope, tenant);
    case "for_instances":
      return PermguardIdPrefix.forInstances(scope, tenant, Kind.parse(vector.kind!));
    case "for_pool":
      return PermguardIdPrefix.forPool(scope, tenant, Name.parse(vector.pool!));
    case "for_pool_objects":
      return PermguardIdPrefix.forPoolObjects(scope, tenant, Name.parse(vector.pool!), ObjectKind.parse(vector.object_kind!));
    default:
      throw new Error(`${vector.constructor} is no prefix constructor`);
  }
}

test("a prefix constructor makes what the parser reads and refuses what the crate refuses", () => {
  const { org, partition, region } = identifiers.prefix_construction.scope;
  const scope = new Scope(org, partition, region);
  for (const vector of identifiers.prefix_construction.accepted) {
    const made = constructPrefix(scope, vector);
    assert.equal(made.toString(), vector.text);
    assert.ok(PermguardIdPrefix.parse(vector.text).equals(made), vector.text);
    // Its accessors answer the parts it was made of, and nothing below them.
    const kind = vector.kind ?? (vector.pool !== undefined ? "identity-pool" : undefined);
    assert.deepEqual(
      [made.region, orNull(made.tenant), orNull(made.kind), orNull(made.pool), orNull(made.objectKind)],
      [region, vector.tenant ?? null, kind ?? null, vector.pool ?? null, vector.object_kind ?? null],
      vector.text,
    );
  }
  for (const vector of identifiers.prefix_construction.refused) {
    refusedWith(() => constructPrefix(scope, vector), vector.code, vector.why, vector.reason);
  }
});

test("a constructor makes what the parser reads and refuses what it refuses", () => {
  const { org, partition, region } = identifiers.construction.scope;
  const scope = new Scope(org, partition, region);
  for (const vector of identifiers.construction.accepted) {
    const made = construct(scope, vector);
    assert.equal(made.toString(), vector.text);
    assert.ok(PermguardId.parse(vector.text).equals(made));
  }
  for (const vector of identifiers.construction.refused) {
    refusedWith(() => construct(scope, vector), vector.code, vector.why, vector.reason);
  }
  // Every part is read in its one spelling before a constructor takes it: a name that holds `/`
  // never makes another identifier.
  refusedWith(() => Name.parse("default/identity/mario"), "invalid_argument", "a pool with /", "name");
  refusedWith(() => Tenant.parse("application"), "invalid_argument", "a tenant of before", "tenant");
  refusedWith(() => Tenant.parse("0048293746102938"), "invalid_argument", "an Account ID starting with 0", "tenant");
  refusedWith(() => Kind.parse("database"), "invalid_argument", "no kind", "kind");
  refusedWith(() => Kind.parse("constructor"), "invalid_argument", "a name every object has", "kind");
  refusedWith(() => ObjectKind.parse("client"), "invalid_argument", "no object kind", "object_kind");
  refusedWith(() => new Scope("acme.com", "Global", "eu-west-1"), "invalid_argument", "a partition in upper case", "partition");
  refusedWith(() => PermguardId.parse("permguard://acme.com/global/eu-west-1/platform/constructor/x"), "invalid_argument", "a name every object has", "kind");
  // A text never read is refused by type, never written: what TypeScript refuses, JavaScript is refused at run time.
  const loose = PermguardId as unknown as Record<string, (...args: unknown[]) => unknown>;
  const loosePrefix = PermguardIdPrefix as unknown as Record<string, (...args: unknown[]) => unknown>;
  const pool = Name.parse("default");
  const authority = PermguardId.parse("permguard://acme.com/global/eu-west-1/platform/authority-plane");
  for (const build of [
    () => loose.singleton(scope, "authority-plane"),
    () => loose.instance(scope, "platform", Kind.DATA_PLANE, Name.parse("billing")),
    () => loose.instance(scope, Tenant.PLATFORM, Kind.DATA_PLANE, "billing"),
    () => loose.identityPool(scope, Tenant.PLATFORM, "default"),
    () => loose.poolObject(scope, Tenant.PLATFORM, pool, "workload", Name.parse("ci")),
    () => loosePrefix.forTenant(scope, "platform"),
    () => loosePrefix.forInstances(scope, Tenant.PLATFORM, "control-plane"),
    () => loosePrefix.forPool(scope, Tenant.PLATFORM, "default"),
    () => loosePrefix.forPoolObjects(scope, Tenant.PLATFORM, pool, "workload"),
    () => Reference.of({ identifier: authority, tenant: "platform" as unknown as Tenant }),
  ]) {
    assert.throws(build, TypeError);
  }
});

test("every resource of the vectors reads with its parts and writes back unchanged (SEC-048)", () => {
  for (const vector of selectors.resources.accepted) {
    const resource = Resource.parse(vector.text);
    assert.equal(resource.toString(), vector.text);
    assert.deepEqual(
      {
        text: vector.text,
        type: resource.type,
        plane: orNull(resource.plane),
        tenant: orNull(resource.tenant),
        zone: orNull(resource.zone),
        ledger: orNull(resource.ledger),
      },
      vector,
    );
    if (resource.type !== "host") {
      const parts = { plane: resource.plane!, tenant: resource.tenant, zone: resource.zone, ledger: resource.ledger };
      assert.equal(Resource.of(parts).toString(), vector.text);
    }
  }
  for (const vector of selectors.resources.refused as Refused[]) {
    refusedWith(() => Resource.parse(vector.text), vector.code, vector.why);
  }
});

test("every selector of the vectors covers exactly its resources, segment by segment (SEC-048)", () => {
  for (const vector of selectors.selectors.accepted) {
    const selector = Selector.parse(vector.text);
    assert.equal(selector.toString(), vector.text);
    assert.deepEqual(
      {
        form: selector.form,
        plane: orNull(selector.plane),
        tenant: orNull(selector.tenant),
        zone: orNull(selector.zone),
        ledger: orNull(selector.ledger),
      },
      { form: vector.form, plane: vector.plane, tenant: vector.tenant, zone: vector.zone, ledger: vector.ledger },
      vector.text,
    );
    for (const covered of vector.covers) assert.ok(selector.covers(Resource.parse(covered)), `${vector.text} covers ${covered}`);
    for (const other of vector.covers_not) assert.ok(!selector.covers(Resource.parse(other)), `${vector.text} covers not ${other}`);
  }
  for (const vector of selectors.selectors.refused as Refused[]) {
    refusedWith(() => Selector.parse(vector.text), vector.code, vector.why);
  }
});

test("sec_048_profile_other_than_native_is_refused", () => {
  const zone = "0198f2aa-0000-7000-8000-000000000010";
  for (const profile of ["iam", "Native", "*"]) {
    refusedWith(() => Resource.parse(`plane/data/tenant/platform/profile/${profile}/zone/${zone}`), "invalid_argument", profile);
    refusedWith(() => Selector.parse(`plane/data/tenant/platform/profile/${profile}/zone/${zone}/*`), "invalid_selector", profile);
    refusedWith(
      () => Reference.parse(`permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01/tenants/platform/profile/${profile}/zones/invoices`),
      "invalid_argument",
      profile,
    );
  }
  refusedWith(() => Selector.parse("plane/data/tenant/platform/profile/*"), "invalid_selector", "profile/*");
  // No profile where a zone follows: refused, never read as covering the zone.
  refusedWith(() => Selector.parse(`plane/data/tenant/platform/zone/${zone}/*`), "invalid_selector", "no profile");
  refusedWith(() => Resource.parse(`plane/data/tenant/platform/zone/${zone}`), "invalid_argument", "no profile");
  // The native form writes the profile, which no part keeps.
  const resource = Resource.of({ plane: "data", tenant: "platform", zone });
  assert.equal(resource.toString(), `plane/data/tenant/platform/profile/native/zone/${zone}`);
  assert.ok(Selector.parse("plane/data/tenant/platform/profile/native/*").covers(resource));
});
