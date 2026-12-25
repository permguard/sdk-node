// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The shared vectors of Permguard's contracts, read by this SDK as by the crate `permguard-id` and
// every other SDK (D-025, `req1-iam-community.md` Canonical form, Resource profile; SEC-048): every
// accepted text writes back unchanged with its parts, every refused one is refused with its code
// and reason, a prefix or a selector covers exactly what `covers` says, and a constructor makes
// what the parser reads. `tests/vectors/` holds the files of the Permguard PERMGUARD_CONTRACT names,
// which `scripts/check-contract.sh` checks byte for byte.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import {
  COMMUNITY_OBJECT_KINDS,
  KINDS,
  Name,
  OBJECT_KINDS,
  PermguardId,
  PermguardIdPrefix,
  Reference,
  Refusal,
  Resource,
  Scope,
  Selector,
} from "../src";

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

const orNull = (value: string | undefined): string | null => value ?? null;

test("every kind names its naming, the port it owns and whether it is only platform's; every object kind", () => {
  assert.deepEqual(
    Object.entries(KINDS).map(([kind, { naming, port, platformOnly }]) => ({ kind, naming, port: port ?? null, platform_only: platformOnly })),
    identifiers.kinds,
  );
  assert.deepEqual(OBJECT_KINDS, identifiers.object_kinds);
  assert.deepEqual(COMMUNITY_OBJECT_KINDS, identifiers.community_object_kinds);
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
        tenant: identifier.tenant,
        kind: identifier.kind,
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
      parts.filter((part) => part !== undefined),
      vector.segments,
    );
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
    assert.equal(reference.tenant, vector.tenant);
    assert.equal(orNull(reference.zone), vector.zone);
    assert.equal(orNull(reference.ledger), vector.ledger);
    assert.equal(orNull(reference.ref), vector.ref);
    // Written from its parts, the same text.
    assert.equal(Reference.of({ ...reference }).toString(), vector.text);
    refusedWith(() => PermguardId.parse(vector.text), "invalid_argument", vector.text);
    refusedWith(() => PermguardIdPrefix.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.references.refused as Refused[]) {
    refusedWith(() => Reference.parse(vector.text), vector.code, vector.why, vector.reason);
  }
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
  const tenant = vector.tenant ?? "platform";
  switch (vector.constructor) {
    case "singleton":
      return PermguardId.singleton(scope, vector.kind!);
    case "instance":
      return PermguardId.instance(scope, tenant, vector.kind!, vector.name!);
    case "identity_pool":
      return PermguardId.identityPool(scope, tenant, Name.parse(vector.pool!));
    case "pool_object":
      return PermguardId.poolObject(scope, tenant, vector.pool!, vector.object_kind!, Name.parse(vector.id!));
    default:
      throw new Error(`${vector.constructor} is no constructor`);
  }
}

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
  // A part given as text is read in its one spelling first: a name that holds `/` never makes
  // another identifier.
  refusedWith(() => PermguardId.identityPool(scope, "platform", "default/identity/mario"), "invalid_argument", "a pool with /", "name");
  refusedWith(() => PermguardId.instance(scope, "application", "data-plane", "default"), "invalid_argument", "a tenant of before", "tenant");
  refusedWith(() => PermguardId.poolObject(scope, "platform", "default", "client", "ci"), "invalid_argument", "no object kind", "object_kind");
  refusedWith(() => new Scope("acme.com", "Global", "eu-west-1"), "invalid_argument", "a partition in upper case", "partition");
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
