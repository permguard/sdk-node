// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The shared vectors of Permguard's contracts, read by this SDK as by the core and every other
// SDK (`req1-iam-community.md` Canonical form, Resource profile; CL SDKs; SEC-048): every accepted
// text writes back unchanged with its parts, every refused one is refused with its code, and a
// selector covers exactly the resources of `covers`. `tests/vectors/` holds the files of the
// release PERMGUARD_CONTRACT names, which `scripts/check-contract.sh` checks byte for byte.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Identifier, KINDS, Prefix, Reference, Refusal, Resource, Selector } from "../src";

interface Refused {
  text: string;
  code: string;
  why: string;
}

const identifiers = JSON.parse(readFileSync(join(__dirname, "vectors", "identifiers.json"), "utf8"));
const selectors = JSON.parse(readFileSync(join(__dirname, "vectors", "selectors.json"), "utf8"));

function refusedWith(parse: () => unknown, code: string, why: string): void {
  assert.throws(parse, (error: unknown) => {
    assert.ok(error instanceof Refusal, `${why}: a refusal`);
    assert.equal(error.errorClass, "validation", why);
    assert.equal(error.code, code, why);
    return true;
  });
}

const orNull = (value: string | undefined): string | null => value ?? null;

test("every identifier of the vectors reads with its parts and writes back unchanged", () => {
  for (const vector of identifiers.identifiers.accepted) {
    const identifier = Identifier.parse(vector.text);
    assert.equal(identifier.toString(), vector.text);
    assert.deepEqual(
      {
        org: identifier.org,
        partition: identifier.partition,
        region: identifier.region,
        kind: identifier.kind,
        tenant: orNull(identifier.tenant),
        principal: orNull(identifier.principal),
        name: orNull(identifier.name),
      },
      Object.fromEntries(Object.entries(vector).filter(([key]) => key !== "text")),
      vector.text,
    );
    // A text accepted as one form is refused as the other two.
    refusedWith(() => Prefix.parse(vector.text), "invalid_argument", vector.text);
    refusedWith(() => Reference.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.identifiers.refused as Refused[]) {
    refusedWith(() => Identifier.parse(vector.text), vector.code, vector.why);
  }
});

test("every prefix of the vectors reads, writes back and covers whole segments only", () => {
  for (const vector of identifiers.prefixes.accepted) {
    const prefix = Prefix.parse(vector.text);
    assert.equal(prefix.toString(), vector.text);
    assert.equal(prefix.org, vector.org);
    assert.equal(prefix.partition, vector.partition);
    assert.deepEqual([...prefix.segments], vector.segments);
    for (const covered of vector.covers) assert.ok(prefix.covers(Identifier.parse(covered)), `${vector.text} covers ${covered}`);
    for (const other of vector.covers_not) assert.ok(!prefix.covers(Identifier.parse(other)), `${vector.text} covers not ${other}`);
    refusedWith(() => Identifier.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.prefixes.refused as Refused[]) {
    refusedWith(() => Prefix.parse(vector.text), vector.code, vector.why);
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
    refusedWith(() => Identifier.parse(vector.text), "invalid_argument", vector.text);
  }
  for (const vector of identifiers.references.refused as Refused[]) {
    refusedWith(() => Reference.parse(vector.text), vector.code, vector.why);
  }
});

test("every kind names its naming and the port it owns", () => {
  assert.deepEqual(
    Object.entries(KINDS).map(([kind, { naming, port }]) => ({ kind, naming, port: port ?? null })),
    identifiers.kinds,
  );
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
    refusedWith(() => Resource.parse(`plane/data/tenant/application/profile/${profile}/zone/${zone}`), "invalid_argument", profile);
    refusedWith(() => Selector.parse(`plane/data/tenant/application/profile/${profile}/zone/${zone}/*`), "invalid_selector", profile);
    refusedWith(
      () => Reference.parse(`permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/tenants/application/profile/${profile}/zones/invoices`),
      "invalid_argument",
      profile,
    );
  }
  refusedWith(() => Selector.parse("plane/data/tenant/application/profile/*"), "invalid_selector", "profile/*");
  // No profile where a zone follows: refused, never read as covering the zone.
  refusedWith(() => Selector.parse(`plane/data/tenant/application/zone/${zone}/*`), "invalid_selector", "no profile");
  refusedWith(() => Resource.parse(`plane/data/tenant/application/zone/${zone}`), "invalid_argument", "no profile");
  // The native form writes the profile, which no part keeps.
  const resource = Resource.of({ plane: "data", tenant: "application", zone });
  assert.equal(resource.toString(), `plane/data/tenant/application/profile/native/zone/${zone}`);
  assert.ok(Selector.parse("plane/data/tenant/application/profile/native/*").covers(resource));
});
