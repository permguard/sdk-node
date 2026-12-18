// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The resources a Plane authorizes and the selectors that cover them, in the native form
// (`req1-iam-community.md` Partitions and tenants, Resource profile). Below the tenant, a Control
// or Data Plane resource sits in the resource profile `profile/native`, the only one: another
// profile, none where a zone follows, and `profile/*` are refused, `invalid_argument` for a resource
// and `invalid_selector` for a selector, and never read as native (SEC-048). The profile is checked
// and kept in no part: a resource has one canonical form, which `toString` writes. The SDKs share
// the vectors, `contracts/vectors/selectors.json`.

import { Refusal } from "./errors";

const COMPONENT = /^[A-Za-z0-9._:-]{1,128}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** The Planes that hold zones, the only ones a profile is named on. */
const ZONE_PLANES = ["control", "data"];

/** What a resource is: the Host, a whole Plane, a tenant on it, one of its zones, or a zone's ledger. */
export type ResourceType = "host" | "plane" | "tenant" | "zone" | "ledger";

/** A resource a call names: `host`, or `plane/<plane>[/tenant/<tenant>[/profile/native/zone/<zone>[/ledger/<ledger>]]]`. */
export class Resource {
  private constructor(
    /** `host`, or the Plane, then the tenant, the zone and the ledger, as far as the resource goes. */
    private readonly parts: readonly string[],
  ) {}

  /** The resource `text` spells, refused `invalid_argument` unless it is canonical. */
  static parse(text: string): Resource {
    return refusing("invalid_argument", "a resource", text, () => new Resource(partsOf(text)));
  }

  /** The resource written from its parts, refused as a parsed one is. */
  static of(parts: { plane: string; tenant?: string; zone?: string; ledger?: string }): Resource {
    return Resource.parse(textOf([parts.plane, parts.tenant, parts.zone, parts.ledger].filter((part) => part !== undefined)));
  }

  get type(): ResourceType {
    if (this.parts[0] === "host") return "host";
    return (["plane", "tenant", "zone", "ledger"] as const)[this.parts.length - 1];
  }

  get plane(): string | undefined {
    return this.parts[0] === "host" ? undefined : this.parts[0];
  }

  get tenant(): string | undefined {
    return this.parts[1];
  }

  get zone(): string | undefined {
    return this.parts[2];
  }

  get ledger(): string | undefined {
    return this.parts[3];
  }

  /** Whether this resource is `other` or lies above it, compared segment by segment. */
  atOrAbove(other: Resource): boolean {
    if (this.type === "host" || other.type === "host") return this.type === other.type;
    return this.parts.length <= other.parts.length && this.parts.every((part, at) => other.parts[at] === part);
  }

  equals(other: Resource): boolean {
    return this.parts.length === other.parts.length && this.atOrAbove(other);
  }

  toString(): string {
    return textOf(this.parts);
  }
}

/**
 * How a selector covers: `exactly` one resource, `under` a resource and all below it (`/*`),
 * `native`, every native resource of a tenant (`…/tenant/<t>/profile/native/*`), or `every_tenant`,
 * every tenant but `administration` on a Plane (`…/tenant/*`).
 */
export type SelectorForm = "exactly" | "under" | "native" | "every_tenant";

/** A selector of a scope: what the operations of one `authorization_details` element reach. */
export class Selector {
  private constructor(
    readonly form: SelectorForm,
    /** The resource the selector names; for `native` and `every_tenant`, the Plane and tenant it names. */
    private readonly at: { plane?: string; tenant?: string; resource?: Resource },
  ) {}

  /** The selector `text` spells, refused `invalid_selector` unless it is canonical. */
  static parse(text: string): Selector {
    return refusing("invalid_selector", "a selector", text, () => {
      if (!text.endsWith("/*")) return new Selector("exactly", { resource: canonical(partsOf(text)) });
      const parts = text.slice(0, -2).split("/");
      refuse(!parts.every((part) => COMPONENT.test(part)), "a component is 1 to 128 characters of `A-Z a-z 0-9 - _ . :`");
      if (parts.length === 3 && parts[0] === "plane" && parts[2] === "tenant") {
        return new Selector("every_tenant", { plane: parts[1] });
      }
      if (parts.length === 6 && parts[0] === "plane" && parts[2] === "tenant" && parts[4] === "profile") {
        refuse(!ZONE_PLANES.includes(parts[1]), "only a Control or Data Plane takes a resource profile");
        refuse(parts[5] !== "native", "`native` is the one resource profile, named, never matched");
        refuse(!isTenant(parts[3]), `\`${parts[3]}\` is not a tenant`);
        return new Selector("native", { plane: parts[1], tenant: parts[3] });
      }
      const below = partsOf(parts.join("/"));
      // `plane/authority/tenant/<tenant>` never takes `/*`: `plane/authority` covers it.
      refuse(below.length === 2 && below[0] === "authority", "`plane/authority/tenant/<tenant>` takes no `/*`");
      return new Selector("under", { resource: canonical(below) });
    });
  }

  /** The Plane the selector names. */
  get plane(): string | undefined {
    return this.at.plane ?? this.at.resource?.plane;
  }

  /** The tenant the selector names, when it names one. */
  get tenant(): string | undefined {
    return this.at.tenant ?? this.at.resource?.tenant;
  }

  get zone(): string | undefined {
    return this.at.resource?.zone;
  }

  get ledger(): string | undefined {
    return this.at.resource?.ledger;
  }

  /** The resource an `exactly` or `under` selector names. */
  get resource(): Resource | undefined {
    return this.at.resource;
  }

  /** Whether the selector covers `resource`, segment by segment: `tenant/app` never covers `tenant/application2`. */
  covers(resource: Resource): boolean {
    switch (this.form) {
      case "exactly": {
        const at = this.at.resource!;
        // `plane/authority` alone is the whole Authority Plane, its tenants included.
        return at.type === "plane" && at.plane === "authority" ? at.atOrAbove(resource) : at.equals(resource);
      }
      case "under":
        return this.at.resource!.atOrAbove(resource);
      case "native":
        return (resource.type === "zone" || resource.type === "ledger") && resource.plane === this.at.plane && resource.tenant === this.at.tenant;
      case "every_tenant":
        return resource.type !== "host" && resource.plane === this.at.plane && resource.tenant !== undefined && resource.tenant !== "administration";
    }
  }

  toString(): string {
    switch (this.form) {
      case "exactly":
        return this.at.resource!.toString();
      case "under":
        return `${this.at.resource}/*`;
      case "native":
        return `plane/${this.at.plane}/tenant/${this.at.tenant}/profile/native/*`;
      case "every_tenant":
        return `plane/${this.at.plane}/tenant/*`;
    }
  }
}

class Refused extends Error {}

function refuse(condition: boolean, why: string): void {
  if (condition) throw new Refused(why);
}

function refusing<T>(code: string, what: string, text: string, parse: () => T): T {
  try {
    return parse();
  } catch (error) {
    if (error instanceof Refused) {
      throw new Refusal("validation", code, `${JSON.stringify(text)} is not ${what}: ${error.message}`);
    }
    throw error;
  }
}

function isTenant(text: string): boolean {
  return text === "administration" || text === "application" || UUID.test(text);
}

/** A resource's parts, the Plane first; the profile checked and kept in none. */
function partsOf(text: string): string[] {
  refuse(typeof text !== "string", "not text");
  const parts = text.split("/");
  refuse(!parts.every((part) => COMPONENT.test(part)), "a component is 1 to 128 characters of `A-Z a-z 0-9 - _ . :`");
  if (parts.length === 1 && parts[0] === "host") return ["host"];
  refuse(parts.length < 2 || parts[0] !== "plane", "a resource is `host` or starts with `plane/<plane>`");
  const [plane, ...rest] = parts.slice(1);
  if (rest.length === 0) return [plane];
  refuse(rest[0] !== "tenant" || rest.length < 2, "below a Plane comes `tenant/<tenant>`");
  refuse(!isTenant(rest[1]), `\`${rest[1]}\` is not a tenant`);
  const below = rest.slice(2);
  if (below.length === 0) return [plane, rest[1]];
  // Below the tenant: the profile, `native`, then a zone and maybe its ledger, on a Control or
  // Data Plane only; no zone without the profile first, no profile without a zone after it.
  refuse(!ZONE_PLANES.includes(plane), `the ${plane} Plane stops at the tenant`);
  refuse(below[0] !== "profile", "a zone follows the resource profile, `profile/native`");
  refuse(below.length !== 4 && below.length !== 6, "the profile is followed by `zone/<zone>`, then maybe `ledger/<ledger>`");
  refuse(below[1] !== "native", "`native` is the one resource profile");
  refuse(below[2] !== "zone", "the profile is followed by `zone/<zone>`");
  if (below.length === 4) return [plane, rest[1], below[3]];
  refuse(below[4] !== "ledger", "a zone is followed by `ledger/<ledger>`");
  return [plane, rest[1], below[3], below[5]];
}

/** The resource of parts already checked. */
function canonical(parts: readonly string[]): Resource {
  return Resource.parse(textOf(parts));
}

/** A resource's canonical text, from its parts. */
function textOf(parts: readonly string[]): string {
  if (parts.length === 1 && parts[0] === "host") return "host";
  const names = ["plane/", "tenant/", "profile/native/zone/", "ledger/"];
  return parts.map((part, at) => names[at] + part).join("/");
}
