// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The registry of stable codes, `tests/contracts/codes.json`, the one of the Permguard
// PERMGUARD_CONTRACT names (`scripts/check-contract.sh` checks it): every code the SDK refuses
// with is the registry's, with its class where the registry gives one.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Refusal } from "../src";

test("the SDK's codes are the registry's", () => {
  const registry = JSON.parse(readFileSync(join(__dirname, "contracts", "codes.json"), "utf8")) as {
    codes: Record<string, { code: string; class?: string }>;
  };
  const classOf = new Map(Object.values(registry.codes).map((entry) => [entry.code, entry.class ?? null]));
  const held: [string, string | null][] = [
    [Refusal.TIMEOUT, Refusal.UNAVAILABLE],
    [Refusal.CONNECT_FAILED, Refusal.UNAVAILABLE],
    [Refusal.IDENTITY_MISMATCH, Refusal.CONFLICT],
    [Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, "validation"],
    [Refusal.USAGE, "validation"],
    ["invalid_argument", "validation"],
    ["invalid_selector", "validation"],
    [Refusal.MALFORMED_RESPONSE, Refusal.UNAVAILABLE],
    ["unauthenticated", null],
    ["use_dpop_nonce", null],
  ];
  for (const [code, errorClass] of held) {
    assert.ok(classOf.has(code), `${code} is a code of the registry`);
    assert.equal(classOf.get(code), errorClass, code);
  }
});
