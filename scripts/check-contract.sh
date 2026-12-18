#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that this SDK carries the contract of the Permguard PERMGUARD_CONTRACT names, a release tag
# or, until the release, the commit it is cut from (BUG-0077): its copy of `pdp.proto`, byte for
# byte once the language's own `option` lines are left out, and the shared vectors of identifiers,
# references, resources and selectors the SDK's parsers are tested against
# (`req1-iam-community.md` Canonical form, Resource profile; SEC-048), and the registry of stable
# codes, `tests/contracts/codes.json`.
# Usage: scripts/check-contract.sh <the SDK's pdp.proto>
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
copy="$1"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
pinned="$(mktemp)"
trap 'rm -f "$pinned"' EXIT
fetch() {
  curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/$1" -o "$pinned"
}
fetch contracts/proto/permguard/data/v1/pdp.proto
if ! grep -v '^option ' "$copy" | diff -u "$pinned" -; then
  echo "${copy} is not the pdp.proto of Permguard ${pin}: copy it again and regenerate" >&2
  exit 1
fi
for vectors in identifiers.json selectors.json dpop.json; do
  fetch "contracts/vectors/${vectors}"
  if ! diff -q "$pinned" "$root/tests/vectors/${vectors}" > /dev/null; then
    echo "tests/vectors/${vectors} is not the one of Permguard ${pin}: copy it again" >&2
    exit 1
  fi
done
fetch contracts/codes.json
if ! diff -q "$pinned" "$root/tests/contracts/codes.json" > /dev/null; then
  echo "tests/contracts/codes.json is not the one of Permguard ${pin}: copy it again" >&2
  exit 1
fi
echo "${copy}, tests/vectors and tests/contracts are the contract of Permguard ${pin}"
