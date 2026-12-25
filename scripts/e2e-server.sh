#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Starts the Permguard this SDK pins (PERMGUARD_CONTRACT) as two all-in-one processes on loopback,
# in its development configurations: one whose Planes listen over TLS (config.local-tls.yml), where
# a certificate's token travels with a DPoP proof, and one over mutual TLS (config.local-mtls.yml,
# `client_auth: credential`), where it is bound to the certificate. Nothing is decided without a
# token: the development grant of `decision.evaluate` to everybody is taken out of both.
#
# In each it publishes a ledger `e2e/policies` of the tenant `platform` that permits
# `User:alice` to `read` and nothing else, as the development people the Identity Source `local`
# proves, `administrator` of type `administration` and `developer` of type `application`, both of
# the tenant `platform`, each with its certificate as its credential, with the CLI's `authority
# identities permissions attach`. It waits until each data plane decides with the ledger, writes
# what the end-to-end tests need to `e2e.json` in the directory it works in, and prints that
# directory; `scripts/e2e-server.sh stop <directory>` stops both servers.
#
# The binaries are the release PERMGUARD_CONTRACT names, downloaded, or those in E2E_BIN_DIR,
# built from the commit it names; E2E_SOURCE names that commit's checkout, whose configurations are
# read when they are not downloaded. E2E_PORT_OFFSET moves every port when another server holds the
# usual ones; the mutual-TLS server's are 200 above.
set -euo pipefail

if [[ "${1:-}" == "stop" ]]; then
  for pid in "$2"/*/server.pid; do
    kill "$(cat "$pid")" 2>/dev/null || true
  done
  exit 0
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
work="${1:-$(mktemp -d)}"
mkdir -p "$work/bin"
work="$(cd "$work" && pwd)"

if [[ -n "${E2E_BIN_DIR:-}" ]]; then
  bin="$E2E_BIN_DIR"
elif [[ "$pin" == v* ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform="Linux_x86_64" ;;
    Linux-aarch64) platform="Linux_arm64" ;;
    Darwin-arm64) platform="Darwin_arm64" ;;
    Darwin-x86_64) platform="Darwin_x86_64" ;;
    *) echo "no Permguard release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
  for package in all_in_one cli; do
    if [[ ! -x "$work/bin/$([[ $package == cli ]] && echo permguard || echo permguard-all-in-one)" ]]; then
      curl -fsSL "https://github.com/permguard/permguard/releases/download/${pin}/permguard_${package}_${platform}.tar.gz" \
        | tar -xz -C "$work/bin"
    fi
  done
  bin="$work/bin"
else
  echo "PERMGUARD_CONTRACT names the commit ${pin}, which has no release: build permguard-all-in-one and permguard-cli at it and name their directory with E2E_BIN_DIR" >&2
  exit 1
fi

# The development configuration `$1` of the pinned Permguard.
configuration_of() {
  if [[ -n "${E2E_SOURCE:-}" ]]; then
    cat "$E2E_SOURCE/crates/permguard-all-in-one/$1"
  else
    curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/crates/permguard-all-in-one/$1"
  fi
}

offset="${E2E_PORT_OFFSET:-0}"
local_id="permguard://cluster.local/global/local-region/platform"
cat > "$work/request.json" <<'JSON'
{"zone":"e2e","ledger":"policies","subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"d"}}
JSON

# Writes the configuration `$2` in `$work/$1`, its ports moved by `$3`, its volume `volume`, and the
# development grant of `decision.evaluate` taken out.
configure() {
  local name="$1" config="$2" shift="$3"
  mkdir -p "$work/$name/ws" "$work/$name/home"
  configuration_of "$config" | python3 -c '
import re, sys
shift = int(sys.argv[1])
text = sys.stdin.read()
text = re.sub(r"(127\.0\.0\.1|localhost):(5443|5444|5445|6443|7443|8443|9443|10443|11443)\b",
              lambda m: "%s:%d" % (m.group(1), int(m.group(2)) + shift), text)
text = re.sub(r"(?m)^working_dir: .*$", "working_dir: volume", text)
grant = "      - operations: [decision.evaluate]\n        selector: \"plane/data/*\"\n"
assert grant in text, "the development grant of decision.evaluate"
sys.stdout.write(text.replace(grant, ""))
' "$shift" > "$work/$name/config.yml"
}

# Starts the server of `$work/$1`.
start() {
  local dir="$work/$1"
  (cd "$dir" && exec env HOME="$dir/home" "$bin/permguard-all-in-one" "$dir/config.yml" > "$dir/server.log" 2>&1) &
  echo $! > "$dir/server.pid"
}

# Waits for the server of `$work/$1`, its ports moved by `$2`, publishes the ledger, and prints its
# entry of `e2e.json`, its data plane reached with `$3`.
prepare() {
  local name="$1" shift="$2" scheme="$3"
  local dir="$work/$name"
  local tls="$dir/volume/tls"
  local platform="https://localhost:$((11443 + shift))"
  local control="https://localhost:$((6443 + shift))"
  local data="https://localhost:$((7443 + shift))"
  local ready=""
  for _ in $(seq 1 120); do
    if ! kill -0 "$(cat "$dir/server.pid")" 2>/dev/null; then
      echo "the ${name} server stopped; its log:" >&2
      tail -20 "$dir/server.log" >&2
      exit 1
    fi
    # Ready once every Plane of the Host serves.
    if [[ -f "$tls/ca.pem" ]] && curl -fsS --cacert "$tls/ca.pem" "https://localhost:$((5443 + shift))/readyz" 2>/dev/null | grep -q ready; then
      ready=yes
      break
    fi
    sleep 1
  done
  if [[ -z "$ready" ]]; then
    echo "the ${name} server never became ready; its log:" >&2
    tail -20 "$dir/server.log" >&2
    exit 1
  fi

  local control_plane=(--control-plane "$local_id/control-plane/default" --control-endpoint "$control")
  pg() {
    local who="$1"
    shift
    HOME="$dir/home" "$bin/permguard" --platform "$local_id/platform-plane" --platform-endpoint "$platform" \
      --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" --credential-cert "$tls/$who.pem" --credential-key "$tls/$who.key" "$@"
  }

  # The administrator may create zones, a permission attached to its own identity, which revokes its
  # tokens; the developer holds every zone permission of the tenant `platform`.
  pg administrator authority identities permissions attach administrator \
    --resource "$local_id/control-plane/default" --permission "zone-manager@plane/control/*" > /dev/null
  pg administrator "${control_plane[@]}" zones create e2e > /dev/null
  pg developer "${control_plane[@]}" ledgers create policies --zone e2e > /dev/null
  pg developer -w "$dir/ws" init policies --language cedar > /dev/null
  cat > "$dir/ws/cedar/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
  pg developer -w "$dir/ws" remote add origin "$local_id/control-plane/default" --url "$control" > /dev/null
  local reference="origin/tenants/platform/profile/native/zones/e2e/ledgers/policies" identity
  # The first contact names the Host identity to pin: this server's own, just started.
  identity="$(pg developer -w "$dir/ws" checkout "$reference" 2>&1 | grep -o 'sha256:[0-9a-f]\{64\}' | head -1 || true)"
  pg developer -w "$dir/ws" --accept-identity "$identity" checkout "$reference" > /dev/null
  pg developer -w "$dir/ws" apply -m "e2e policies" > /dev/null

  # Served once the data plane mirrored the ledger: alice's read is permitted.
  for _ in $(seq 1 120); do
    if pg developer --data-plane "$local_id/data-plane/default" --data-endpoint "$data" \
      check --ignore-workspace -f "$work/request.json" 2>/dev/null | grep -q "Permitted"; then
      cat <<JSON
  "$name": {
    "endpoint": "$scheme://localhost:$((7443 + shift))",
    "platform": "$platform",
    "ca": "$tls/ca.pem",
    "certificate": "$tls/developer.pem",
    "key": "$tls/developer.key"
  }
JSON
      return 0
    fi
    sleep 1
  done
  echo "the ${name} data plane never served the e2e ledger; the server's log:" >&2
  tail -50 "$dir/server.log" >&2
  exit 1
}

configure tls config.local-tls.yml "$offset"
configure mtls config.local-mtls.yml "$((offset + 200))"
start tls
start mtls
tls_entry="$(prepare tls "$offset" https)"
mtls_entry="$(prepare mtls "$((offset + 200))" grpcs)"
printf '{\n  "resource": "%s",\n%s,\n%s\n}\n' "$local_id/data-plane/default" "$tls_entry" "$mtls_entry" > "$work/e2e.json"
echo "$work"
