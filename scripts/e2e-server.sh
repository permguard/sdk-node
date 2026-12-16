#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Starts the Permguard this SDK pins (PERMGUARD_CONTRACT) as one all-in-one process on loopback, in
# its development configuration with the data plane's listeners on TLS: HTTP on 7443 with plain
# TLS, where a certificate's token travels with a DPoP proof, and gRPC on 7444 with mutual TLS
# (`client_auth: attestation`), where it is bound to the certificate. Nothing is decided without a
# token: the development grant of `decision.evaluate` to everybody is taken out.
#
# It publishes a ledger `e2e/policies` of the tenant `application` that permits `User:alice` to
# `read` and nothing else, as the development people of the local authority, `administrator` and
# `developer`, and makes a service account `sdk` of the tenant `application` with an access key
# and `evaluator` on the data plane. It waits until the data plane decides with the ledger, writes
# what the end-to-end tests need to `e2e.json` in the directory it works in, and prints that
# directory; `scripts/e2e-server.sh stop <directory>` stops the server.
#
# The binaries are the release PERMGUARD_CONTRACT names, downloaded, or those in E2E_BIN_DIR,
# built from the commit it names; E2E_CONFIG names that commit's
# `crates/permguard-all-in-one/config.local.yml` when it is not downloaded. E2E_PORT_OFFSET moves
# every port when another server holds the usual ones.
set -euo pipefail

if [[ "${1:-}" == "stop" ]]; then
  kill "$(cat "$2/server.pid")" 2>/dev/null || true
  exit 0
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
work="${1:-$(mktemp -d)}"
mkdir -p "$work/bin" "$work/ws" "$work/home"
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
if [[ -n "${E2E_CONFIG:-}" ]]; then
  cp "$E2E_CONFIG" "$work/config.local.yml"
else
  curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/crates/permguard-all-in-one/config.local.yml" \
    -o "$work/config.local.yml"
fi

offset="${E2E_PORT_OFFSET:-0}"
port() { echo $(($1 + offset)); }
python3 - "$work/config.local.yml" "$work/config.yml" "$offset" <<'PY'
import re, sys
source, target, offset = sys.argv[1], sys.argv[2], int(sys.argv[3])
text = open(source).read()
for port in (5443, 5444, 5445, 6443, 7443, 8443, 9443, 10443, 11443):
    text = re.sub(r"(127\.0\.0\.1|localhost):%d\b" % port, lambda m: "%s:%d" % (m.group(1), port + offset), text)
text = text.replace("working_dir: .volume/all-in-one", "working_dir: volume")
grant = '      - operations: [decision.evaluate]\n        selector: "plane/data/*"\n'
assert grant in text, "the development grant of decision.evaluate"
text = text.replace(grant, "")
def listeners(text, plane, port, http, grpc):
    block = "    http:\n      enabled: true\n      addr: 127.0.0.1:%d\n    grpc:\n      enabled: true\n      addr: 127.0.0.1:%d\n" % (port, port)
    assert block in text, plane
    return text.replace(block, "    http:\n      enabled: true\n%s    grpc:\n      enabled: true\n%s" % (http, grpc))
def listener(port, cert, client_auth=""):
    return ('      addr: 127.0.0.1:%d\n      public_url: "https://localhost:%d"\n      tls:\n        cert: tls/%s.pem\n        key: tls/%s.key\n%s'
            % (port, port, cert, cert, "        client_auth: attestation\n" if client_auth else ""))
cp, dp = 6443 + offset, 7443 + offset
# Each Plane serves its own attestation, which the CLI proves by its URI SAN.
text = listeners(text, "controlPlane", cp, listener(cp, "control-plane"), listener(cp, "control-plane"))
text = listeners(text, "dataPlane", dp, listener(dp, "data-plane"), listener(dp + 1, "data-plane", "attestation"))
open(target, "w").write(text)
PY

(cd "$work" && exec env HOME="$work/home" "$bin/permguard-all-in-one" "$work/config.yml" > "$work/server.log" 2>&1) &
echo $! > "$work/server.pid"
platform="https://localhost:$(port 11443)"
for _ in $(seq 1 120); do
  if ! kill -0 "$(cat "$work/server.pid")" 2>/dev/null; then
    echo "the server stopped; its log:" >&2
    tail -20 "$work/server.log" >&2
    exit 1
  fi
  # Ready once every Plane of the Host serves.
  if [[ -f "$work/volume/tls/ca.pem" ]] && curl -fsS "http://127.0.0.1:$(port 5443)/readyz" 2>/dev/null | grep -q ready; then
    break
  fi
  sleep 1
done

tls="$work/volume/tls"
local_id="permguard://localhost/global/local"
control=(--control-plane "$local_id/control-plane/local" --control-endpoint "https://localhost:$(port 6443)")
pg() {
  local who="$1"
  shift
  HOME="$work/home" "$bin/permguard" --platform "$local_id/platform-plane" --platform-endpoint "$platform" \
    --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" --tls-cert-file "$tls/$who.pem" --tls-key-file "$tls/$who.key" "$@"
}

# A service account of the tenant `application` that may ask the data plane, with its access key.
pg administrator authority service-accounts create sdk --tenant application > /dev/null
pg administrator authority keys create sdk --tenant application --secret-out "$work/sdk-access" > /dev/null
pg administrator authority rights set "$local_id/authority-plane/tenants/application/service-account/sdk" \
  --resource "$local_id/data-plane/local" --scope "evaluator@plane/data/tenant/application/profile/native/*" > /dev/null

# The administrator may create zones, a change of its own rights that revokes its tokens, so it
# comes after its other changes; the developer holds every zone role of the tenant `application`.
pg administrator authority rights set "$local_id/authority-plane/tenants/administration/identity/administrator" \
  --resource "$local_id/control-plane/local" --scope "zone-manager@plane/control/*" > /dev/null
pg administrator "${control[@]}" zones create e2e > /dev/null
pg developer "${control[@]}" ledgers create policies --zone e2e > /dev/null
pg developer -w "$work/ws" init policies --language cedar > /dev/null
cat > "$work/ws/cedar/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
pg developer -w "$work/ws" remote add origin "$local_id/control-plane/local" --url "https://localhost:$(port 6443)" > /dev/null
reference="origin/tenants/application/profile/native/zones/e2e/ledgers/policies"
# The first contact names the Host identity to pin: this server's own, just started.
identity="$(pg developer -w "$work/ws" checkout "$reference" 2>&1 | grep -o 'sha256:[0-9a-f]\{64\}' | head -1 || true)"
pg developer -w "$work/ws" --accept-identity "$identity" checkout "$reference" > /dev/null
pg developer -w "$work/ws" apply -m "e2e policies" > /dev/null

# Served once the data plane mirrored the ledger: alice's read is permitted.
cat > "$work/request.json" <<'JSON'
{"zone":"e2e","ledger":"policies","subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"d"}}
JSON
for _ in $(seq 1 120); do
  if pg developer --data-plane "$local_id/data-plane/local" --data-endpoint "https://localhost:$(port 7443)" \
    check --ignore-workspace -f "$work/request.json" 2>/dev/null | grep -q "Permitted"; then
    cat > "$work/e2e.json" <<JSON
{
  "http": "https://localhost:$(port 7443)",
  "grpc": "grpcs://localhost:$(port 7444)",
  "platform": "$platform",
  "resource": "$local_id/data-plane/local",
  "ca": "$tls/ca.pem",
  "certificate": "$tls/developer.pem",
  "key": "$tls/developer.key",
  "secretKeyFile": "$work/sdk-access"
}
JSON
    echo "$work"
    exit 0
  fi
  sleep 1
done
echo "the data plane never served the e2e ledger; the server's log:" >&2
tail -50 "$work/server.log" >&2
exit 1
