#!/usr/bin/env bash
# Each export read by the tool that consumes it. Usage: tools/validate_exports.sh DIR
#   DIR/intel.stix      stix2_validator --strict (OASIS)
#   DIR/intel.suricata  suricata -T --init-errors-fatal (every rule must load)
#   DIR/intel.rpz       named-checkzone (BIND)
#   DIR/intel.ipset     ipset restore into the kernel, then the members are counted (needs root; SKIP_IPSET=1 skips)
set -euo pipefail
DIR="${1:?usage: validate_exports.sh DIR}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cp "$DIR/intel.stix" "$TMP/intel.stix.json"
out="$(stix2_validator --strict "$TMP/intel.stix.json" 2>&1)" || { echo "$out"; exit 1; }
grep -q "STIX JSON: Valid" <<<"$out" || { echo "$out"; exit 1; }
objects="$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))['objects']))" "$TMP/intel.stix.json")"
echo "STIX: valid, $objects objects"

rules="$(grep -c '^alert ' "$DIR/intel.suricata")"
mkdir -p "$TMP/suricata"
suricata -T --init-errors-fatal -c /etc/suricata/suricata.yaml -S "$DIR/intel.suricata" -l "$TMP/suricata" >"$TMP/suricata.out" 2>&1 \
  || { cat "$TMP/suricata.out"; exit 1; }
echo "Suricata: $rules rules loaded ($(suricata -V | head -1))"

out="$(named-checkzone rpz.intelagg "$DIR/intel.rpz")" || { echo "$out"; exit 1; }
echo "RPZ: $(tail -1 <<<"$out"), $(grep -c ' CNAME \.$' "$DIR/intel.rpz") records"

if [ "${SKIP_IPSET:-0}" != 1 ]; then
  want4="$(grep -c '^add intelagg-v4 ' "$DIR/intel.ipset" || true)"
  want6="$(grep -c '^add intelagg-v6 ' "$DIR/intel.ipset" || true)"
  sudo ipset destroy intelagg-v4 2>/dev/null || true
  sudo ipset destroy intelagg-v6 2>/dev/null || true
  sudo ipset restore -file "$DIR/intel.ipset"
  got4="$(sudo ipset list intelagg-v4 | sed -n '/^Members:/,$p' | tail -n +2 | grep -c . || true)"
  got6="$(sudo ipset list intelagg-v6 | sed -n '/^Members:/,$p' | tail -n +2 | grep -c . || true)"
  sudo ipset destroy intelagg-v4
  sudo ipset destroy intelagg-v6
  [ "$got4" = "$want4" ] && [ "$got6" = "$want6" ] || { echo "ipset: $got4/$want4 IPv4, $got6/$want6 IPv6"; exit 1; }
  echo "ipset: $got4 IPv4 and $got6 IPv6 entries loaded into the kernel"
fi
