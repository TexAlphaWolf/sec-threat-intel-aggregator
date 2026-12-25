#!/usr/bin/env bash
# End to end inside the image (read-only root, no capabilities, no network): the demo feeds are stored, measured and
# exported, the measurement is rebuilt from its JSON, downloads fail cleanly without a network or a key, and the HTTP
# service answers its health check, a lookup, a blocklist and the metrics. Needs Docker.
# Usage: tools/docker_e2e.sh [image]
set -euo pipefail
IMAGE="${1:-intelagg}"
VOL="intelagg-e2e-$$"
NAME="intelagg-e2e-$$"
TMP="$(mktemp -d)"
NOW=(--now 2026-12-02T06:00:00Z)
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; docker volume rm -f "$VOL" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

[ "$(docker run --rm --entrypoint id "$IMAGE" -u)" != 0 ]   # not root
docker volume create "$VOL" >/dev/null
docker run --rm --user 0 -v "$VOL":/data --entrypoint chown "$IMAGE" 10001 /data

SECURE=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none)
RUN=(docker run --rm "${SECURE[@]}" -v "$VOL":/data "$IMAGE")
cat_file() { docker run --rm --entrypoint cat -v "$VOL":/data "$IMAGE" "$1" > "$2"; }

"${RUN[@]}" demo /data/demo >/dev/null
out="$("${RUN[@]}" --data /data/demo rebuild)"
grep -qxF 'feodo             ingested: 3 rows, 3 indicators, +1 -1' <<<"$out"     # one C2 server gone, one new
grep -qxF 'threatfox         confirmed: same file as last time' <<<"$out"
"${RUN[@]}" --data /data/demo measure --out /data/m \
  | grep -qxF '12 feeds, 45 rows, 36 accepted, 33 indicators listed now (6 by two feeds or more) -> /data/m'
"${RUN[@]}" render /data/m/measure.json -o /data/m/again.md
cat_file /data/m/measure.md "$TMP/a.md"; cat_file /data/m/again.md "$TMP/b.md"
cmp "$TMP/a.md" "$TMP/b.md"                                        # the report is rebuilt exactly from the JSON
cat_file /data/m/measure.png "$TMP/m.png"
[ "$(head -c 4 "$TMP/m.png" | tail -c 3)" = "PNG" ]

for pair in stix:32 csv:32 jsonl:32 suricata:13 ipset:12 rpz:1; do
  fmt="${pair%%:*}"; want="${pair##*:}"
  "${RUN[@]}" --data /data/demo export -f "$fmt" "${NOW[@]}" -o "/data/x/intel.$fmt" | grep -qxF "$want indicators -> /data/x/intel.$fmt"
done
[ "$("${RUN[@]}" --data /data/demo export -f txt -t ipv4 "${NOW[@]}" | wc -l)" = 8 ]
"${RUN[@]}" --data /data/demo lookup 'hxxp://45.95.147[.]10/bins/mozi.m' "${NOW[@]}" | grep -qxF 'url http://45.95.147.10/bins/mozi.m: score 91'

# no network: the download fails and says why; abuse.ch without a key is refused before any request
set +e; out="$("${RUN[@]}" --data /data/demo fetch --source cins --force)"; rc=$?; set -e
[ "$rc" = 1 ] && grep -q '^cins              error ' <<<"$out"
"${RUN[@]}" --data /data/demo fetch --source urlhaus | grep -qF 'urlhaus           no-key needs a free abuse.ch Auth-Key'
set +e; "${RUN[@]}" --data /data/none measure >/dev/null 2>&1; rc=$?; set -e
[ "$rc" = 2 ]

# the service, as the image runs it by default but on the demo data
docker run -d --name "$NAME" "${SECURE[@]}" --health-interval 1s -v "$VOL":/data "$IMAGE" \
  --data /data/demo serve --host 0.0.0.0 --port 8080 >/dev/null
for _ in $(seq 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] && break
  sleep 1
done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ]
docker exec "$NAME" python -c '
import json, urllib.request, urllib.error
base = "http://127.0.0.1:8080"
get = lambda path: urllib.request.urlopen(base + path).read().decode()
found = json.loads(get("/v1/lookup?value=45.95.147.10"))
assert found["score"] > 0 and {"feodo", "threatfox", "et_compromised"} <= set(found["sources"]), found
assert "45.95.147.10" in get("/blocklist/ipv4.txt").splitlines()
assert json.loads(get("/v1/export/stix"))["type"] == "bundle"
assert "intelagg_source_rows{source=\"feodo\"} 3" in get("/metrics")
try:
    urllib.request.urlopen(urllib.request.Request(base + "/health", method="POST"))
    raise SystemExit("POST was accepted")
except urllib.error.HTTPError as exc:
    assert exc.code == 405
'
echo "docker end-to-end: OK (12 demo feeds stored, measured and exported; service healthy, read-only root, no capabilities, no network)"
