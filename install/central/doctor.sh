#!/usr/bin/env bash
set -euo pipefail

PASS=0
FAIL=0

ok() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
bad() { echo "[FAIL] $1 -> Fix: $2"; FAIL=$((FAIL + 1)); }

ip -4 addr show dev enp0s8 | grep -q "192.168.56.10/" && ok "Host-Only IP 192.168.56.10 configured" || bad "Host-Only IP missing" "Run install/central/setup.sh"
[ "$(cat /proc/sys/vm/max_map_count)" -ge 262144 ] && ok "vm.max_map_count >= 262144" || bad "vm.max_map_count too low" "sudo sysctl -w vm.max_map_count=262144"

curl -fsS http://127.0.0.1:9200/_cluster/health >/dev/null && ok "Elasticsearch reachable locally" || bad "Elasticsearch not ready" "cd /opt/trapsig/central && sudo docker compose logs elasticsearch"
curl -fsS http://192.168.56.10:8000/health >/dev/null && ok "Admin API reachable on Host-Only" || bad "Admin API unreachable" "cd /opt/trapsig/central && sudo docker compose logs admin-api"
curl -fsS --cacert /var/lib/trapsig/certs/ca.crt https://127.0.0.1:8443/health >/dev/null && ok "Sensor API TLS healthy" || bad "Sensor API unreachable" "cd /opt/trapsig/central && sudo docker compose logs sensor-api"
curl -fsS http://192.168.56.10:3000/ >/dev/null && ok "Dashboard web UI reachable on Host-Only" || bad "Web UI unreachable" "cd /opt/trapsig/central && sudo docker compose logs web"

if ss -tln | grep -q ":8443"; then
  code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/_bulk || true)
  if [ "$code" = "401" ]; then
    ok "Direct telemetry ingest on :8443 active (rejects unauthenticated requests)"
  else
    bad "Direct ingest :8443 returned unexpected HTTP $code" "sudo docker compose logs sensor-api"
  fi
else
  bad "Sensor API :8443 not listening" "cd /opt/trapsig/central && sudo docker compose logs sensor-api"
fi

echo "Summary: $PASS passed, $FAIL failed"
exit "$FAIL"
