#!/usr/bin/env bash
set -euo pipefail

PASS=0
FAIL=0

ok() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
bad() { echo "[FAIL] $1 -> Fix: $2"; FAIL=$((FAIL + 1)); }

systemctl is-active --quiet docker && ok "Docker Engine running" || bad "Docker Engine not running" "sudo systemctl start docker"
systemctl is-active --quiet filebeat && ok "Filebeat running" || bad "Filebeat not running" "sudo systemctl start filebeat"
systemctl is-active --quiet trapsig-sensor && ok "trapsig-sensor agent running" || bad "trapsig-sensor not running" "sudo systemctl start trapsig-sensor"

if systemctl is-active --quiet avahi-daemon; then
  bad "avahi-daemon is active (mDNS leak)" "sudo systemctl disable --now avahi-daemon.socket avahi-daemon.service"
else
  ok "avahi-daemon disabled"
fi

if sudo iptables -C DOCKER-USER -i br-trapsig -j DROP 2>/dev/null && sudo iptables -C INPUT -i br-trapsig -j DROP 2>/dev/null; then
  ok "Container outbound & host isolation rules active"
else
  bad "Missing br-trapsig isolation rules" "sudo systemctl restart trapsig-sensor"
fi

if curl -fsS --cacert /etc/trapsig/certs/ca.crt https://central.trapsig.internal:8443/health >/dev/null; then
  ok "Central Sensor API reachable with valid TLS"
else
  bad "Cannot reach Central Sensor API" "Check Wi-Fi/Host-Only and /etc/hosts entry for central.trapsig.internal"
fi

if sudo docker ps --filter name=trapsig-device --format '{{.Status}}' | grep -q '^Up'; then
  ok "Device container trapsig-device running"
  if sudo docker exec trapsig-device python3 -c "import socket; socket.create_connection(('1.1.1.1', 80), 2)" 2>/dev/null; then
    bad "Device container allowed outbound connection" "Check DOCKER-USER iptables rules"
  else
    ok "Device container outbound connection blocked"
  fi
  if sudo docker exec trapsig-device python3 -c "import socket; socket.gethostbyname('example.com')" 2>/dev/null; then
    bad "Device container DNS lookup succeeded" "Ensure --dns 127.0.0.1 is passed"
  else
    ok "Device container DNS blocked"
  fi
elif [ ! -f /var/lib/trapsig/effective_settings.yaml ]; then
  ok "No device assigned yet (sensor in idle standby)"
else
  bad "Device container trapsig-device not running" "Wait 5s or check sudo journalctl -u trapsig-sensor -n 30"
fi

echo "Summary: $PASS passed, $FAIL failed"
exit "$FAIL"
