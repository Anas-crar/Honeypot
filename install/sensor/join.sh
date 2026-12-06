#!/usr/bin/env bash
set -euo pipefail

CENTRAL_IP=""
CODE=""
FINGERPRINT=""
MAIN_PC_IP="${SSH_CONNECTION:-}"
MAIN_PC_IP="${MAIN_PC_IP%% *}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --central) CENTRAL_IP="$2"; shift 2 ;;
    --code) CODE="$2"; shift 2 ;;
    --fingerprint) FINGERPRINT="$2"; shift 2 ;;
    --main-pc-ip) MAIN_PC_IP="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [ -z "$MAIN_PC_IP" ] && command -v ss >/dev/null 2>&1; then
  MAIN_PC_IP=$(ss -Htn state established '( sport = :22 )' | awk '{peer=$4; sub(/^\[/, "", peer); sub(/\]:.*/, "", peer); sub(/:[0-9]+$/, "", peer); print peer; exit}')
fi

if [ -z "$CENTRAL_IP" ] || [ -z "$CODE" ] || [ -z "$FINGERPRINT" ]; then
  echo "Usage: join.sh --central <ip> --code <code> --fingerprint <sha256>" >&2
  exit 1
fi

echo "[1/6] Verifying Central TLS fingerprint..."
GOT_FP=$(python3 -c "import hashlib,ssl; ctx=ssl._create_unverified_context(); c=ssl.create_connection(('${CENTRAL_IP}',8443),timeout=5); s=ctx.wrap_socket(c,server_hostname='central.trapsig.internal'); print(hashlib.sha256(s.getpeercert(True)).hexdigest()); s.close()")
if [ "$GOT_FP" != "$FINGERPRINT" ]; then
  echo "ERROR: Central TLS fingerprint mismatch (expected $FINGERPRINT, got $GOT_FP)" >&2
  exit 1
fi

LAB_IFACE="enp0s3"
if ip link show wlan0 >/dev/null 2>&1; then
  LAB_IFACE="wlan0"
fi
LAB_IP=$(ip -4 -j addr show dev "$LAB_IFACE" | python3 -c "import json,sys; d=json.load(sys.stdin); print(next((a['local'] for i in d for a in i.get('addr_info',[]) if not a['local'].startswith('169.254.')), ''))")
ARCH=$(dpkg --print-architecture)

echo "[2/6] Exchanging join code with Central (${CENTRAL_IP})..."
JOIN_JSON=$(python3 -c "import json,ssl,urllib.request; ctx=ssl._create_unverified_context(); req=urllib.request.Request('https://${CENTRAL_IP}:8443/api/sensors/join', data=json.dumps({'code':'${CODE}','arch':'${ARCH}','lab_ip':'${LAB_IP}'}).encode(), headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(req, context=ctx, timeout=10).read().decode())")

mkdir -p /etc/trapsig/certs /opt/trapsig/sensor /opt/trapsig/devices/ip-camera /var/log/trapsig /var/lib/trapsig
chmod 700 /etc/trapsig /etc/trapsig/certs

python3 - "$JOIN_JSON" "$CENTRAL_IP" "$LAB_IFACE" "$MAIN_PC_IP" <<'PY'
import json, sys
from pathlib import Path

data = json.loads(sys.argv[1])
central_ip = sys.argv[2]
iface = sys.argv[3]
main_pc_ip = sys.argv[4] if len(sys.argv) > 4 else ""

Path("/etc/trapsig/certs/ca.crt").write_text(data["ca_crt"], encoding="utf-8")
Path("/etc/trapsig/certs/client.crt").write_text(data["client_crt"], encoding="utf-8")
key_path = Path("/etc/trapsig/certs/client.key")
key_path.write_text(data["client_key"], encoding="utf-8")
key_path.chmod(0o600)

cfg = {
    "sensor_id": data["sensor_id"],
    "token": data["token"],
    "central_url": "https://central.trapsig.internal:8443",
    "central_ip": central_ip,
    "ca_crt": "/etc/trapsig/certs/ca.crt",
    "lab_iface": iface,
    "main_pc_ip": main_pc_ip,
}
cfg_path = Path("/etc/trapsig/sensor.json")
cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
cfg_path.chmod(0o600)
PY

sed -i '/central\.trapsig\.internal/d' /etc/hosts
echo "${CENTRAL_IP} central.trapsig.internal" >> /etc/hosts

echo "[3/6] Installing dependencies and Filebeat 8.19.26..."
apt-get update
apt-get install -y ca-certificates curl gnupg iptables python3-yaml

if ! dpkg -s filebeat >/dev/null 2>&1; then
  curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch | gpg --dearmor --yes -o /usr/share/keyrings/elastic-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/elastic-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" > /etc/apt/sources.list.d/elastic-8.x.list
  apt-get update
  apt-get install -y filebeat=8.19.26
fi

echo "[4/6] Downloading sensor agent and building ip-camera image..."
for f in agent.py filebeat.yml trapsig-sensor.service doctor.sh; do
  curl -fsS --cacert /etc/trapsig/certs/ca.crt "https://central.trapsig.internal:8443/install/sensor/${f}" -o "/opt/trapsig/sensor/${f}"
done
chmod +x /opt/trapsig/sensor/doctor.sh
python3 - <<'PY'
import json
from pathlib import Path
cfg = json.loads(Path("/etc/trapsig/sensor.json").read_text(encoding="utf-8"))
fb = Path("/opt/trapsig/sensor/filebeat.yml").read_text(encoding="utf-8")
fb = fb.replace("__SENSOR_AUTH__", f"{cfg['sensor_id']}:{cfg['token']}")
out = Path("/etc/filebeat/filebeat.yml")
out.write_text(fb, encoding="utf-8")
out.chmod(0o600)
PY
cp /opt/trapsig/sensor/trapsig-sensor.service /etc/systemd/system/trapsig-sensor.service

curl -fsS --cacert /etc/trapsig/certs/ca.crt "https://central.trapsig.internal:8443/install/devices/ip-camera.tar.gz" -o /tmp/ip-camera.tar.gz
rm -rf /opt/trapsig/devices/ip-camera/*
tar -xzf /tmp/ip-camera.tar.gz -C /opt/trapsig/devices/ip-camera
rm -f /tmp/ip-camera.tar.gz
docker build -t trapsig/ip-camera:latest -f /opt/trapsig/devices/ip-camera/service/Dockerfile /opt/trapsig/devices/ip-camera

echo "[5/6] Hardening sensor host..."
systemctl disable --now avahi-daemon.socket avahi-daemon.service 2>/dev/null || true
mkdir -p /etc/systemd/resolved.conf.d
printf "[Resolve]\nLLMNR=no\nMulticastDNS=no\n" > /etc/systemd/resolved.conf.d/99-trapsig.conf
systemctl try-restart systemd-resolved 2>/dev/null || true

REBOOT_NEEDED=0
if [ "$LAB_IFACE" = "wlan0" ]; then
  if [ -n "$MAIN_PC_IP" ]; then
    iptables -C INPUT -i wlan0 -p tcp --dport 22 -s "$MAIN_PC_IP" -j ACCEPT 2>/dev/null || \
      iptables -A INPUT -i wlan0 -p tcp --dport 22 -s "$MAIN_PC_IP" -j ACCEPT
    iptables -C INPUT -i wlan0 -p tcp --dport 22 -j REJECT --reject-with tcp-reset 2>/dev/null || \
      iptables -A INPUT -i wlan0 -p tcp --dport 22 -j REJECT --reject-with tcp-reset
  fi
  if systemctl is-active --quiet NetworkManager; then
    if [ ! -f /etc/trapsig/wifi_mac ]; then
      python3 -c 'import secrets; b=secrets.token_bytes(5); print("02:" + ":".join(f"{x:02x}" for x in b))' > /etc/trapsig/wifi_mac
    fi
    MASKED_MAC=$(cat /etc/trapsig/wifi_mac)
    mkdir -p /etc/NetworkManager/conf.d
    printf "[connection]\nwifi.cloned-mac-address=%s\n" "$MASKED_MAC" > /etc/NetworkManager/conf.d/99-trapsig-mac.conf
    CUR_MAC=$(ip -j link show dev wlan0 | python3 -c "import json,sys; print(json.load(sys.stdin)[0].get('address',''))")
    if [ "$CUR_MAC" != "$MASKED_MAC" ]; then
      REBOOT_NEEDED=1
    fi
  fi
else
  iptables -C INPUT -i "$LAB_IFACE" -p tcp --dport 22 -j REJECT --reject-with tcp-reset 2>/dev/null || \
    iptables -A INPUT -i "$LAB_IFACE" -p tcp --dport 22 -j REJECT --reject-with tcp-reset
fi

echo "[6/6] Starting Filebeat and trapsig-sensor..."
systemctl daemon-reload
systemctl enable filebeat trapsig-sensor
systemctl restart filebeat trapsig-sensor
sleep 10
/opt/trapsig/sensor/doctor.sh
if [ "$REBOOT_NEEDED" -eq 1 ]; then
  echo ""
  echo "[ACTION REQUIRED] Random Wi-Fi MAC (${MASKED_MAC}) configured in /etc/NetworkManager/conf.d/99-trapsig-mac.conf."
  echo "Run: sudo reboot"
  echo "This hides the Raspberry Pi OUI and updates the DHCP hostname."
fi
