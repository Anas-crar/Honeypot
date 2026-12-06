#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-/opt/trapsig}"
HOST_ONLY_IP="192.168.56.10"

echo "[1/6] Configuring static Host-Only IP (${HOST_ONLY_IP}/24) on enp0s8..."
cat <<EOF | sudo tee /etc/network/interfaces.d/enp0s8 >/dev/null
auto enp0s8
iface enp0s8 inet static
    address ${HOST_ONLY_IP}
    netmask 255.255.255.0
EOF
sudo ip addr replace "${HOST_ONLY_IP}/24" dev enp0s8 2>/dev/null || sudo ip addr add "${HOST_ONLY_IP}/24" dev enp0s8 2>/dev/null || true

echo "[2/6] Binding SSH exclusively to Host-Only (${HOST_ONLY_IP})..."
sudo systemctl disable --now ssh.socket 2>/dev/null || true
sudo systemctl enable ssh.service
printf "ListenAddress %s\nAddressFamily inet\n" "$HOST_ONLY_IP" | sudo tee /etc/ssh/sshd_config.d/99-trapsig.conf >/dev/null
sudo systemctl restart ssh

echo "[3/6] Setting vm.max_map_count=262144 and hostname..."
sudo hostnamectl set-hostname trapsig-central
if grep -q '^127\.0\.1\.1' /etc/hosts; then
  sudo sed -i 's/^127\.0\.1\.1.*/127.0.1.1\ttrapsig-central/' /etc/hosts
else
  echo -e "127.0.1.1\ttrapsig-central" | sudo tee -a /etc/hosts >/dev/null
fi
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-trapsig.conf >/dev/null
sudo sysctl -p /etc/sysctl.d/99-trapsig.conf >/dev/null

echo "[4/6] Detecting current lab IP and configuring auto-update hook..."
sudo mkdir -p /var/lib/trapsig/certs
LAB_IP=$(ip -4 -j addr show dev enp0s3 | python3 -c "import json,sys; d=json.load(sys.stdin); print(next((a['local'] for i in d for a in i.get('addr_info',[]) if not a['local'].startswith('169.254.')), ''))")
echo "${LAB_IP}" | sudo tee /var/lib/trapsig/central_lab_ip >/dev/null

cat <<'EOF' | sudo tee /etc/dhcpcd.exit-hook >/dev/null
if [ "$interface" = "enp0s3" ] && [ -n "${new_ip_address:-}" ]; then
  mkdir -p /var/lib/trapsig
  echo "$new_ip_address" > /var/lib/trapsig/central_lab_ip
fi
EOF

echo "[5/6] Building Central containers and generating internal CA + TLS certs..."
cd "${REPO_DIR}/central"
sudo docker compose build admin-api sensor-api web
sudo docker compose run --rm --no-deps admin-api python3 -c \
  "from pathlib import Path; from certs import ensure_ca_and_server_cert; ensure_ca_and_server_cert(Path('/data/certs'), ['${LAB_IP}'])"
sudo chown 1000:1000 /var/lib/trapsig/certs/central.pkcs8.key
sudo chmod 600 /var/lib/trapsig/certs/central.pkcs8.key

echo "[6/6] Starting Central stack..."
sudo docker compose up -d --force-recreate --remove-orphans
echo "Central setup complete. Dashboard: http://${HOST_ONLY_IP}:3000 (Lab IP: ${LAB_IP})"
