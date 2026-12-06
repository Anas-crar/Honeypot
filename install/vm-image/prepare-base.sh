#!/usr/bin/env bash
set -euo pipefail

# Prepare a clean Debian 13 (trixie) VM before cloning into Central or Sensor VMs.
sudo apt-get update
sudo apt-get install -y ca-certificates curl chrony iptables python3 python3-yaml gnupg

sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL "https://download.docker.com/linux/debian/gpg" -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list >/dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

printf "allow-hotplug enp0s8\niface enp0s8 inet dhcp\n" | sudo tee /etc/network/interfaces.d/enp0s8 >/dev/null
if ! grep -q '^precedence ::ffff:0:0/96  100' /etc/gai.conf 2>/dev/null; then
  echo "precedence ::ffff:0:0/96  100" | sudo tee -a /etc/gai.conf >/dev/null
fi

sudo systemctl disable --now avahi-daemon.socket avahi-daemon.service 2>/dev/null || true

# Clear machine-id and DHCP DUID so clones generate unique identities on first boot.
sudo rm -f /var/lib/dhcpcd/duid /var/lib/dhcpcd/*.lease
sudo truncate -s 0 /etc/machine-id
echo "Base VM prepared. Power off now with: sudo poweroff"
