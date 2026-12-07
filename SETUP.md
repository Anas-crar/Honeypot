# TRAPSIG Setup & Operations Guide

Step-by-step cold-start installation and maintenance guide for all TRAPSIG machines. Refer to [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for network topology and [DEMO.md](DEMO.md) for live demonstration steps.

---

## Machine Roles

| Machine Name | Hardware / OS | Role |
| --- | --- | --- |
| **Main PC** | Windows 11 Home (16 GB+ RAM recommended), VirtualBox 7.2.x | Hosts VMs, manages lifecycle (`trapsig.ps1`), opens Dashboard |
| **central VM** (`trapsig-central`) | Debian 12 VM (3 GB RAM, 2 vCPU, Host-Only `192.168.56.10` + Bridged Wi-Fi) | Elasticsearch, Admin API, Sensor API (`:8443`), Next.js Dashboard (`:3000`) |
| **sensor VM A, B, C** (`trapsig-vm-a/b/c`) | Debian 12 VMs (1 GB RAM each, Host-Only `.11/.12/.13` + Bridged Wi-Fi) | Runs 1 isolated device container each (`amd64`) + Filebeat |
| **Pi** (`pi`) | Raspberry Pi 4B / Raspberry Pi OS Lite 64-bit (`arm64`, Wi-Fi) | Runs 1 isolated device container (`arm64`) + Filebeat |
| **attacker computer** | Laptop/VM on the same lab Wi-Fi / hotspot (optional; Main PC or `pi`/`vm-a` can also test) | Runs `trapsig_sim.py` or `nmap` against the sensor lab IPs |

---

## 1. Prerequisites on Main PC (Windows 11 Home)
1. **Do NOT install Docker Desktop, WSL2, or Hyper-V** on the Main PC — they force VirtualBox into slow hypervisor fallback mode.
2. Install **VirtualBox 7.2.x** and ensure at least **60 GB free disk space** on `C:`.
3. Connect **Main PC** to your **dedicated lab Wi-Fi router or phone hotspot** (no internet needed once images are pulled/built) and turn **OFF** Windows AC sleep (`Screen and sleep -> Never when plugged in`) and Wi-Fi power saving.
4. Keep at least **2.5 GB RAM free** before starting all 4 VMs (close browsers/IDEs if tight).
5. Build or import the base Debian VM image `stage0-test` as documented in [install/vm-image/](install/vm-image/).

---

## 2. Fresh Installation

### A. Central VM (**Main PC PowerShell**)
```powershell
cd I:\Trapsig
.\install\windows\trapsig.ps1 doctor
.\install\windows\trapsig.ps1 install
```
Wait for setup to finish. Press `y` if you want VirtualBox to auto-start VMs on Windows sign-in (`N` otherwise). The Dashboard opens at `http://192.168.56.10:3000`.

### B. Three Sensor VMs (**Main PC PowerShell**)
Provision `vm-a`, `vm-b`, and `vm-c`:
```powershell
.\install\windows\trapsig.ps1 add-sensor -AllSensors
```
Then open `http://192.168.56.10:3000/honeypots`, click **Add Sensor** for `vm-a`, `vm-b`, and `vm-c` one at a time, and run each one-line join command inside its Host-Only SSH session (`ssh debian@192.168.56.11`, `.12`, `.13`):
```powershell
ssh -t debian@192.168.56.11 "<paste join command from dashboard>"
ssh -t debian@192.168.56.12 "<paste join command from dashboard>"
ssh -t debian@192.168.56.13 "<paste join command from dashboard>"
```

### C. Raspberry Pi (**Pi** SSH from Main PC)
1. In `http://192.168.56.10:3000/honeypots`, click **Add Sensor (pi)**.
2. Connect the **Pi** to the same Wi-Fi network, find its IP, SSH in (`ssh berry@<PI_IP>`), and paste the one-line join command (it verifies the Central TLS fingerprint before making root changes).

### D. Verify Sensor Isolation & Retrain ML Models
Run `doctor.sh` on each sensor (expected: **9 passed, 0 failed**):
```powershell
ssh -t debian@192.168.56.11 "sudo /opt/trapsig/sensor/doctor.sh"
ssh -t berry@<PI_IP> "sudo /opt/trapsig/sensor/doctor.sh"
```
Train the Stage 6/8 ML Classifier and Isolation Forest Anomaly Detector on **central VM**:
```powershell
ssh -t debian@192.168.56.10 "sudo docker exec trapsig-admin-api python3 -m detection.train --models-dir /data/models --report-md /data/models/MODEL_REPORT.md --runs-per-class 16 --seed 42"
```

---

## 3. Daily Lifecycle Commands (**Main PC PowerShell**)

| Action | Command | Notes |
| --- | --- | --- |
| Start all 4 VMs | `.\install\windows\trapsig.ps1 start` | Headless VM boot (~30s for ES + API) |
| Check RAM, AC, VMs | `.\install\windows\trapsig.ps1 doctor` | Checks free RAM (`>= 2560 MB`), AC sleep, Wi-Fi |
| Update Central code | `.\install\windows\trapsig.ps1 update` | Updates code & rebuilds containers **without** wiping ES data or trained models |
| Backup Central state | `.\install\windows\trapsig.ps1 backup` | Downloads `/var/lib/trapsig` (certs, models, reports) to `I:\Trapsig\backups\` (gitignored) |
| VM running state | `.\install\windows\trapsig.ps1 status` | Lists registered & running VMs |
| Clean VM shutdown | `.\install\windows\trapsig.ps1 stop` | Sends ACPI shutdown to sensor VMs first, then Central VM |
| Full uninstall | `.\install\windows\trapsig.ps1 uninstall -DeleteVMs` | Prompts `DELETE` confirmation before removing VMs |

*Raspberry Pi shutdown:* always power off the Pi cleanly (`ssh berry@<PI_IP> "sudo poweroff"`) and wait ~10s until the green LED stops blinking before unplugging power.

---

## 4. Export Simulator Pack (**Attacker Computer** or **Main PC**)
1. Open `http://192.168.56.10:3000/settings` -> click **Generate Simulator Pack** -> **Download `lab.json`** to `I:\Trapsig\lab.json` (never commit `lab.json`).
2. Install the simulator package requirement once:
   ```powershell
   pip install -r I:\Trapsig\simulator\requirements.txt
   ```

---

## 5. Honest Operational Limits (Spec Section 8.3)
- **Linux kernel fingerprint:** Device containers share the Linux TCP/IP stack; OS-fingerprinting scans can identify a Linux host.
- **VirtualBox Wi-Fi bridging MAC:** Bridging VMs over Wi-Fi causes `vm-a`, `vm-b`, and `vm-c` to share the Main PC's Wi-Fi MAC vendor prefix on the LAN (`AzureWave` / `MediaTek`). The Pi uses a locally administered MAC prefix instead of the Raspberry Pi vendor OUI.
- **Capacity:** Only **4 devices run at once** (one per sensor) out of the **16 built devices**. Swapping devices in `/honeypots` stops the old container cleanly before building/starting the new one.
- **Emulated scope:** Protocol handlers (`S7`, `ATG`, `EtherNet/IP`, `BACnet`, `CoAP`, `MQTT`, `Modbus`, `FTP`, `SIP`, `TFTP`, `DNS`, `SSDP`, `UPnP`, `Raw 9100`, `RDP`, `VNC`, `Cowrie SSH/Telnet`) implement realistic bounded subsets documented in each device's `README.md`.
