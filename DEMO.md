# TRAPSIG Demonstration Guide

Exact step-by-step commands, **what to say** to your audience, **where to look** in the Dashboard, and **what to do if something fails**. See [SETUP.md](SETUP.md) for cold installation and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for system architecture.

---

## Which Terminal Runs What

| Label | Machine & Terminal |
| --- | --- |
| **Main PC PowerShell** | Windows 11 PowerShell in `I:\Trapsig` (`cd I:\Trapsig`) |
| **Main PC Browser** | Browser on Main PC at `http://192.168.56.10:3000` (Dashboard + APIs run inside **central VM**, not Windows) |
| **Attacker Terminal** | Terminal on **attacker computer** (or **`trapsig-attacker`** VM — see below) on the same lab Wi-Fi / hotspot |

---

## Optional Separate Attacker VM (`trapsig-attacker`)

Use a dedicated attacker VM instead of running the simulator directly from **Main PC** (`1 CPU`, `768 MB RAM`, one bridged Wi-Fi adapter only — **no Host-Only adapter**, **no Docker**, **no sensor agent**, **no join code**). It is **not** included in `demo-ready` yet.

> [!NOTE]
> **Status:** Static/contract checks and `Test-SafeLabIpv4` are **`tested here`**. Cloning (`nic2=none`), RAM warning prompt, Wi-Fi `scp` transfer + `chmod 600`, Python venv + `paramiko==5.1.0`, `192.168.56.x` negative isolation checks, `sync` / `preflight` / `run benign` / `demo plc-tamper --wait 60`, attacker IP attribution (`10.100.223.28`), and reset + repeat run are **`tested by owner on hardware`**. Graceful shutdown via `trapsig.ps1 stop` and uninstalling inherited `docker0` from `stage0-test` are **`not tested`**.

> [!TIP]
> Because the attacker VM uses DHCP on the lab Wi-Fi, its IP can change when your hotspot changes (for example `10.26.171.28` -> `10.100.223.28`). Re-export `lab.json` from `http://192.168.56.10:3000/settings` after a hotspot subnet change, and pass `-AttackerIp <NEW_IP>` if auto-discovery cannot find it.

### 1. Create & Provision (`Main PC PowerShell`)

Check free RAM first (`trapsig-attacker` needs `768 MB`; the script warns and asks for `YES` if free RAM is below `3328 MB` because **central VM** previously hit a soft lockup under memory/CPU pressure):

```powershell
cd I:\Trapsig
.\install\windows\trapsig.ps1 doctor
.\install\windows\trapsig.ps1 add-attacker
```

**How files transfer without a Host-Only adapter:**
- `add-attacker` discovers `trapsig-attacker`'s bridged lab Wi-Fi IP via MAC/ARP matching (`Get-NetNeighbor`), or prompts you to run `ip -4 addr show` in the VirtualBox console (you can also re-run with `-AttackerIp <IP>`).
- **Main PC** copies only `simulator/` and `lab.json` over the lab Wi-Fi using `scp` to `debian@<ATTACKER_LAB_IP>` (no `192.168.56.x`, token never printed).
- Immediately after copying, the script runs `chmod 600 ~/trapsig-sim/lab.json` (owner-only permissions) and installs Python + `simulator/requirements.txt` inside `~/trapsig-sim/.venv`.
- If SSH is stopped or restricted on `stage0-test`, open the `trapsig-attacker` VirtualBox console, run `sudo systemctl enable --now ssh`, remove `/etc/ssh/sshd_config.d/99-trapsig.conf` if present, and run `sudo systemctl restart ssh`.

### 2. Verify Network Isolation (`trapsig-attacker` via SSH)

```bash
ssh debian@<ATTACKER_LAB_IP>
ip -4 -br addr show
stat -c '%a %U:%G %n' ~/trapsig-sim/lab.json
command -v docker || echo "OK: no docker"
# Every command below must FAIL / time out:
ping -c 1 -W 2 192.168.56.10 || echo "OK: 192.168.56.10 unreachable"
ping -c 1 -W 2 192.168.56.11 || echo "OK: 192.168.56.11 unreachable"
curl -sS --max-time 3 http://192.168.56.10:3000 || echo "OK: dashboard unreachable"
curl -sS --max-time 3 http://192.168.56.10:8000/health || echo "OK: admin API unreachable"
```

Success: only `lo` and `enp0s3` appear (no `192.168.56.x`), `lab.json` mode is `600`, no Docker is installed, and all four `192.168.56.x` checks fail.

### 3. Run Simulator From `trapsig-attacker`

```bash
~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json sync
~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json preflight
~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json run benign
~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json demo plc-tamper --wait 60
```

Confirm detections show `<ATTACKER_LAB_IP>` (not **Main PC**'s IP) on **Main PC Browser** (`http://192.168.56.10:3000/investigate`) or **Main PC PowerShell**:

```powershell
(Invoke-RestMethod "http://192.168.56.10:8000/api/detections?limit=10").detections | Select-Object src_ip, device_id, rule_id, summary
```

### 4. Reset & Repeat (`Main PC` then `trapsig-attacker`)

Because `trapsig-attacker` cannot reach `192.168.56.10`, reset from **Main PC** (Dashboard or PowerShell), wait ~15 s, then re-run `demo plc-tamper --wait 60` on **`trapsig-attacker`**:

```powershell
# On Main PC PowerShell:
$api = "http://192.168.56.10:8000"
(Invoke-RestMethod "$api/api/detections?limit=10").detections | Select-Object src_ip, device_id, rule_id, summary
Invoke-RestMethod -Method POST -Uri "$api/api/data/clear"
Invoke-RestMethod -Method POST -Uri "$api/api/adaptation/reset"
Start-Sleep -Seconds 15
```

```bash
# On trapsig-attacker:
~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json demo plc-tamper --wait 60
```

> `.\install\windows\trapsig.ps1 stop` gracefully shuts down `trapsig-attacker` if it is running, while `start` does not auto-start it to protect Main PC RAM.

---

## Quick Start — One-Command Pre-Demo Check (`Main PC PowerShell`)

Run this before a demo to start the VMs, wait for Central health, run all doctor checks (including central VM root disk `< 85%`), wait for `pi`, `vm-a`, `vm-b`, and `vm-c`, apply the demo set, verify rules/ML/anomaly readiness, run simulator `sync` and `preflight`, and (after your `YES` confirmation) turn Demo Mode ON, clear events/detections, reset adaptation scores, and wait until all sensors clear active policies:

```powershell
cd I:\Trapsig
.\install\windows\trapsig.ps1 demo-ready
```

Notes:
- The script does **not** power on the **Pi** automatically; it prints a prompt and waits for you to power it on.
- SSH uses `ssh -t` so any machine that asks for a `sudo`/SSH password (`debian` on VMs, `berry` on the Pi) prompts interactively; the script prints which machine is asking beforehand.
- Main PC `[WARN]` items (e.g. RAM below 2560 MB or AC sleep timeout) print a fix without blocking `READY`. Only `[FAIL]` gives `NOT READY` (exit code `1`).
- Declining the Step 7 confirmation changes and clears nothing, prints `NOT READY: screen not reset`, and exits with code `1`.
- Running `demo-ready` twice in a row is safe; it never retrains or deletes models and preserves decision history.

The manual steps below remain available if you need to run or troubleshoot a single step.

---

## Step 1 — Start the Lab & Verify Readiness (`Main PC PowerShell`)

```powershell
cd I:\Trapsig
.\install\windows\trapsig.ps1 start
.\install\windows\trapsig.ps1 doctor
```
Power on the **Pi** and wait ~30–40 seconds for Elasticsearch inside **central VM** to become healthy. *(While Elasticsearch initializes, the Dashboard displays an amber startup/retry banner automatically.)*

- **What to say:** *"TRAPSIG runs four realistic decoy devices across separate Linux sensors — three VMs and a Raspberry Pi — managed strictly over a private Host-Only network so management services are invisible from the lab subnet."*

---

## Step 2 — Verify Sensors & Active Devices (`Main PC Browser`)

Open **`http://192.168.56.10:3000/honeypots`**:
1. Confirm `pi`, `vm-a`, `vm-b`, and `vm-c` show **ONLINE**.
2. Click **Apply Demo Set** (`ip-camera` on `pi`, `dvr-recorder` on `vm-a`, `industrial-plc` on `vm-b`, `edge-server` on `vm-c`) if any slot is empty, and wait until all four show **RUNNING**. *(You can also swap in any of the **16 devices**, e.g. `building-controller`, `s7-plc`, `home-router`, or `workstation`.)*

- **What to say:** *"Sixteen IT, OT, and building devices are built in our catalog, and the dashboard lets us dynamically swap which four run on which sensor while enforcing CPU architecture and memory limits."*

---

## Step 3 — Sync Lab IPs & Confirm Telemetry (`Attacker Terminal`)

```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json sync
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json preflight
```
Success shows `[OK]` probes for all 4 running devices and `Confirmed in Central ES: ...`.

---

## Step 4 — Prepare Clean State for Live Demo (`Main PC Browser`)

1. Open **`http://192.168.56.10:3000/adaptive-defence`**.
2. Turn **Demo Mode ON** (`DEMO MODE ON`, 60 s outcome window, greedy exploit mode).
3. Click **Reset to Starting Scores** -> **Confirm Reset to Starting Scores**, and wait ~15 s so every sensor clears active policies (`actions.json`) and per-IP device state.
4. *(Optional clean screen)* Open **`http://192.168.56.10:3000/settings`** -> **Clear Events & Detections** twice.

---

## Step 5 — Live Demonstration Walkthrough

### Part A — Benign Baseline (`0` False Alarms)
In **Attacker Terminal**:
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json run benign
```
Open **Live Feed** (`:3000/live-feed`) and **Investigate** (`:3000/investigate`).
- **What to say:** *"Normal HTTP/status visits arrive in Live Feed within a few seconds, and Investigate raises zero medium-or-higher alerts on legitimate traffic."*

### Part B — Live Attack -> Detection -> Sensor-Confirmed Adaptation (`demo plc-tamper`)
In **Attacker Terminal**:
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json demo plc-tamper --wait 60
```
Walk through **Main PC Browser** as each phase runs:
1. **Before Adaptation (Run 1):** Modbus `FC3`/`FC1` reads and `FC6`/`FC5` setpoint/coil writes succeed (`write accepted`).
2. **Detection (`:3000/investigate`):** Click your attacker IP session to show:
   - **25 YAML Rules (`R01`–`R25`)** with MITRE ATT&CK IDs linked to exact log events,
   - **ML Logistic Regression** classification + top contributing features,
   - **Isolation Forest Anomaly Score** + engine agreement badge (**trained and tested on lab-generated data**).
3. **Adaptation (`:3000/adaptive-defence`):** Central selects `read_only` for `(manipulation, ot)`, displays estimated scores before/after, and waits until **`vm-b` confirms enforcement** via heartbeat.
4. **After Adaptation (Run 2):** Terminal comparison prints **`Changed step(s): 2/5`**: reads (`FC3`, `FC1`) still pass, while unauthorized writes (`FC6`, `FC5`) are rejected with authentic `Modbus exception 0x04`.
5. **Outcome Rating (~65 s later):** Wait 65 seconds and refresh `:3000/adaptive-defence` to show outcome rating (`effective`) and live score update separated from baseline priors.

*(Optional OT/Building showcase)* Assign `building-controller` to `vm-b` in `/honeypots`, run `sync`, and execute `demo building-attack --wait 60` to demonstrate CoAP + Modbus protection!

- **What to say:** *"TRAPSIG never executes attacker payloads or silently drops traffic during the demo — it confirms `read_only` enforcement on the sensor itself, blocks dangerous state changes with authentic device errors, and scores the defence outcome honestly."*

---

## Step 6 — What To Do If Something Fails

| Symptom | Likely Cause | Fix |
| --- | --- | --- |
| Dashboard shows yellow *"Starting Central services"* | Elasticsearch still booting after `start` | Wait 20–30 s; the page refreshes automatically. |
| `sync` or `preflight` fails / VM shows `169.254.x.x` | Hotspot or Wi-Fi restarted | On **Main PC**: `.\install\windows\trapsig.ps1 stop`, reconnect Wi-Fi, wait 5 s, `.\install\windows\trapsig.ps1 start`. |
| `demo` already blocks writes in Run 1 or times out | Previous active policy or open 5-min session | Run **Clear Events & Detections** in `/settings` + **Reset to Starting Scores** in `/adaptive-defence`, wait 15 s, retry with `--wait 60`. |
| `trapsig-central` disk >85% / ES watermark | Old Docker build layers accumulated | On **Main PC**: `ssh -t debian@192.168.56.10 "sudo docker builder prune -af; df -h /"`. |
| **ML / Anomaly** badge says `Not ready` | Model bundle missing in `/var/lib/trapsig/models` | Re-run trainer: `ssh -t debian@192.168.56.10 "sudo docker exec trapsig-admin-api python3 -m detection.train --models-dir /data/models --report-md /data/models/MODEL_REPORT.md --runs-per-class 16 --seed 42"`. Rules still operate continuously in the meantime. |
| `doctor.sh` reports `curl: (77)` | Ran without `sudo` | Re-run with `sudo /opt/trapsig/sensor/doctor.sh`. |

---

## Step 7 — Clean Shutdown After Demo

1. Note Pi's Lab IP on `/honeypots`, then shut down **Pi** safely (**Main PC PowerShell**):
   ```powershell
   ssh berry@<PI_LAB_IP> "sudo poweroff"
   ```
   Wait ~10 s until the Pi's green LED stops blinking before unplugging power.
2. Shut down all four VMs cleanly (**Main PC PowerShell**):
   ```powershell
   .\install\windows\trapsig.ps1 stop
   Start-Sleep -Seconds 15
   .\install\windows\trapsig.ps1 status
   ```
   Wait until `--- Running ---` is empty before turning off the Wi-Fi hotspot or sleeping the laptop.
