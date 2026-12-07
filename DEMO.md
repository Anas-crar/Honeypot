# TRAPSIG Demonstration Guide

Exact step-by-step commands, **which machine and terminal** to run them in, and how to bring up the dashboard and demonstrate every feature.

---

## Which Terminal Runs What

| Label in this guide | Machine & Terminal |
| --- | --- |
| **Main PC PowerShell** | Windows 11 PowerShell open in `I:\Trapsig` (`cd I:\Trapsig`) |
| **Main PC Browser** | Chrome/Edge on Windows 11 (`http://192.168.56.10:3000`) |
| **Attacker Terminal** | PowerShell on Main PC (`I:\Trapsig`) **or** terminal on your separate Attacker PC (connected to the same hotspot/Wi-Fi) |
| **Sensor SSH** | Only needed if deploying code updates or troubleshooting inside a VM/Pi |

*How the dashboard runs:* You **do not** run `npm run dev` on Windows. The Next.js dashboard, Admin API, Sensor API, and Elasticsearch all run inside `trapsig-central` automatically once started.

---

## Step 1 — Start the Lab & Dashboard (`Main PC PowerShell`)

Run in **Main PC PowerShell** (`I:\Trapsig`):

```powershell
cd I:\Trapsig
.\install\windows\trapsig.ps1 start
.\install\windows\trapsig.ps1 doctor
```

*(Only if deploying new repo changes to Central: run `.\install\windows\trapsig.ps1 install` instead of `start`.)*

Wait ~30 seconds for `trapsig-central` and sensors to boot, and verify in `doctor`:
- `Free RAM meets 2.5 GB target`
- All 4 VMs (`trapsig-central`, `trapsig-vm-a`, `trapsig-vm-b`, `trapsig-vm-c`) listed under `Running VMs`
- Raspberry Pi powered on and connected to the same hotspot/Wi-Fi

**If VMs show `169.254.x.x` after a hotspot restart (`Main PC PowerShell`):**
```powershell
.\install\windows\trapsig.ps1 stop
# Disconnect and reconnect Main PC Wi-Fi, wait 5s, then:
.\install\windows\trapsig.ps1 start
```

---

## Step 2 — Check Sensors & Devices (`Main PC Browser`)

Open **`http://192.168.56.10:3000/honeypots`**:
1. Confirm all 4 sensors (`pi`, `vm-a`, `vm-b`, `vm-c`) show **ONLINE** and **RUNNING**.
2. If any slot is unassigned, click **Apply Demo Set** (`ip-camera` on `pi`, `dvr-recorder` on `vm-a`, `industrial-plc` on `vm-b`, `edge-server` on `vm-c`).

---

## Step 3 — Export / Sync `lab.json` & Run Preflight (`Attacker Terminal`)

### First time (or after Central reinstall):
1. In **Main PC Browser**, open **`http://192.168.56.10:3000/settings`**.
2. Click **Generate Simulator Pack** -> **Download `lab.json`**, and save it as `I:\Trapsig\lab.json` (or copy it onto your Attacker PC).
3. Install the single simulator dependency (needed once for SSH):
   ```powershell
   pip install -r I:\Trapsig\simulator\requirements.txt
   ```

### Before every demo (`Attacker Terminal`):
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json sync
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json preflight
```
Success looks like:
`Confirmed in Central ES: ip-camera, dvr-recorder, industrial-plc, edge-server`

---

## Step 4 — Prepare Clean State for Demo (`Main PC Browser`)

1. Open **`http://192.168.56.10:3000/adaptive-defence`**.
2. Click **Enable Demo Mode** (badge turns amber: `DEMO MODE ON (60s window, explore off)`).
3. Click **Reset to Starting Scores** -> click **Confirm Reset to Starting Scores**. Wait ~3 s until all 4 sensors confirm.
4. *(Optional clean-screen reset)* Open **`http://192.168.56.10:3000/settings`** -> click **Clear Events & Detections** twice to wipe old test rows.

---

## Step 5 — Live Demonstration Walkthrough

### 1. Prove Benign Traffic Has Zero False Alarms
In **Attacker Terminal**:
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json run benign
```
In **Main PC Browser**:
- Open **Live Feed** (`:3000/live-feed`) to show real-time logs arriving within ~5 s.
- Open **Investigate** (`:3000/investigate`) to show `0` medium-or-higher detections raised for benign visits.

### 2. Demonstrate Full Loop (`Before -> Detect -> Adapt -> After`)
In **Attacker Terminal**:
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json demo plc-tamper
```
Or target the IP camera instead:
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json demo camera-takeover
```

Walk the audience through **Main PC Browser** as it runs:
1. **Run 1 (Before):** Modbus reads (`FC3`, `FC1`) and writes (`FC6`, `FC5`) succeed (or camera settings/firmware upload return `200 OK`).
2. **Investigate (`:3000/investigate`):** Click your attacker IP session to show matched YAML rules + verified MITRE IDs (`T0855`, `T0836` or `T1565`, `T1105`) linked to the exact triggering events, along with `engines_agreed`, ML prediction + main contributing features, and Anomaly score (or `Not ready` if models are not loaded).
3. **Adaptive Defence (`:3000/adaptive-defence`):** Show the chosen action (`read_only` for `(manipulation, ot)` / `(manipulation, it)`), estimated scores, and `confirmed on sensor` status.
4. **Run 2 (After):** The terminal comparison table prints side-by-side results: reads still succeed while setpoint writes (`Modbus exception 0x04`) or camera changes (`HTTP 403 Forbidden`) are blocked!

### 3. Show Outcome Rating & Live Learning (~65 s later)
Wait ~65 seconds after Run 2 finishes, then look at **Adaptive Defence** (`:3000/adaptive-defence`):
- The decision's **Outcome / Reward** moves from `pending` to `effective` (`reward=0.94`), and **Current Score** updates while keeping **Starting Score (`documented_simulation`)** separate.

### 4. Additional Attack Scenarios (`Attacker Terminal`)
```powershell
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json run recon
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json run telnet-botnet
python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json run ssh-intrusion
```

---

## Step 6 — Shutting Down All VMs and the Pi After the Demo

Do this **in order** after finishing your demonstration so no VM stays locked and the Pi's SD card is not corrupted:

### 1. Check the Pi's Current Lab IP (before stopping Central)
In **Main PC Browser**, note the `pi` card's **Lab IP** on `http://192.168.56.10:3000/honeypots` (or check `lab.json` with `python I:\Trapsig\simulator\trapsig_sim.py --lab I:\Trapsig\lab.json targets`).

### 2. Shut Down the Raspberry Pi Safely (`Main PC PowerShell`)
```powershell
ssh berry@<PI_LAB_IP> "sudo poweroff"
```
Wait ~10 seconds until the Pi's green activity LED stops blinking and stays off, then you can safely unplug the Pi's power cable.

### 3. Shut Down All Four VMs Cleanly (`Main PC PowerShell`)
```powershell
cd I:\Trapsig
.\install\windows\trapsig.ps1 stop
Start-Sleep -Seconds 15
.\install\windows\trapsig.ps1 status
```
*Success looks like:* The `--- Running ---` section at the bottom of `status` is empty (all four VMs — `trapsig-central`, `trapsig-vm-a`, `trapsig-vm-b`, `trapsig-vm-c` — powered off cleanly without locked sessions). Only turn off your phone hotspot / Wi-Fi **after** `status` shows no VMs running.
