# Planned Changes from Previous Prototype (`Draft.pdf`) to TRAPSIG Rebuild

**Purpose:** A structured, honest guide for updating your project report ([Draft.pdf](../Draft.pdf)) with the exact architectural, security, detection, adaptation, and UI changes planned for the **TRAPSIG** rebuild ([BUILD_SPEC.md](BUILD_SPEC.md)).

> **Status & Honesty Note:**
> - **Previous Prototype (`Draft.pdf`):** Two-machine baseline (1 Pi + 1 laptop, 6 static/Cowrie services, rule-based detection, Kibana + Next.js) with its single smoke test (`EXP-2F9572CFF717`) and 301 unit tests.
> - **Already Verified in Rebuild (Stage 0, Dec 6, 2026):** Hardware/network proof on Main PC (VirtualBox `7.2.20`), Raspberry Pi 4B (`aarch64` Debian 13), and Samsung Galaxy S23 FE hotspot ([DECISIONS.md](DECISIONS.md)).
> - **Planned Changes (Stages 1–9):** Defined in [BUILD_SPEC.md](BUILD_SPEC.md); **not yet built or tested** unless explicitly marked as Stage 0 verified.

---

## 1. High-Level Shift: Old System -> Planned TRAPSIG System

| Area | Old System (`Draft.pdf` & `reference/old-project/`) | Planned TRAPSIG System (`BUILD_SPEC.md` Stages 1–9) |
| --- | --- | --- |
| **Deployment Topology** | 1 Raspberry Pi + 1 Fedora laptop (attacker was a QEMU/libvirt NAT VM on the same laptop, hiding true attacker IP) | **Main PC** (Windows 11 + VirtualBox running **1 Central VM** + **3 Sensor VMs**), **1 physical Raspberry Pi 4B**, and a **separate physical Attacker PC** (Fedora) |
| **Active Honeypots & Ports** | 5 containers / 6 logical services running together on one Pi IP using non-standard ports (`8080`, `8081`, `9000`, `2222`, `2223`) | **16 uniform device folders** (`devices/<id>/`); **4 devices run at a time** (1 per sensor) using **standard ports** (`80`, `22`, `23`, `502`, `554`, etc.) on each sensor's own lab IP |
| **Device Realism** | Static responses (non-Cowrie); intermediate repo had hard-coded `admin/admin`, SVG camera image, fixed router IP | `device.yaml` as single source of truth + dashboard overrides; **per-attacker-IP 1-hour fake state** (settings save, PLC writes read back, simulated reboot), real timestamped JPEG camera snapshots, multi-arch (`amd64` + `arm64`) containers |
| **Sensor Control** | Backend ran inbound SSH to Pi (`manage.sh` `start/stop/restart/status`) | **Outbound-only `systemd` sensor agent** polling Central API every 2–3 s; zero inbound management ports exposed on the lab Wi-Fi |
| **Network Isolation** | Hardened containers + restricted SSH key | Dual-NIC VMs (Bridged lab Wi-Fi + Host-Only `192.168.56.0/24` management), locked-down Docker bridge `br-trapsig` + `iptables` (`DOCKER-USER` & `INPUT`) + `--dns 127.0.0.1` *(Stage 0 verified)*, mDNS (`avahi-daemon`) disabled on Pi *(Stage 0 verified)* |
| **ELK & Storage** | Filebeat + Logstash + Elasticsearch + **Kibana (`:5601`)**; ECS-like schema (`trapsig-events-*`) | Filebeat + Logstash + Elasticsearch `8.19.26` (**Kibana removed**, no message broker); versioned flat JSON schema with `policy_action`/`policy_id` and separate system/health index |
| **Sessionization** | 5-minute inactivity timeout per source IP | **60-second** quiet timeout across all 4 active sensors + detection on **open** sessions |
| **Detection** | Rule-based only (`Draft.pdf` §4.5 explicitly had no ML) | **3 combined engines:** 15–25 YAML rules (MITRE ATT&CK mapped) + **Logistic Regression** (supervised, feature-explained) + **Isolation Forest** (unsupervised benign-trained novelty detector) |
| **Adaptive Defence** | None (passive logging and detection only) | **Reinforcement Learning (contextual bandit with Thompson sampling)** choosing valid per-device actions (`observe`, `tarpit`, `deny_auth`, `read_only`, `quarantine`) per attacker IP with sensor confirmation |
| **Attack Simulator** | `attacks.runner.run` + separate Experiments API | `simulator` CLI (`targets`, `list`, `run`, `demo`, `preflight`, `sync`) pulling live targets via token-protected `lab.json` API; `demo` automates attack -> adapt -> re-attack comparison |
| **Dashboard UI** | 8+ Next.js pages + Kibana | **6 focused Next.js pages:** Overview, Live Feed, Investigate, Adaptive Defence, Honeypots, Settings (retaining the dark console visual style) |
| **Configuration & Setup** | Manual `.env` files across services | One-command installers generating secrets/certs automatically + `doctor` health diagnostic on every machine |

---

## 2. Chapter-by-Chapter Guide for Updating `Draft.pdf`

Use this mapping when revising sections of [Draft.pdf](../Draft.pdf) to describe the planned architecture and future enhancements cleanly:

### Chapter 1 (Introduction — Objectives & Scope)
- **Update Scope (`§1.3`):** Expand from a single Raspberry Pi running 6 static/Cowrie services to a **4-sensor fleet** (1 physical Raspberry Pi 4B + 3 VirtualBox Debian 13 Sensor VMs) managed by a **Central VM** on the Main PC, with a separate physical **Attacker PC** on the lab Wi-Fi.
- **Add Core Objective:** Add **closed-loop adaptive deception** (detecting an attack within ~15 s and dynamically applying per-attacker hardening actions such as tarpit, auth lockout, read-only, or quarantine) and **hybrid Rules + ML + Anomaly detection**.
- **Clarify Scope Limits (`BUILD_SPEC.md` §16):** Private lab network only; no public internet exposure, no real malware detonation, no `macvlan`/`ipvlan`, no Kibana or Zeek, and only 4 devices active simultaneously (chosen from the 16-device catalogue).

### Chapter 3 (System Requirements & Architecture)
- **Replace Figure 3.1 (System Architecture Diagram):**
  - Left: Separate physical **Attacker PC** (`simulator` + Nmap) targeting 4 sensors over lab Wi-Fi (`pi`, `vm-a`, `vm-b`, `vm-c`), each running **1 device container** on real standard ports.
  - Center/Right: **Central VM** running `Logstash -> Elasticsearch 8.19.26 -> FastAPI (Detection + RL Adaptation) -> Next.js (6-page Dashboard)` — remove **Kibana** and remove inbound **SSH `manage.sh`** from the runtime control path.
  - Show two network paths: **Host-Only (`192.168.56.0/24`)** for Sensor VMs <-> Central VM and Main PC browser -> Dashboard; **Lab Wi-Fi** for Attacker -> Devices and Pi -> Central ingest/API.
- **Add New Functional Requirements (beyond FR-01–FR-11):**
  - Dynamic device swapping from the **Honeypots** dashboard page (under ~30 s) with centralized `device.yaml` overrides.
  - Outbound-only `systemd` sensor agent polling Central every 2–3 s.
  - Three-engine hybrid detection (YAML rules + Logistic Regression + Isolation Forest) with 60 s cross-device sessions.
  - Thompson-sampling contextual bandit RL hardening (`observe`, `tarpit`, `deny_auth`, `read_only`, `quarantine`) with device-confirmed state and Demo mode.
  - One-command installation and `doctor` diagnostics (no manual `.env` editing).

### Chapter 4 (Datasets & Telemetry Schema)
- **Update Schema (`§4.3`):** Replace the older ECS-nested schema with TRAPSIG's planned versioned flat JSON schema:
  `schema_version, event_id, event_time, received_time, sensor_id, device_id, device_ip, src_ip, src_port, dst_port, transport, protocol, connection_id, event_type, outcome, username, password, command, method, path, user_agent, details, policy_action, policy_id`
  - `event_type` values: `connect, disconnect, auth_attempt, command, http_request, read, write, upload_attempt, download_attempt, error`.
  - Separate system/health index so sensor heartbeats and device swaps never appear as attacks.
- **Update Data Partitioning (`§4.5`):** `Draft.pdf` noted *"no training or test split because it has no machine-learning model."* In the planned rebuild (Stage 6), labeled simulator runs (including varied benign traffic) are **split strictly by whole run** (never by individual event) to train Logistic Regression and Isolation Forest without data leakage, gated by per-class precision, recall, F1, and false-positive checks, and labeled *"trained and tested on lab-generated data"*.

### Chapter 5 & Chapter 6 (System Design & Implementation Plan)
- **16 Planned Devices (`BUILD_SPEC.md` §7):**
  - *Default Demo Set (4):* `ip-camera` (HTTP 80, RTSP 554), `dvr-recorder` (Telnet 23 Cowrie, HTTP 80, RTSP 554), `industrial-plc` (Modbus 502, HTTP 80, FTP 21), `edge-server` (SSH 22 Cowrie, Redis 6379, HTTP 80).
  - *Additional 12 Devices (Stages 7–8):* `home-router`, `iot-gateway`, `s7-plc`, `tank-gauge`, `vfd-drive`, `air-handler`, `building-controller`, `hmi-panel`, `nas`, `office-printer`, `voip-phone`, `workstation`.
  - *Engines:* Cowrie (multi-arch `amd64`/`arm64`) for SSH/Telnet, Conpot `1.0.0` (subject to Stage 7 time-boxed trial) for industrial protocols where suitable, and bounded Python handlers elsewhere.
- **Dashboard Redesign (`§6`):** Simplify from 8+ pages + Kibana to **6 pages**:
  1. **Overview** (key counts, 4 sensor health/device cards, latest detections & adaptations)
  2. **Live Feed** (streaming logs, filters, pause)
  3. **Investigate** (attacker list + unified timeline of events, detections, and decisions)
  4. **Adaptive Defence** (active actions, decision log with reasons/rewards, learned scores, Demo mode badge)
  5. **Honeypots** (4 sensor cards, 16-device catalogue, Run on / Apply demo set / edit settings / start-stop-restart / Add sensor)
  6. **Settings** (Network IP commands, Simulator pack `lab.json` export, Demo mode & reset, detection engines/models, clear data)
- **Container & Host Security Design (`§4.4`):**
  - VirtualBox `7.2.x` VMs on Debian 13 (`trixie`); no Docker Desktop/WSL2 dependency for running the stack.
  - Container network isolation via `br-trapsig` + `iptables` (`DOCKER-USER` & `INPUT`) + `--dns 127.0.0.1`.
  - Per-attacker 1-hour fake state; uploads log filename, size, and SHA-256 without storing/opening payloads.

### Chapter 7 & Chapter 8 (Testing, Stage 0 Verified Facts, & Future Roadmap)
Keep these three categories strictly separated in your report:
1. **Previous v1 Baseline Results (`Draft.pdf` §7–8):** Keep `EXP-2F9572CFF717` (14 events, 1 session, 6 detections, mean ingestion `5.31 s`, P95 `9.52 s`) and 301 unit tests clearly attributed to the v1 prototype.
2. **Stage 0 Hardware Proof Results Completed Today ([DECISIONS.md](DECISIONS.md)):**
   - **Software verified:** VirtualBox `7.2.20`, Debian 13 (`trixie`), Docker CE `29.10.1` (`amd64` + `arm64`), Elasticsearch `8.19.26`, Logstash `8.19.26`.
   - **6-machine lab networking verified:** Main PC (`10.113.137.48`), 4 VMs, and Pi 4B (`10.113.137.88`) connected over Samsung Galaxy S23 FE hotspot + Host-Only (`192.168.56.0/24`).
   - **Real TCP/UDP IP + isolation verified:** Both VM and Pi containers preserved real client IPs on TCP & UDP; `br-trapsig` + `iptables` + `--dns 127.0.0.1` blocked all outbound TCP, raw UDP, DNS, and host probes while keeping replies working.
   - **Management hiding verified:** VM SSH bound to Host-Only; Pi SSH allow-listed with `tcp-reset`; `avahi-daemon` (mDNS `5353`) disabled on Pi; Host-Only test page unreachable from Pi.
   - **Memory verified at idle:** Central VM (`1.43 GiB` ES + `663.8 MiB` Logstash, `1.3 GiB` available), Main PC (`4,465 MB` free with 4 VMs + Elastic + Logstash running), Pi (`264 MiB` used idle).
   - **Known caveats/pending items:** VirtualBox runs in NEM mode with Windows VBS/Memory Integrity left on; hotspot-restart recovery requires powering off all VMs, reconnecting Main PC Wi-Fi, and restarting VMs; physical Fedora attacker-PC checks and offline-only Pi clock sync remain untested (offline-only mode waived by owner).
3. **Planned Target Metrics for Stages 1–9 (Not Yet Tested):**
   - Ingestion latency target: `<= 5 s`
   - Detection latency target: `<= 15 s`
   - Adaptation apply target: `<= 15 s`
   - Device swap time target: `<= 30 s`
   - Pi RAM under simulator load target: `< 1.5 GB` used
   - Main PC free RAM target: `>= 2.5 GB` free with all 4 VMs and dashboard running
