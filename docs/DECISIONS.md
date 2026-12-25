# TRAPSIG Decisions

Architectural decisions, spec clarifications, Stage 0 hardware/network proof results, and owner approvals are recorded here.

## Stage 0 Hardware & Network Inventory
- **Main PC:** Windows 11 Home Single Language (Build 26300), AMD Ryzen 7 5800HS, 15,775 MB RAM (~8,554 MB available before VMs), MediaTek Wi-Fi 6 MT7921, free disk: C: 328.8 GB / F: 72.3 GB / I: 133.8 GB.
  - VirtualBox installed: **VirtualBox 7.2.20** (`7.2.20r175154`).
  - Hypervisor status: `Virtualization-based security: Status: Running`; **Memory integrity** = On; **Virtual Machine Platform** = Enabled (WSL vEthernet present); **Windows Hypervisor Platform** = Disabled.
- **Pi:** Raspberry Pi 4 Model B (4 GB RAM, 3.7 GiB usable, 186 MiB used idle), Raspberry Pi OS Lite 64-bit (`aarch64`, Debian GNU/Linux 13 "trixie", kernel `6.18.65+rpt-rpi-v8`).
- **Lab Network:** **Samsung Galaxy S23 FE** phone hotspot (`10.113.137.0/24` during Stage 0).
- **Attacker computer:** Fedora Linux, Python and Nmap installed *(not physically available during Stage 0; attacker-PC checks deferred)*.
- **Repository setup:** Git initialized, `.gitignore` ignores `reference/`, `reference/old-project` cloned for UI reference.

## Pinned Versions Tested in Stage 0
- **VirtualBox:** `7.2.20`
- **Guest OS & Pi OS:** Debian GNU/Linux 13 (`trixie`)
- **Docker Engine:** `29.10.1` (`docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-compose-plugin`) on both `amd64` and `arm64`
- **Elastic Stack:** `8.19.26` (`docker.elastic.co/elasticsearch/elasticsearch:8.19.26`, `docker.elastic.co/logstash/logstash:8.19.26`; `filebeat:8.19.26` verified on `arm64` registry docs)

## Stage 0 Proof Results (Section 15)
All results below are **tested by the owner on hardware** unless explicitly marked **not tested**.

1. **VirtualBox speed (Check 1) — PARTIAL / WARNING:**
   - VirtualBox runs in **NEM ("green turtle" / slow compatibility) mode** (`HM: HMR3Init: Attempting fall back to NEM: AMD-V is not available`) because Windows 11 **Memory integrity** (On) and **Virtual Machine Platform** (Enabled) keep the hypervisor active.
   - Single idle VM booted in `5.608s` (`systemd-analyze`), and 4 VMs + Elasticsearch + Logstash ran smoothly.
   - **Decision:** Keep Memory integrity and Virtual Machine Platform **On** for now; revisit disabling (only with owner approval) if later stages slow down.

2. **Bridged Wi-Fi & 7-machine hotspot connectivity (Check 2) — 6/7 PASS (1 NOT TESTED):**
   - Main PC (`10.113.137.48`), 4 VMs (`stage0-central` `.221`, `stage0-vm-a` `.185`, `stage0-vm-b` `.242`, `stage0-vm-c` `.21`), and Pi (`.88`) all connected simultaneously to the Samsung Galaxy S23 FE hotspot and reached each other over Wi-Fi; all 4 VMs reached each other and Main PC over Host-Only (`192.168.56.0/24`).
   - **IPv6 quirk:** Bridged Wi-Fi VMs timed out reaching Docker Hub over IPv6 (`2606:4700:...`); adding `precedence ::ffff:0:0/96  100` to `/etc/gai.conf` resolved it cleanly.
   - **Not tested:** 7th client (**Fedora attacker computer**) was unavailable during Stage 0 and remains pending.

3. **Container TCP/UDP & real attacker IP (Check 3) — PASS (VM ↔ Pi; Fedora NOT TESTED):**
   - Containers on both `stage0-vm-a` and `Pi` bound to the lab IP (`10.113.137.185` and `.88`) received TCP and UDP across Wi-Fi, logged the real client IP, and replied cleanly.
   - **Not tested:** Re-verification from the physical Fedora attacker computer.

4. **Container outbound & host isolation (Check 4) — PASS:**
   - **Method chosen:** Dedicated Docker bridge network (`br-trapsig`, `172.28.0.0/24`) + `iptables` rules in `DOCKER-USER` and `INPUT` (allow `ESTABLISHED,RELATED`, `DROP` all else from `br-trapsig`) + **`--dns 127.0.0.1`** on container launch.
   - **Critical catch:** Without `--dns 127.0.0.1`, Docker's embedded `127.0.0.11` resolver proxied DNS lookups out via the host daemon, bypassing `br-trapsig` firewall rules. With `--dns 127.0.0.1`, all 8–9 outbound TCP, host-bridge, host-lab, host-only, central, Main PC, internet, raw UDP (`8.8.8.8:53`), and DNS probes were blocked (`TimeoutError` / `gaierror`) on both `stage0-vm-a` and `Pi`, while TCP & UDP replies worked.

5. **Hidden management on lab IP (Check 5) — PASS for SSH (full Nmap scan from Fedora NOT TESTED):**
   - **Sensor VMs:** Disable `ssh.socket` if active; bind `sshd` exclusively to the Host-Only IP via `/etc/ssh/sshd_config.d/` (`ListenAddress <host-only-ip>`). Verified Pi gets `ConnectionRefusedError` on `10.113.137.185:22`.
   - **Pi (`wlan0`):** Allow-list Main PC IP on `wlan0` TCP 22 in `iptables` and `REJECT --reject-with tcp-reset` for everyone else so scanners see `closed` instead of `filtered`. Verified `stage0-vm-a` gets `ConnectionRefusedError` on `10.113.137.88:22` while Main PC keeps SSH access.
   - **Not tested:** Full TCP & UDP Nmap port scan from the Fedora attacker computer.

6. **Host-Only & Central exposure boundaries (Check 6) — PASS (Fedora negative test NOT TESTED):**
   - Main PC (`192.168.56.1`) and `stage0-vm-a` reached Central's Host-Only listener (`192.168.56.102:8000`).
   - Pi reached Central's lab listener (`10.113.137.221:9000`) and failed on `:8000` (refused) and `192.168.56.102:8000` (unreachable).
   - **Not tested:** Confirming Fedora attacker computer cannot reach Host-Only dashboard port.

7. **MAC addresses & broadcast names (Check 7) — PARTIAL (Fedora capture NOT TESTED):**
   - Confirmed via `ip neigh` on Pi that Main PC (`10.113.137.48`) and `stage0-central` (`10.113.137.221`) share the host Wi-Fi MAC (`ec:2e:98:45:7e:bb`).
   - Found and disabled **`avahi-daemon`** (mDNS UDP `5353`) on the Pi; Debian 13 minimal VMs had no mDNS/LLMNR/NetBIOS listeners.
   - **Not tested:** 2-minute packet capture from Fedora after sensor reboot, and reboot persistence check on Pi.

8. **Hotspot restart / IP change recovery (Check 8) — PASS WITH WORKAROUND:**
   - When the Samsung hotspot restarted while VMs were running, Pi and Main PC reconnected to `10.113.137.x`, **but VMs fell back to `169.254.x.x` (IPv4LL)** because VirtualBox's NDIS6 Wi-Fi bridge on `MediaTek Wi-Fi 6 MT7921` stopped passing traffic (`tcpdump` confirmed DHCP Discover left `enp0s3` with zero replies). Guest `dhcpcd -n`, `ifdown`/`ifup`, `setlinkstate1`, `nic1`, `sudo reboot`, and single-VM `poweroff` did not recover while other VMs remained running.
   - **Chosen recovery rule:** Power off **all** VMs, disconnect and reconnect Main PC Wi-Fi, then start VMs (`stage0-central` immediately recovered `10.113.137.221/24`). Include this check/guide in `doctor` and `DEMO.md`.

9. **Offline reboot & offline Pi clock sync (Check 9) — NOT TESTED (waived by owner):**
   - Owner stated proper Wi-Fi/internet will be available for demos and explicitly instructed to disregard the offline/no-internet requirement. `chrony` (`local stratum 10` on Central, client on Pi) remains an optional backup tested only online.

10. **Memory targets (Check 10) — PASS (at idle; Pi under simulator load NOT TESTED yet):**
    - **Central VM (4 GB):** Elasticsearch `8.19.26` (`1.43 GiB`) + Logstash `8.19.26` (`663.8 MiB`) left `1.3 GiB` available (`2.5 GiB` used, `12 KiB` swap).
    - **Main PC (16 GB):** With 4 VMs + Elastic + Logstash running, `Available Physical Memory` measured `2,241 MB` initially, `2,605 MB`, and **`4,465 MB`** (`~4.36 GB`) after host memory settled (target: `>= 2.5 GB` free).
    - **Pi (4 GB):** `264 MiB` used at idle with `stage0-echo` container (target: `< 1.5 GB` under simulator load; load test in Stage 1/2).
    - **Decision:** Keep Logstash (**Option B**) for now, with Logstash removal (`Filebeat -> Elasticsearch`) kept as the documented fallback if memory tightens once FastAPI + Next.js run.

## Stage 1 Architecture & Verification Decisions (Dec 6, 2026)
- **Central Host-Only static IP:** `192.168.56.10/24` on `enp0s8`. `trapsig-web` (`:3000`) and `trapsig-admin-api` (`:8000`) bind strictly to `192.168.56.10`.
- **Sensor API & Logstash isolation:** `trapsig-sensor-api` (`0.0.0.0:8443`, TLS) handles `/api/sensors/join` (one-time expiring code) and `/api/sensors/heartbeat` (bearer token); `trapsig-logstash` (`0.0.0.0:5044`) requires mTLS (`ssl_enabled => true`, `ssl_client_authentication => "required"`).
- **Python 3.13 strict X.509 (`VERIFY_X509_STRICT`):** Internal CA, server, and client certificates generated in `central/api/certs.py` include `SubjectKeyIdentifier` and `AuthorityKeyIdentifier` extensions.
- **Zero-duplicate buffering:** Filebeat `8.19.26` uses `queue.disk` (`512MB`) and Logstash indexes into `trapsig-events-YYYY.MM.dd` with `document_id => "%{event_id}"`.
- **Stage 1 hardware verification (owner-tested on Main PC + Pi 4B):**
  - Central `doctor.sh`: `7 passed, 0 failed`.
  - Pi `doctor.sh`: `9 passed, 0 failed` (including outbound & DNS block checks inside `trapsig-device`).
  - Live HTTP/login visit from Main PC (`10.113.137.48`) to Pi (`10.113.137.88`): `event_time 17:23:44.024855Z` -> `received_time 17:23:47.268Z` (`~3.24 s`).
  - Offline Logstash buffering (`/offline-test-1..3`): 3/3 delivered after restart with zero duplicates (`_id == event_id`).
  - Unauthenticated rejection: Logstash `:5044` raised `TLSV13_ALERT_CERTIFICATE_REQUIRED`; Sensor API `:8443` returned `401 Unauthorized`; `:3000` and `:8000` refused from Pi.
  - **Not tested:** Live visit from the physical Fedora attacker PC (deferred per owner instruction).

## Stage 2 Realism, `devices/_template`, and Hardware Decisions (Dec 7, 2026)
- **Sensor VMs (`trapsig-vm-a`, `-b`, `-c`):** Provisioned via `trapsig.ps1 add-sensor -SensorId <id>` cloning `stage0-test` (1024 MB RAM, 1 vCPU) with static Host-Only IPs (`192.168.56.11`–`.13`) and `sshd` bound exclusively to the Host-Only IP.
- **Pi Wi-Fi MAC Masking:** Because Pi 4B uses `NetworkManager` (`wlan0`), `join.sh` generates a persistent random locally administered MAC (`02:xx:xx:xx:xx:xx`) in `/etc/trapsig/wifi_mac` and writes `/etc/NetworkManager/conf.d/99-trapsig-mac.conf` (confirmed on hardware: `02:be:77:dc:a1:c4`).
- **Hostname & Reboot Isolation Fixes:** Debian 13 sensor VMs use `dhcpcd` rather than `dhclient`, so `sensor/agent.py` checks `NetworkManager` / `dhcpcd` / `dhclient` before renewing DHCP hostname. `sensor.json` also persists `central_ip` and `main_pc_ip` so `agent.py` restores `/etc/hosts` and `DOCKER-USER` / `INPUT` iptables isolation rules immediately on boot. `join.sh` detects `MAIN_PC_IP` via `ss` when `sudo` clears `$SSH_CONNECTION`.
- **Stage 2 verification status:**
  - **Tested here:** `ip-camera` full realism suite (`3 passed`: dynamic Pillow JPEG timestamp, per-IP fake settings + `503` reboot isolation, SHA-256 firmware upload logging without disk writes, live settings reload across HTTP + RTSP, malformed/oversized resilience, zero forbidden tells), `devices/_template` (`1 passed`), `central/api` + system suite (`5 passed` including `POST /api/sensors/{id}/settings` and `GET /api/devices`), `tsc` + `next build`.
  - **Tested by owner on hardware:** `trapsig-vm-a` joined (`amd64`), `pi` (`arm64`) rebooted with `02:be:77:dc:a1:c4` MAC and `kv240-cam` hostname, both passing `doctor.sh` (`9 passed, 0 failed`), and cross-scans (`nmap -p- -T4` + `nmap -sV -sC`) saved in `devices/ip-camera/nmap.txt` (`vm-a` showed only `80/tcp` and `554/tcp` open; Pi `iptables -L INPUT` verified `ACCEPT 10.113.137.48 dpt:22` + `REJECT 0.0.0.0/0 dpt:22`).
  - **Not tested on hardware yet:** Interactive dashboard Settings override (`operator`/`testpass99`) on `vm-a`, browser walkthrough of `/settings` `/network` `/system/upload` `/system/reboot`, post-fix `nmap -p 22` re-scan of Pi (`10.113.137.120`), and Fedora attacker-PC scans (deferred).
  - **Owner approval:** Owner approved Stage 2 (`"and yes i approve stage 2"`).

## Stage 3 Demo Set, 3 Sensor VMs, and Section 14 Targets (Dec 7, 2026)
- **Shared Foundation (`devices/_shared/`):** Extracted schema `1.0` `EventLogger`, `ConnectionLimiter`, bounded `TTLStateStore`, HTTP helpers, and `cowrie_bridge.py` (`sensor_app.py` packages `_shared/` into every `{device_id}.tar.gz` bundle).
- **Cowrie Packaging Decision:** `cowrie/cowrie:3.1.2` Docker Hub image is distroless (no `/bin/sh`); switched `dvr-recorder` and `edge-server` to `python:3.13-slim` + pinned PyPI **`cowrie==3.1.3`** (`BSD-3-Clause`, `cryptography==50.0.1`), running non-root UID `1000` with runtime config/keys/downloads written inside `/tmp/cowrie` (`--read-only` rootfs compatible).
- **FTP Port Policy (`industrial-plc`):** Owner approved exposing only listed port `21/tcp` (without dynamic passive data ports) so Nmap scans match `device.yaml` (`21`, `80`, `502`) strictly.
- **Stage 3 Hardware Verification (Dec 7, 2026):**
  - All 4 sensors ran the full demo set simultaneously (`online: true`, `device_status: running`): `pi` (`10.113.137.120`, `ip-camera`), `vm-a` (`10.113.137.113`, `dvr-recorder`), `vm-b` (`10.113.137.238`, `industrial-plc`), `vm-c` (`10.113.137.201`, `edge-server`).
  - Live probes verified all 9 protocol ports (`80/554/23`, `80/21/502`, `80/6379/22`) and delivered telemetry from all 4 sensors to Central Elasticsearch.
  - Full TCP Nmap scan verified on `vm-b` (`21`, `80`, `502` open, `65532` closed).
- **Section 14 Resource Measurements:**
  - **Pi:** `333`–`342 MB` used out of `3,795 MB` (`free -m`: `333 MB` used) — **PASS** (target `< 1.5 GB` used; under simulator load pending Stage 4).
  - **Sensor VMs (`vm-a`, `vm-b`, `vm-c`):** `454`–`528 MB` used out of `967 MB` each.
  - **Main PC (16 GB laptop, 4 VMs running):** `FreePhysicalMemory` = **`697 MB`** (`trapsig.ps1 doctor`) / `Available MBytes` = **`1,710 MB`** (`Get-Counter '\Memory\Available MBytes'`) while browser + dev CLI were open — **BELOW 2,560 MB target** (`Section 14`: stop and ask owner whether to drop Logstash + shrink Central VM from 4 GB -> 3 GB, or re-test without dev IDE open).

## Stage 4 Direct Ingest, Rules Detection, and Simulator Decisions (Dec 7, 2026)
- **Section 14 Logstash Cut (Owner-Approved):** Cut `logstash` from `central/docker-compose.yml` and shrunk `trapsig-central` VM RAM from `4096 MB` to `3072 MB`.
  - Filebeat `8.19.26` ships directly to `https://central.trapsig.internal:8443/_bulk` (`output.elasticsearch`, `compression_level: 0`, Bearer `<sensor_id>:<token>` auth, disk queue `512MB`).
  - `central/api/sensor_app.py` implements `GET /`, `GET /_license` (required by Filebeat `eslegclient`), and `POST /_bulk` with `received_time` stamping, `event_id` dedup, and `trapsig-dead-letter-*` routing.
  - Existing sensors auto-migrate off `:5044` via `ensure_filebeat_direct_ingest` in `sensor/agent.py`.
- **Detection Architecture (`central/api/detection/`):**
  - Sessions cluster events per `src_ip` across all devices with configurable `session_quiet_seconds` (default `60` s) and evaluate **open** sessions immediately.
  - 20 declarative YAML rules (`R01`–`R20`) under `central/api/detection/rules/` using `attack.mitre.org`-verified IDs (`T1046`, `T1595`, `T1110`, `T1078`, `T1565`, `T1105`, `T1529`, `T1059`, `T1082`, `T1083`, `T0801`, `T0855`, `T0836`), matching actual schema v1.0 events (`write`/`command`/`auth_attempt`/`read`/`upload_attempt`/`download_attempt`).
  - Rules run continuously without ML models; Dashboard `Investigate` and `Settings` display `ML Classifier` and `Anomaly Detector` as `not ready` until Stage 6.
- **Stage 4 Verification Status:**
  - **Tested locally here:** 46 Python unit/API/simulator/device tests (`36` core + `1` `_template` + `3` `ip-camera` + `2` `dvr-recorder` + `2` `industrial-plc` + `2` `edge-server`), `compileall`, and `tsc` + `next build` (`7` routes). Includes match & non-match test cases for every rule (`R01`–`R20`), private-IP simulator guard, and `tail_cowrie_json_file` regression test.
  - **Tested by owner on hardware:** `trapsig-central` rebuilt at `memory=3072` with Logstash removed; all 4 sensors migrated to `:8443`; `simulator sync` + `preflight` confirmed live telemetry from all 4 running devices (`ip-camera`, `dvr-recorder`, `industrial-plc`, `edge-server`); `POST /api/data/clear` verified returning `status: cleared`; scenarios `recon` (`27/27`), `camera-takeover` (`7/7`), `ssh-intrusion` (`7/7`), `plc-tamper` (`5/5`), and `benign` (`3/3`) executed and raised detections across HTTP/RTSP/Modbus/FTP/Redis (`R01`–`R10`, `R15`–`R19`). Main PC `doctor` reported `Free RAM: 2449 MB` (`2/2` initial / `956 MB` during `install` build) with IDE + browser + all 4 VMs running; owner instructed to proceed (`"do not worry about the ram the laptops working fine"`).
  - **Deferred / tested locally only per owner instruction (`"i am ok with it lets start with stage 5"`):** Sensor container rebuild on `vm-a`/`vm-c` for `tail_cowrie_json_file` (`R12`–`R14` live Telnet/SSH log tailing) and isolated post-drain `benign` rerun. Will be picked up during Stage 5 end-to-end hardware verification (`demo-1`).

## Stage 5 Adaptive Defence & `demo-1` Milestone Decisions (Dec 7, 2026)
- **Reward Formula & Contextual Bandit:** Defined bounded reward (`docs/REWARD_FORMULA.md`) and Thompson Sampling Beta bandit (`central/api/adaptation/bandit.py`) over `(stage, area)` contexts (`recon|credentials|intrusion|manipulation` × `it|ot`) and actions (`observe`, `tarpit`, `deny_auth`, `read_only`, `quarantine`).
  - Vanished attackers (`0` follow-up events in the outcome window) score `inconclusive` (`reward = None`) and never increase action scores.
  - Per-IP updates capped at `2` per `(src_ip, context, action)`; baseline simulation scores stay cleanly separated from live observations.
  - Pre-reset events (`last_seen <= last_reset_at`) do not re-trigger adaptations after **Reset to Starting Scores** while raw events and decision history remain preserved.
- **Heartbeat Policy Sync & Directory Bind Mount:** Actions are delivered and confirmed via `POST /api/sensors/heartbeat`, expire locally via `expires_at` if Central disconnects, and clear automatically on device swap or reset.
  - **Linux Docker bind-mount catch:** Replacing `/var/lib/trapsig/actions.json` with `os.replace` left running containers bound to the old inode; changed `sensor/agent.py` to mount the `/var/lib/trapsig/policy` directory (`/app/policy:ro`, `TRAPSIG_ACTIONS_FILE=/app/policy/actions.json`) so atomic policy updates take effect immediately inside running containers.
  - **`simulator demo` multi-sensor confirmation wait:** Updated `run_demo` to wait for the target device's sensor (`required_sensor`) / all `target_sensors` before launching Run 2.
- **Stage 5 Verification Status:**
  - **Tested locally here:** 54 Python tests + `compileall` + `tsc` / `next build` (`7` routes), followed by `11` regression tests covering directory-mount policy sync, `demo` wait/comparison, and heartbeat confirmation/reset/pre-reset guards.
  - **Tested by owner on hardware (`demo-1`):**
    - `trapsig-central` and all 4 sensors (`pi`, `vm-a`, `vm-b`, `vm-c`) rebuilt & restarted; Main PC `doctor` measured **`Free RAM: 3334 MB`** (`[PASS] Free RAM meets 2.5 GB target`).
    - **`demo plc-tamper` passed 3× in a row from a reset state:** on every run, Run 1 accepted Modbus `FC6` setpoint & `FC5` coil writes -> Central selected `read_only` (`manipulation|ot`) and waited for `vm-b` sensor confirmation -> Run 2 kept `FC3`/`FC1` reads `OK` while blocking `FC6`/`FC5` writes with `Modbus exception 0x04` (`Changed step(s): 2/5`).
  - **Not tested directly in this checkpoint:** Interactive laptop-width UI screenshot review of `Adaptive Defence` / `Investigate`, and live 60 s outcome-window score increment after `demo` completion (reward update logic tested locally via unit tests).

## Stage 6 ML & Anomaly Detection Decisions (Dec 7, 2026)
- **Pinned ML Stack:** `scikit-learn==1.9.1`, `numpy==2.5.5`, `scipy==1.18.1`, `joblib==1.6.0` (recorded in `docs/THIRD_PARTY.md`).
- **Model Storage & Caching:** Trained bundles (`ml_classifier.joblib`, `anomaly_detector.joblib`, `evaluation_report.json`) live in `/var/lib/trapsig/models` on Central VM (`/data/models` inside `admin-api` and `sensor-api` via `TRAPSIG_MODELS_DIR`). `combine.py` uses an `(mtime_ns, size)` cache + vectorized batch scoring (`n_estimators=50` for `IsolationForest`) so repeated heartbeats/polls avoid disk unpickling overhead while detecting model removal or replacement immediately.
- **Zero-Variance Benign Envelope Check:** `IsolationForest` ignores features whose benign training variance is `0`; `score_session_anomaly` pairs `IsolationForest` with a benign-only `[min, max]` envelope check learned strictly from benign training runs, emitting only a low-severity `"unusual behaviour"` (`stage: "unusual"`) detection when triggered alone.
- **Closed-Session Adaptation Guard:** `store.py` (`evaluate_adaptations`) skips already-decided `(session_id, stage)` pairs and closed sessions older than `300s` so expired actions do not re-trigger repeatedly on historical sessions, and serializes/debounces `ElasticsearchStore` evaluations (`request_timeout=30`).
- **Central VM Disk Watermark Catch:** Repeated Docker rebuilds pushed `trapsig-central` `/dev/sda1` (`9.2 GB`) to `92%` (`767 MB` free), triggering Elasticsearch's `90%` disk watermark. Pruning unused Docker build cache (`docker builder prune -af`) reduced disk usage to `74%` (`2.3 GB` free).
- **Stage 6 Verification Status:**
  - **Tested locally here:** `33 passed` (`central/api/detection` + `central/api/adaptation`: 24 rule/session tests, 6 Stage 6 ML/anomaly/whole-run-split/gate/fallback tests, 3 bandit tests), `14 passed` (`central/api/tests` + `simulator` + `tests/test_stage1.py`), `compileall` clean, `tsc` + `next build` (`7` routes).
  - **Tested by owner on hardware:**
    - `python -m detection.train` on `trapsig-central`: promoted `ml-20261207-071818` + `anom-20261207-071818` across `96` lab-generated runs (`72` train / `24` test, `648` events, `zero_run_leakage=True`, `Macro F1: 1.0000`, ML & Anomaly benign FPR `0/8`).
    - Browser screenshots verified on **Overview** (`4 / 4` sensors online, `Rules + ML + Anomaly`), **Investigate** (ML prediction, main features, Anomaly score, `RULES + ML + ANOMALY` agreement badges), and **Settings** (per-class evaluation metrics table and `"trained and tested on lab-generated data"` notice).
    - Model-removal fallback verified on `trapsig-central`: moving `/var/lib/trapsig/models` aside switched `/api/detection/status` to `ml: not_ready` while `rules` remained `active` (`82` detections); restoring `/var/lib/trapsig/models` restored `ml: active`.
    - `demo-1` regression check passed: `sync` (`4` running targets), `preflight` (`4/4` confirmed in Central ES), `run benign` (`3/3`), and `demo plc-tamper` (`Decision: read_only | Changed step(s): 2/5`).
  - **Not tested on hardware:** Live attacker-PC `trapsig_sim.py collect --manifest` run against Elasticsearch (simulator collection helper added; trainer verified with `lab_scenario_generator` data).

## Stage 7 Conpot 1.0.0 Trial Assessment (Dec 7, 2026)
- Evaluated `mushorg/conpot` `1.0.0` (`pyproject.toml`, Docker Hub `honeynet/conpot`, and release notes) against Section 7.1 criteria:
  - **Runtime & packaging fail:** `conpot 1.0.0` sets `requires-python = ">=3.14"` (our device runtime is `python:3.13-slim`), pulls an unpinned git dependency (`fs @ git+https://github.com/ihaveamac/pyfilesystem2.git@...`) plus 20+ heavy protocol stacks, and `honeynet/conpot` prebuilt Docker Hub tags are `linux/amd64`-only (no `arm64` image for Pi).
  - **TRAPSIG integration fail:** Conpot (`GPL-2.0-only`) does not support `effective_settings.yaml` hot-reload, our schema `1.0` JSONL log format, 1-hour per-IP fake state, or Stage 5 per-IP adaptation policies (`tarpit`, `deny_auth`, `read_only`, `quarantine`, `reset_nonce`), and ships real Siemens `S7-300` template strings.
- **Decision (owner-approved):** Skip a live Conpot container build and implement all 6 Stage 7 devices (`s7-plc`, `tank-gauge`, `vfd-drive`, `air-handler`, `building-controller`, `hmi-panel`) on TRAPSIG's `python:3.13-slim` `_template` + `_shared/` foundation (`amd64` + `arm64`, non-root `--read-only`, small bounded asyncio protocol handlers).
- **Stage 7 Protocol & Realism Catch:** Hardware Nmap (`enip-info`) against `vfd-drive` showed 2 extra zero bytes shifting the CIP `ListIdentity` item fields; fixed in `devices/vfd-drive/service/app.py`, verified in unit test (`devices/vfd-drive/tests/test_vfd_drive.py`), and re-verified via Nmap on Pi (`AC Drive Device (2)`, `Kestrel Drives KD-V500`, `deviceIp: 10.113.137.120`).
- **Stage 7 Verification Status:**
  - **Tested locally here:** `37 passed` (`central/api/detection` with `R01`–`R24`, `central/api/adaptation`), `16 passed` (`central/api/tests` + `simulator` including `building-attack` + `tests/test_stage1.py`), separate per-device suites for all 11 device folders (`_template`: 1, `ip-camera`: 4, `dvr-recorder`: 2, `industrial-plc`: 3, `edge-server`: 2, `s7-plc`: 1, `tank-gauge`: 1, `vfd-drive`: 1, `air-handler`: 1, `building-controller`: 1, `hmi-panel`: 1), and `compileall` clean (`71` total passed, `0` failed, `0` skipped).
  - **Tested by owner on hardware (with pasted output):**
    - `trapsig-central` rebuilt (`74%` root disk used); `sudo /opt/trapsig/sensor/doctor.sh` passed **9/9** (`0` failed, outbound & DNS isolation confirmed) on both `vm-b` (`192.168.56.12`) and `pi` (`10.113.137.120`).
    - `s7-plc`: `running` + `preflight` + Central ES confirmed on both `pi` (`arm64`) and `vm-a` (`amd64`); Nmap saved in `devices/s7-plc/nmap.txt` (`80/tcp`, `102/tcp`, `161/udp`).
    - `tank-gauge`: `running` + `preflight` + Central ES confirmed on `vm-a`/`vm-b` (`amd64`); Nmap saved in `devices/tank-gauge/nmap.txt` (`80/tcp`, `10001/tcp`).
    - `vfd-drive`: `running` + `preflight` + Central ES confirmed on `vm-b` (`amd64`) and `pi` (`arm64`); fixed Nmap saved in `devices/vfd-drive/nmap.txt` (`80/tcp`, `44818/tcp`).
    - `air-handler`: `running` + `preflight` + Central ES confirmed on `pi` (`arm64`) and `vm-c` (`amd64`); TCP Nmap saved in `devices/air-handler/nmap.txt` (`80/tcp`).
    - `building-controller`: `running` + `preflight` + Central ES confirmed on `pi` (`arm64`) and `vm-b` (`amd64`), plus `demo building-attack` passed on `vm-b` (`read_only` confirmed, Modbus FC6 + CoAP PUT blocked, `Changed step(s): 2/5`).
    - `hmi-panel`: `running` + `preflight` + Central ES confirmed on `vm-c` (`amd64`); Nmap saved in `devices/hmi-panel/nmap.txt` (`80/tcp`, `5900/tcp`).
  - **Not pasted / deferred by owner (`"everything checks fine les go with stage 8"`):** Pi (`arm64`) runs of `tank-gauge` and `hmi-panel`, UDP `47808` Nmap output on `air-handler`, Nmap output for `building-controller`, and a clean `demo plc-tamper --wait 60` pass after clearing open session state (note: an earlier `demo plc-tamper` run showed `vm-b` enforcing `read_only` `Modbus exception 0x04` on the follow-up probe, though the `--wait` poll timed out). No separate attacker computer is provisioned yet, so Nmap scans were run between `pi` and `vm-a`.

## Stage 8 Remaining Devices & Retrained Models Decisions (Dec 7, 2026)
- **Shared Protocol Helpers (`devices/_shared/protocols.py`):** Added reusable bounded handlers & codecs shared by 2+ devices (`serve_ftp_client` for `nas` and `office-printer`, `serve_vnc_auth_client` for `workstation` and `hmi-panel`, `parse_snmp`/`build_snmp_response` for `office-printer` and `s7-plc`, `parse_coap`/`build_coap`/`modbus_exception` for `iot-gateway` and `building-controller`), plus extended `HTTP_WRITE_PATHS` in `devices/_shared/action_policy.py` for `/wireless`, `/dns`, `/nodes`, `/shares`, `/files`, `/jobs`, `/sip`, `/directory`.
- **6 Remaining Devices Implemented (`python:3.13-slim`, UID 1000, `amd64` + `arm64`, `--read-only`):**
  - `home-router` (`VantaLink Systems VR-840AX`: `80/tcp` HTTP, `53/udp` & `53/tcp` local non-forwarding DNS, `1900/udp` SSDP, `49152/tcp` UPnP IGD XML & SOAP)
  - `iot-gateway` (`Canopy Edge Systems CE-GW90`: `80/tcp` HTTP, `1883/tcp` MQTT 3.1.1, `502/tcp` Modbus TCP, `5683/udp` CoAP)
  - `nas` (`Ironvault Storage IV-420R`: `21/tcp` FTP, `80/tcp` HTTP shares & virtual files)
  - `office-printer` (`Quillmark Imaging QM-M550dn`: `161/udp` SNMP printer MIB, `80/tcp` HTTP, `21/tcp` FTP, `9100/tcp` raw PJL/JetDirect)
  - `voip-phone` (`Clearline Telecom CL-410P`: `5060/udp` SIP/2.0, `69/udp` bounded read-only TFTP provisioning config, `80/tcp` HTTP)
  - `workstation` (`Bramble Compute BC-WS50`: `22/tcp` Cowrie SSH per Section 8.1, `3389/tcp` RDP X.224 auth-probe capture only, `5900/tcp` VNC auth-capture only; no remote desktop or HTTP port)
- **Non-HTTP Preflight Support:** Updated `run_preflight` (`simulator/scenarios.py`) and `check_preflight_marker` (`central/api/store.py`) so devices without port 80 (`workstation`) confirm ES telemetry via RDP `Cookie: mstshash=<marker>` probes.
- **Rules & Retraining (`R25` + `central/api/detection/train.py`):** Added `R25_network_service_tamper.yaml` (`25` rules total within the 15–25 spec range) and expanded `DEVICE_META` + balanced per-stage lab run generation in `train.py` across all 16 devices.
- **Stage 8 Verification Status:**
  - **Tested locally here:** `38 passed` (`central/api/detection` covering `R01`–`R25` & 16-device trainer, `central/api/adaptation`), `17 passed` (`central/api/tests` including 16-device catalog check, `simulator/tests` including non-HTTP `workstation` RDP preflight & `building-attack`, `tests/test_stage1.py`), separate per-device suites across all 17 folders (`_template` + all 16 devices = `24` tests), and `compileall` clean (`79` total passed, `0` failed, `0` skipped).
  - **Tested by owner on hardware (with pasted output):**
    - `trapsig-central` rebuilt; `python3 -m detection.train` on `trapsig-admin-api` promoted **`ml-20261207-094825`** & **`anom-20261207-094825`** (`96` lab runs, `633` events, `zero_run_leakage=True`, `Macro F1: 1.0000`, ML benign FPR `0/8`, Anomaly benign FPR `0/8`, attack anomaly rate `1.0000`).
    - `home-router` (`pi` `arm64` + `vm-a` `amd64`) and `voip-phone` (`pi` `arm64` + `vm-b` `amd64`) passed `running`, `preflight`, Central ES ingest, and Nmap (`devices/home-router/nmap.txt`, `devices/voip-phone/nmap.txt`).
    - `iot-gateway` (`vm-a`), `nas` (`vm-b`), `office-printer` (`vm-c`), and `workstation` (`vm-c`, `RDP 19B`) passed `running`, `preflight`, Central ES ingest, and Nmap on `amd64` Sensor VMs (`devices/*/nmap.txt` saved).
    - `sudo /opt/trapsig/sensor/doctor.sh` passed **9/9** (`0` failed, outbound & DNS isolation confirmed) on both `vm-c` (`192.168.56.13`) and `pi` (`10.113.137.120`).
    - `demo-1` (`Apply Demo Set` + clear/reset + `demo plc-tamper --wait 60`) passed cleanly (`Confirmed adaptation: action=read_only`, `Changed step(s): 2/5`).
  - **Not tested on `pi` (`arm64`) / deferred by owner (`"lets strt with stage 9"`):** Assigning `iot-gateway`, `nas`, `office-printer`, and `workstation` onto `pi` (`arm64`) for live `preflight` (cross-architecture Pi builds deferred by owner; all `device.yaml` declare `amd64` + `arm64`).

## Stage 9 Hardening, Lifecycle, Security Audit & Docs Decisions (Dec 7, 2026)
- **Dashboard Startup & Failure Handling:** Added `ApiBanner` (`central/web/src/components/ApiBanner.tsx`) across Overview, Live Feed, Investigate, Adaptive Defence, and Honeypots so cold-boot Elasticsearch warm-up shows a clear retrying notice instead of a harsh API error; added `is_ready()` ping check to `central/api/store.py` + `/health` (`elasticsearch_ready`) and expanded the Live Feed protocol filter dropdown to include all 22 protocols across all 16 devices.
- **`trapsig.ps1` Lifecycle Completeness:** Added `update` (non-destructive sync + rebuild preserving `/var/lib/trapsig` and ES volumes) and `backup` (local gitignored `/var/lib/trapsig` archive under `backups/`) sharing `Sync-RepoToCentral`.
- **Automated Security & Hygiene Suite (`tests/test_security_stage9.py`):** Verifies all 16 devices' standard layout, UID 1000 non-root Dockerfiles, limits, and zero attacker-facing tells; checks Host-Only/loopback bindings in `central/docker-compose.yml` and `--dns 127.0.0.1` / `--cap-drop ALL` / `--read-only` flags in `sensor/agent.py`; verifies zero tracked keys/`lab.json`; and verifies HTML XSS escaping in `render_html`.
- **Operational Docs:** Created [SETUP.md](../SETUP.md), [docs/ARCHITECTURE.md](ARCHITECTURE.md) (Mermaid + boundary summary), and expanded [DEMO.md](../DEMO.md) with live audience narration (*What to Say*) and failure recovery (*What to Do If Something Fails*).
- **Stage 9 Verification Status:**
  - **Tested locally here:** `npx tsc --noEmit` + `npm run build` (`7` routes), `compileall` clean, `38 passed` (`detection` + `adaptation`), `21 passed` (`central/api/tests` + `simulator/tests` + `tests/test_security_stage9.py` + `tests/test_stage1.py`), and `24 passed` across all 17 per-device suites (`83` total passed, `0` failed, `0` skipped).
  - **Not tested on hardware (skipped per owner instruction `"dont run number 5 feature"`):** Fresh install walkthrough from `SETUP.md`, post-reboot offline end-to-end demo across **Main PC**, **central VM**, **sensor VM A/B/C**, and **Pi**, and `final` git tag (deferred until owner elects to run offline hardware sign-off).

## Post-Stage-9 `demo-ready` & Hardware Recovery Decisions (Dec 23, 2026)
- **Script Fixes & `demo-ready` Action:** Fixed `function function Sync-RepoToCentral`, missing `function` on `Require-VBox`, and duplicate `Sync-RepoToCentral` in `install/windows/trapsig.ps1`, added `tests/test_trapsig_ps1.py` (PowerShell `Parser::ParseFile` AST checks + negative bug-detection test), and added `.\install\windows\trapsig.ps1 demo-ready` (Steps 1–7, `ssh -t` interactive sudo prompts without assuming passwordless sudo, `[WARN]` non-blocking, Step 7 confirmation returning `NOT READY: screen not reset` and exit `1` on decline).
- **Option A for Pre-Stage-9 `admin-api` `/health`:** Running `trapsig-admin-api` on **central VM** is still the pre-Stage-9 image, so `/health` omits `elasticsearch_ready`. To avoid a risky Docker rebuild on NEM with tight disk space, owner approved Option A: Step 1 logs `[WARN]` when `elasticsearch_ready` is absent and relies on Step 2's `central/doctor.sh` (`127.0.0.1:9200/_cluster/health`) for the pass/fail Elasticsearch check. Step 7 also handles `ElasticsearchStore.clear_telemetry_data()` returning `{"status": "cleared"}`.
- **Network & Sensor Recovery:**
  - Hotspot subnet changed from `10.113.137.x` to `10.26.171.x` (**Main PC** `10.26.171.48`, **central VM** `10.26.171.47`, **Pi** `10.26.171.88`, **vm-a** `.113`, **vm-b** `.238`, **vm-c** `.201`).
  - Updated `central_ip` in `/etc/trapsig/sensor.json` and `/etc/hosts` on `vm-a`, `vm-b`, and `vm-c` from `10.113.137.47` to Host-Only **`192.168.56.10`** so Wi-Fi subnet changes no longer break sensor VMs.
  - Confirmed `/var/lib/trapsig/central_lab_ip` was already `10.26.171.47` and re-exported `I:\Trapsig\lab.json`.
  - **Pi OS Reinstall:** Owner reinstalled Raspberry Pi OS (`trixie`, `arm64`) and installed Debian's **`docker.io 26.1.5+dfsg1`** (note: differs from Stage 0's `docker-ce 29.10.1`) plus `filebeat 8.19.26` via **Add sensor**. Rejoined cleanly on `10.26.171.88` with `central_ip=10.26.171.47` and `9/9` doctor checks.
  - **Central VM Disk & NEM Lockup:** `docker builder prune -af` reclaimed `1.838 GB`, lowering root disk from `92%` to **`76%`** (`2.2G` free); Elasticsearch recovered from `red` (`3` unassigned primaries) to **`yellow`** (`16` active primary shards, `0` unassigned primaries). One NEM CPU soft lockup (`watchdog: BUG: soft lockup - CPU#1 stuck for 21s! [containerd-shim:3531]`) occurred when all 3 sensor VMs restarted simultaneously; hard power-cycle restored normal operation.
- **Verification Status:**
  - **Tested here:** `tests/test_trapsig_ps1.py` (3/3 AST + contract + negative tests passed via Python).
  - **Tested by owner on Main PC & hardware:**
    - `python -m pytest tests/test_trapsig_ps1.py tests/test_security_stage9.py -v`: **`7 passed in 5.16s`**.
    - Decline test (`n` at Step 7): `27 passed, 1 warnings, 1 failed`, `NOT READY: screen not reset`, `exit=1`.
    - Run 1 (`yes` at Step 7): `31 passed, 1 warnings, 0 failed`, `status=cleared`, `All 4 sensors confirmed nonce=13`, `OVERALL: READY`, `exit=0`.
    - Run 2 (`yes` at Step 7): `31 passed, 1 warnings, 0 failed`, `status=cleared`, `All 4 sensors confirmed nonce=14`, `OVERALL: READY`, `exit=0`.
    - `Main PC` doctor `5/5` (`Free RAM: 3115–3129 MB`), `central VM` doctor `7/7` (disk `76%`), `sensor VM A/B/C` + `Pi` all `9/9`, all 4 demo-set devices running, `25` rules + `ml-20261207-094825` + `anom-20261207-094825` ready, `sync` & `preflight` 4/4 confirmed in Central ES.
  - **Not tested:** cold-boot VM start during `demo-ready` after Option A edit, and deploying Stage 9 to **central VM** via `trapsig.ps1 update` (deferred until owner wants it).

## Separate Attacker VM (`trapsig-attacker` / `add-attacker`, Dec 24–25, 2026)
- **Scope & Constraints:** Clones `stage0-test` into `trapsig-attacker` (`1 CPU`, `768 MB RAM`, `--nic1 bridged --nicpromisc1 deny --nic2 none --nic3 none --nic4 none`). No Host-Only adapter, no Docker installed by script, no `trapsig-sensor`, no Filebeat, no join code. Transfers `simulator/` and `lab.json` over bridged lab Wi-Fi via `scp` (never reads/prints `lab.json` token, sets `chmod 600 ~/trapsig-sim/lab.json` immediately) and installs `simulator/requirements.txt` into `~/trapsig-sim/.venv`.
- **Lifecycle Choice (Q2):** Owner asked me to choose; `stop` gracefully powers off `trapsig-attacker` if running (prevents forgotten VMs during sleep/hotspot changes), while `start`, `uninstall`, and `demo-ready` are untouched to avoid unnecessary RAM load on **Main PC**.
- **RAM Guard (Q3):** `add-attacker` warns and requires typing `YES` when free RAM on **Main PC** is below `3328 MB` (`2560 MB` base target + `768 MB`), with an extra critical warning below `1536 MB` due to the earlier **central VM** soft lockup.
- **No Logic/Central Changes:** Zero edits to `devices/`, `sensor/`, `central/`, or `simulator/`; **central VM** is not rebuilt or updated.
- **PowerShell 5.1 SSH Quoting Fix:** Initial hardware run hit `bash: -c: line 7: syntax error near unexpected token '('` because PowerShell 5.1 stripped inner double quotes on multiline `ssh` args. Fixed by base64-encoding the remote script into `~/trapsig-attacker-install.sh` (deleted right after running) with a regression assertion in `tests/test_trapsig_ps1.py`.
- **Inherited `docker0` & Dynamic Hotspot Subnet:** `stage0-test` already had Docker installed (`docker0 DOWN 172.17.0.1/16`), flagged honestly by the script warning; removal is deferred until owner approves. Hotspot subnet shifted from `10.26.171.x` (Dec 24) to `10.100.223.x` (Dec 25): `trapsig-attacker` received `10.100.223.28`, **central VM** lab IP `10.100.223.47`, **Pi** `10.100.223.236`, **vm-a** `.113`, **vm-b** `.238`, **vm-c** `.201`.
- **Minor Cosmetic Note:** `sudo: unable to resolve host trapsig-attacker` (missing `/etc/hosts` entry after `hostnamectl`) is harmless; `apt-get install python3-pip` pulled `build-essential`/`gcc` (~85 MB) because `--no-install-recommends` wasn't passed.
- **Verification Status:**
  - **Tested here:** `pytest tests/test_trapsig_ps1.py -v` (`4 passed`), `tests/test_security_stage9.py` (`4 passed`), `simulator/tests/test_simulator.py` (`4 passed` sync; `2` async tests failed only because `pytest-asyncio` is absent in system Python), and `Test-SafeLabIpv4` PowerShell checks.
  - **Tested by owner on hardware (Dec 24–25, 2026):**
    - RAM guard (`2669 MB < 3328 MB` prompted `YES`), clone with `nic2=none`, bridged Wi-Fi only (confirmed in script output and VirtualBox Manager).
    - `scp` + `chmod 600` (`600 debian:debian /home/debian/trapsig-sim/lab.json`, token never printed), `~/trapsig-sim/.venv` (`paramiko==5.1.0`), `list` smoke test (`7` scenarios).
    - Negative isolation checks from `trapsig-attacker`: `ping 192.168.56.10` (`100% packet loss`), `ping 192.168.56.11` (`100% packet loss`), `curl http://192.168.56.10:3000` (timed out), `curl http://192.168.56.10:8000/health` (timed out).
    - `sync` (`4` targets, `https://10.100.223.47:8443`), `preflight` (`4/4` HTTP 200 & confirmed in Central ES), `run benign` (`3/3`), `demo plc-tamper --wait 60` (`read_only`, `Changed step(s): 2/5`, `sensors=vm-a, pi, vm-c, vm-b`, outcome `effective`, reward `0.7818`).
    - Detections attribution: all 10 returned detections showed `src_ip=10.100.223.28` (`R18`, `R06`, `R16`, `R17`, `R15`, `R02`, `R01`), not **Main PC** (`10.100.223.48`).
    - Reset + repeat: `POST /api/data/clear` (`status=cleared`) + `POST /api/adaptation/reset` (`reset_nonce=17`, `active_actions={}`) + 15 s wait + repeat `demo plc-tamper --wait 60` -> `Confirmed adaptation: action=read_only (context=manipulation|ot, sensors=vm-c, pi, vm-b, demo_mode=True)`, `Changed step(s): 2/5`.
  - **Not tested:** `trapsig.ps1 stop` gracefully shutting down `trapsig-attacker`, and uninstalling inherited Docker from `trapsig-attacker`.
